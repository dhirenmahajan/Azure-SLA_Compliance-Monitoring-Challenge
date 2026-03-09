# Implements the Flask web UI and API endpoints for running compliance scans.
from __future__ import annotations

import argparse
import logging
import os
import threading
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, send_file

from azure_compliance_monitor.config import ConfigError, ConfigLoader
from azure_compliance_monitor.prometheus_prototype import render_prometheus_metrics
from azure_compliance_monitor.reporting import (
    build_run_report,
    compute_drift_summary,
    serialize_check_result,
    write_csv_report,
    write_json_report,
    write_markdown_report,
)
from azure_compliance_monitor.runner import MonitorRunner

LOGGER = logging.getLogger(__name__)


try:
    from dotenv import load_dotenv
except Exception:  # pragma: no cover - dotenv is optional at runtime
    def load_dotenv(*_: Any, **__: Any) -> bool:
        return False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="azure-compliance-dashboard",
        description="Run Azure compliance checks from a local web dashboard.",
    )
    parser.add_argument(
        "--config",
        default=os.getenv("MONITOR_CONFIG", "./config/config.yaml"),
        help="Default YAML config file path used by the dashboard.",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("MONITOR_WEB_HOST", "127.0.0.1"),
        help="Host interface to bind the web server.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("MONITOR_WEB_PORT", "8000")),
        help="Port for the web server.",
    )
    parser.add_argument(
        "--log-level",
        default=os.getenv("MONITOR_LOG_LEVEL", "INFO"),
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity.",
    )
    parser.add_argument(
        "--debug",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("MONITOR_WEB_DEBUG", False),
        help="Enable Flask debug mode.",
    )
    return parser.parse_args()


def configure_logging(log_level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def create_app(default_config_path: str) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    run_lock = threading.Lock()
    state: dict[str, Any] = {
        "default_config": default_config_path,
        "last_run": None,
        "prometheus_prototype_enabled": _env_bool("MONITOR_PROMETHEUS_PROTOTYPE", False),
    }

    @app.get("/")
    def index() -> str:
        return render_template(
            "index.html",
            default_config=state["default_config"],
            default_output_dir="./reports",
        )

    @app.get("/api/health")
    def health() -> Any:
        return jsonify({"ok": True})

    @app.get("/api/last-run")
    def last_run() -> Any:
        payload = state.get("last_run")
        if payload is None:
            return jsonify({"message": "No run completed yet."}), 404
        return jsonify(payload)

    @app.post("/api/run")
    def run_compliance() -> Any:
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object."}), 400

        if not run_lock.acquire(blocking=False):
            return jsonify({"error": "A scan is already running. Please wait."}), 409

        try:
            config_path = str(payload.get("config_path") or state["default_config"]).strip()
            if not config_path:
                return jsonify({"error": "config_path is required."}), 400

            try:
                config = ConfigLoader.load(config_path)
            except ConfigError as exc:
                return jsonify({"error": str(exc), "kind": "config"}), 400

            output_dir = str(payload.get("output_dir") or "").strip()
            if output_dir:
                config.output_dir = output_dir

            baseline_report = str(payload.get("baseline_report") or "").strip()
            if baseline_report:
                config.baseline_report = baseline_report

            formats = payload.get("formats")
            if isinstance(formats, list) and formats:
                config.output_formats = [str(item).lower() for item in formats]

            runner = MonitorRunner(config)
            results, duration = runner.run()
            report = build_run_report(results, duration)

            if config.baseline_report:
                report.drift = compute_drift_summary(report, config.baseline_report)

            generated_paths: list[str] = []
            if "json" in config.output_formats:
                generated_paths.append(str(write_json_report(report, config.output_dir).resolve()))
            if "markdown" in config.output_formats:
                generated_paths.append(str(write_markdown_report(report, config.output_dir).resolve()))
            if "csv" in config.output_formats:
                generated_paths.append(str(write_csv_report(report, config.output_dir).resolve()))

            response_payload = {
                "ok": report.error_count == 0,
                "report": _serialize_run_report(report),
                "generated_reports": generated_paths,
                "applied": {
                    "config_path": str(Path(config_path).resolve()),
                    "output_dir": str(Path(config.output_dir).resolve()),
                    "output_formats": config.output_formats,
                    "baseline_report": config.baseline_report,
                },
            }
            state["last_run"] = response_payload
            return jsonify(response_payload)
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc), "kind": "file"}), 400
        except Exception as exc:  # broad to keep API response stable
            LOGGER.exception("Compliance run failed")
            return jsonify({"error": str(exc), "kind": "runtime"}), 500
        finally:
            run_lock.release()

    @app.get("/api/report-file")
    def report_file() -> Any:
        requested = str(request.args.get("path", "")).strip()
        if not requested:
            return jsonify({"error": "Query parameter 'path' is required."}), 400

        path = Path(requested).expanduser().resolve()
        workspace_root = Path.cwd().resolve()
        if workspace_root not in path.parents and path != workspace_root:
            return jsonify({"error": "Path must be inside the project workspace."}), 400
        if not path.exists() or not path.is_file():
            return jsonify({"error": f"File not found: {path}"}), 404

        return send_file(path, as_attachment=False)

    @app.get("/metrics")
    def prometheus_metrics() -> Any:
        if not bool(state.get("prometheus_prototype_enabled")):
            return (
                jsonify(
                    {
                        "error": (
                            "Prometheus prototype endpoint disabled. "
                            "Set MONITOR_PROMETHEUS_PROTOTYPE=true to enable /metrics."
                        )
                    }
                ),
                404,
            )

        payload = render_prometheus_metrics(state.get("last_run"))
        return Response(payload, mimetype="text/plain; version=0.0.4; charset=utf-8")

    return app


def _serialize_run_report(report: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "generated_at": report.generated_at,
        "duration_seconds": report.duration_seconds,
        "summary": {
            "total_checks": report.total_checks,
            "passed_checks": report.passed_checks,
            "failed_checks": report.failed_checks,
            "violation_count": report.violation_count,
            "error_count": report.error_count,
        },
        "checks": [serialize_check_result(check) for check in report.checks],
    }
    if report.drift is not None:
        payload["drift"] = report.drift
    return payload


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def main() -> int:
    load_dotenv(override=False)
    args = parse_args()
    configure_logging(args.log_level)

    app = create_app(default_config_path=args.config)
    LOGGER.info("Starting dashboard at http://%s:%s", args.host, args.port)
    app.run(host=args.host, port=args.port, debug=args.debug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
