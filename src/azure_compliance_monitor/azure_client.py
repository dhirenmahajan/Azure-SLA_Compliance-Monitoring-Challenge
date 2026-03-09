# Wraps Azure ARM authentication and API calls with retries and helper queries.
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from azure.identity import DefaultAzureCredential
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

LOGGER = logging.getLogger(__name__)
DEFAULT_ARM_ENDPOINT = "https://management.azure.com"
DEFAULT_ARM_SCOPE = "https://management.azure.com/.default"
SUBSCRIPTIONS_API_VERSION = "2022-12-01"


class AzureApiError(RuntimeError):
    """Raised when Azure ARM returns an unexpected response."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class ArmClient:
    def __init__(
        self,
        timeout_seconds: int = 30,
        max_retries: int = 3,
        credential: DefaultAzureCredential | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.arm_endpoint = (
            os.getenv("AZURE_RESOURCE_MANAGER_ENDPOINT", DEFAULT_ARM_ENDPOINT).strip().rstrip("/")
        )
        arm_audience = os.getenv("AZURE_RESOURCE_MANAGER_AUDIENCE", "").strip().rstrip("/")
        self.arm_scope = f"{arm_audience}/.default" if arm_audience else f"{self.arm_endpoint}/.default"
        if not self.arm_scope:
            self.arm_scope = DEFAULT_ARM_SCOPE

        self.credential = credential or DefaultAzureCredential(
            exclude_interactive_browser_credential=True
        )
        self.session = requests.Session()
        retry = Retry(
            total=max_retries,
            read=max_retries,
            connect=max_retries,
            backoff_factor=0.7,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=frozenset(["GET", "POST"]),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("https://", adapter)

        self._token: str | None = None
        self._token_expiry: datetime | None = None

    def _ensure_token(self) -> str:
        now = datetime.now(timezone.utc)
        if self._token and self._token_expiry and now < self._token_expiry:
            return self._token

        access_token = self.credential.get_token(self.arm_scope)
        self._token = access_token.token
        # Refresh 60 seconds before expiration.
        self._token_expiry = datetime.fromtimestamp(
            access_token.expires_on, tz=timezone.utc
        ) - timedelta(seconds=60)
        return self._token

    def _invalidate_token(self) -> None:
        self._token = None
        self._token_expiry = None

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        api_version: str | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        expected_statuses: tuple[int, ...] = (200,),
    ) -> dict[str, Any]:
        method_upper = method.upper()
        if method_upper not in {"GET", "POST"}:
            raise ValueError(f"Unsupported HTTP method: {method}")

        url = (
            path_or_url
            if path_or_url.startswith("http")
            else f"{self.arm_endpoint}{path_or_url}"
        )

        request_params = dict(params or {})
        if api_version and "api-version" not in request_params:
            request_params["api-version"] = api_version

        response: requests.Response | None = None
        for attempt in (1, 2):
            try:
                token = self._ensure_token()
            except Exception as exc:
                summary = summarize_credential_error(exc)
                raise AzureApiError(
                    "Failed to acquire Azure access token via DefaultAzureCredential. "
                    f"{summary}"
                ) from exc

            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }

            response = self.session.request(
                method_upper,
                url,
                headers=headers,
                params=request_params,
                json=json_body,
                timeout=self.timeout_seconds,
            )

            # Token can expire mid-run; refresh once.
            if response.status_code == 401 and attempt == 1:
                self._invalidate_token()
                continue
            break

        if response is None:
            raise AzureApiError(f"No response received for {method_upper} {url}")

        if response.status_code not in expected_statuses:
            details = response.text[:1000]
            raise AzureApiError(
                (
                    f"Azure API request failed ({response.status_code}) "
                    f"for {method_upper} {url}. Response: {details}"
                ),
                status_code=response.status_code,
            )

        if not response.text:
            return {}

        try:
            return response.json()
        except json.JSONDecodeError as exc:
            raise AzureApiError(f"Azure API returned non-JSON response for {url}") from exc

    def paginate(
        self,
        path_or_url: str,
        *,
        api_version: str | None = None,
        params: dict[str, Any] | None = None,
        item_key: str = "value",
        max_pages: int = 20,
    ) -> list[Any]:
        current_url = path_or_url
        current_params = dict(params or {})
        first_page = True
        page_count = 0
        items: list[Any] = []

        while current_url:
            page_count += 1
            if max_pages > 0 and page_count > max_pages:
                raise AzureApiError(
                    f"Pagination limit reached ({max_pages} pages) for {path_or_url}"
                )

            payload = self.request(
                "GET",
                current_url,
                api_version=api_version if first_page else None,
                params=current_params if first_page else None,
            )

            values = payload.get(item_key, [])
            if not isinstance(values, list):
                raise AzureApiError(
                    f"Expected list under '{item_key}' while paginating {path_or_url}"
                )
            items.extend(values)

            next_link = payload.get("nextLink") or payload.get("@nextLink")
            if next_link and not isinstance(next_link, str):
                raise AzureApiError(f"Invalid nextLink value for {path_or_url}")

            current_url = next_link or ""
            first_page = False

        return items

    def list_subscriptions(self, max_pages: int = 20) -> list[str]:
        values = self.paginate(
            "/subscriptions",
            api_version=SUBSCRIPTIONS_API_VERSION,
            item_key="value",
            max_pages=max_pages,
        )

        discovered: list[str] = []
        for item in values:
            if not isinstance(item, dict):
                continue
            sub_id = item.get("subscriptionId")
            if not isinstance(sub_id, str) or not sub_id.strip():
                continue
            state = str(item.get("state", "")).lower()
            if state in {"disabled", "deleted"}:
                continue
            discovered.append(sub_id.strip())

        # Deduplicate while preserving order.
        deduped: list[str] = []
        seen: set[str] = set()
        for sub_id in discovered:
            key = sub_id.lower()
            if key in seen:
                continue
            seen.add(key)
            deduped.append(sub_id)
        return deduped

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "ArmClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def sleep_with_backoff(attempt: int) -> None:
    # Small deterministic backoff for secondary retries at call-sites.
    delay = min(2**attempt, 8)
    LOGGER.debug("Sleeping %ss before retry", delay)
    time.sleep(delay)


def summarize_credential_error(exc: Exception) -> str:
    text = str(exc).strip()
    if not text:
        return exc.__class__.__name__

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    first_line = lines[0]
    attempted: list[str] = []
    for line in lines:
        if ":" not in line:
            continue
        candidate = line.lstrip("-").strip()
        cred_name = candidate.split(":", 1)[0].strip()
        if cred_name.endswith("Credential"):
            attempted.append(cred_name)

    if attempted:
        unique_attempted: list[str] = []
        seen: set[str] = set()
        for item in attempted:
            key = item.lower()
            if key in seen:
                continue
            seen.add(key)
            unique_attempted.append(item)
        return f"{first_line} Attempted: {', '.join(unique_attempted)}."
    return first_line
