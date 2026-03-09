# Builds the self-hosted Azure SLA monitoring web app container image.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src
COPY config /app/config
COPY pyproject.toml README.md /app/

ENV PYTHONPATH=/app/src
EXPOSE 8000

ENTRYPOINT ["python", "-m", "azure_compliance_monitor"]
CMD ["--config", "/app/config/config.yaml", "--host", "0.0.0.0", "--port", "8000"]
