FROM python:3.11-slim

WORKDIR /app

ENV FASTEMBED_CACHE_PATH=/app/.cache

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config.py models.py auth.py advisor.py url_safety.py metrics_exporter.py siem.py pack_loader.py injection_detector.py feature_extractor.py tier1_filter.py validator.py containment.py ledger.py notifier.py worker.py api.py ./
COPY rag/ ./rag/
COPY llm/ ./llm/

RUN groupadd --gid 10001 --system aegis \
    && useradd --uid 10001 --gid 10001 --system --create-home --shell /usr/sbin/nologin aegis \
    && mkdir -p /app/.cache /app/data \
    && chown -R aegis:aegis /app

USER aegis

CMD ["python", "-u", "worker.py"]
