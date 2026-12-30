FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY db.py logger.py blocklist.py tarpit.py main.py ./

RUN groupadd --gid 10001 --system aegis \
    && useradd --uid 10001 --gid 10001 --system --create-home --shell /usr/sbin/nologin aegis \
    && mkdir -p /app/data \
    && chown -R aegis:aegis /app

USER aegis

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
