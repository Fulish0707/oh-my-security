FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY guard_middleware.py deception.py guard_app.py ./

RUN groupadd --gid 10001 --system aegis \
    && useradd --uid 10001 --gid 10001 --system --create-home --shell /usr/sbin/nologin aegis \
    && chown -R aegis:aegis /app

USER aegis

EXPOSE 8080

CMD ["uvicorn", "guard_app:app", "--host", "0.0.0.0", "--port", "8080"]
