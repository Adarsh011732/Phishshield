FROM python:3.13-slim
WORKDIR /app/backend
ENV OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1 ARXAI_OFFLINE=1
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/arxai ./arxai
COPY backend/artifacts ./artifacts
COPY backend/data/processed/master_dataset_manifest.json ./data/processed/master_dataset_manifest.json
RUN mkdir -p /app/backend/state && chown 65534:65534 /app/backend/state
VOLUME /app/backend/state
USER 65534:65534
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=3)"
CMD ["python","-m","uvicorn","arxai.api:app","--host","0.0.0.0","--port","8000","--limit-concurrency","16","--no-access-log","--no-proxy-headers"]
