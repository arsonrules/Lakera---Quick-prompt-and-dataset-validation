FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
# data/ must be writable by the app user: large HF samples are cached there as Parquet.
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home app && mkdir -p /app/data && chown app /app/data
COPY app.py tls.py index.html report.js certcheck.py download_datasets.py ./
COPY scenarios ./scenarios
USER app
EXPOSE 8765
# Run with: docker compose up -d --build   (see compose.yaml)
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8765"]
