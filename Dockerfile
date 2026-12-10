# Unified multi-stage Dockerfile for Render (Angular 19 SPA + FastAPI Backend)

# Stage 1: Build Angular 19 production bundle
FROM node:20-alpine AS frontend-builder
WORKDIR /frontend
COPY frontend-angular/package*.json ./
RUN npm ci
COPY frontend-angular/ ./
RUN npm run build

# Stage 2: Runtime image (FastAPI serves /api/* and built Angular static files)
FROM python:3.12-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_MODE=sqlite \
    SQLITE_DATA_DIR=/app/data \
    SQLITE_AUTO_SEED=true \
    LLM_MODE=mock \
    STATIC_DIR=/app/static \
    CORS_ORIGINS=* \
    PORT=8000

COPY backend-python/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend-python/app ./app
COPY backend-python/pyproject.toml ./pyproject.toml
COPY --from=frontend-builder /frontend/dist/shivaizer-copilot/browser ./static

RUN mkdir -p /app/data

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/api/health')"

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
