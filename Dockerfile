# Stage 1: build the React frontend
FROM node:26-alpine AS frontend-build
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ .
RUN npm run build

# Stage 2: Python backend + bundled frontend
FROM python:3.12-slim
WORKDIR /app

# Pull Debian security fixes newer than the base image (Trivy gates on fixable HIGH/CRITICAL)
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app/ ./app/
COPY backend/alembic/ ./alembic/
COPY backend/alembic.ini .
# Detection-as-code library (rules, test cases, sample logs) synced into the DB at startup
COPY backend/detections/ ./detections/
COPY backend/playbooks/ ./playbooks/
COPY backend/packs/ ./packs/
# Attack scenarios replayed when DEMO_MODE=true (see docs/demo.md)
COPY backend/demo/ ./demo/

# React build output served by FastAPI
COPY --from=frontend-build /frontend/dist ./static

EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
