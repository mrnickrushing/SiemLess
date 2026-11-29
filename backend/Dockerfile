FROM python:3.12-slim

WORKDIR /app

# System dependencies
# Pull Debian security fixes newer than the base image (Trivy gates on fixable HIGH/CRITICAL)
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code
COPY app/ ./app/
COPY alembic/ ./alembic/
COPY alembic.ini .
COPY detections/ ./detections/
COPY playbooks/ ./playbooks/
COPY packs/ ./packs/
COPY demo/ ./demo/

# Startup script: run Alembic migrations then start the server.
# Using a shell script rather than CMD directly so we can capture
# migration failures before uvicorn starts.
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

EXPOSE 8000

ENTRYPOINT ["/docker-entrypoint.sh"]
