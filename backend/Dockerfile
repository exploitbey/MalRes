FROM python:3.11-slim

# System dependencies for YARA and python-magic
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user for security
RUN groupadd -r malres && useradd -r -g malres -d /app -s /bin/bash malres

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . /app/backend/
COPY ../frontend /app/frontend/
COPY ../yara_rules /app/yara_rules/

# Create required directories
RUN mkdir -p /app/uploads /app/data /app/logs \
    && chown -R malres:malres /app

USER malres

# Environment defaults
ENV HOST=0.0.0.0
ENV PORT=8000
ENV UPLOAD_DIR=/app/uploads
ENV DB_PATH=/app/data/malres.db
ENV YARA_RULES_DIR=/app/yara_rules
ENV LOG_DIR=/app/logs
ENV LOG_LEVEL=INFO

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
