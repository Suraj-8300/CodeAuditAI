FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install shared auditing engine package
COPY engine /app/engine
RUN pip install --no-cache-dir /app/engine

# Install Web server dependencies
COPY Web/requirements.txt /app/Web/requirements.txt
RUN pip install --no-cache-dir -r /app/Web/requirements.txt

# Copy Web application
COPY Web /app/Web

WORKDIR /app/Web

EXPOSE 10000

# Single worker (--workers 1) keeps in-memory GitHub OAuth sessions consistent
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1"]
