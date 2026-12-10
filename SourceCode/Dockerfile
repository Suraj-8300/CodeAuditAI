FROM python:3.11-slim

# Install git for shallow cloning GitHub repositories
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user required by Hugging Face Spaces (UID 1000)
RUN useradd -m -u 1000 user

ENV HOME=/home/user \
    PATH=/home/user/.local/bin:$PATH \
    XDG_CACHE_HOME=/tmp/.cache \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install Python dependencies
COPY --chown=user:user requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY --chown=user:user app ./app
COPY --chown=user:user pyproject.toml .

RUN mkdir -p /tmp/.cache /tmp/codeaudit_data /tmp/codeaudit_cloned_repos \
    && chown -R user:user /app /tmp/.cache /tmp/codeaudit_data /tmp/codeaudit_cloned_repos

USER user

EXPOSE 7860

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860"]
