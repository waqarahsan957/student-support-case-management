# Optional container image for the Student Support Case Management System.
# Build:  docker build -t student-support .
# Run:    see docs/DEPLOYMENT.md, section "Option C: Docker"
FROM python:3.12-slim

# No .pyc files, unbuffered logs, no pip cache in the image
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install dependencies first so this layer is cached between code changes.
# gunicorn is the production web server; Flask's built-in server is for development only.
COPY requirements.txt .
RUN pip install -r requirements.txt "gunicorn==23.0.0"

# Least privilege: the app runs as an unprivileged user, never as root.
RUN useradd --create-home --uid 10001 appuser
COPY --chown=appuser:appuser app.py seed.py ./
COPY --chown=appuser:appuser support ./support

# Databases, uploads and keys live in /app/instance, mounted as a volume so
# they survive container updates and never become part of the image.
RUN mkdir -p /app/instance && chown appuser:appuser /app/instance && chmod 700 /app/instance
VOLUME ["/app/instance"]

USER appuser
EXPOSE 8000

# Fails the container health status if the login page stops answering.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/login', timeout=4)"

CMD ["gunicorn", "--workers", "2", "--bind", "0.0.0.0:8000", "--access-logfile", "-", "app:app"]
