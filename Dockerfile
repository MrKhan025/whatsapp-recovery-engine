FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY wtk ./wtk
COPY web ./web
# Non-root user; data directories are created up front so the root filesystem can stay read-only.
RUN useradd --create-home --uid 10001 appuser \
 && mkdir -p /home/appuser/.wte-reports /home/appuser/.wte-samples \
 && chown -R appuser:appuser /home/appuser
USER appuser
ENV WRE_REPORT_DIR=/home/appuser/.wte-reports WRE_SAMPLE_DIR=/home/appuser/.wte-samples \
    WRE_ALLOWED_HOSTS=localhost,127.0.0.1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8000/api/status', headers={'Host':'127.0.0.1'}), timeout=4)"
# Binding 0.0.0.0 *inside* the container is required for port publishing; --allow-remote makes that an
# explicit decision and turns on token authentication. Publish ONLY to loopback (see docker-compose.yml).
CMD ["python", "-m", "wtk", "serve", "--host", "0.0.0.0", "--port", "8000", "--allow-remote"]
