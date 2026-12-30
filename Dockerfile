# Base image pinned by digest: the same bytes on every build, no surprise updates.
# Update it on purpose (Dependabot or Renovate) and let the pipeline scan the new one.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

# Unprivileged user with a fixed UID, so Kubernetes can enforce runAsNonRoot
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home app

COPY app/requirements.txt .
# Install the app dependencies, then remove pip and setuptools: the running
# container never installs anything, and their vendored libraries (urllib3,
# msgpack) were the only HIGH CVEs Trivy found in the image.
RUN pip install -r requirements.txt \
 && pip uninstall -y pip setuptools wheel 2>/dev/null; \
    python -c "import flask, gunicorn"

COPY app/ app/

USER 10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "app.main:app"]
