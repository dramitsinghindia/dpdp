# syntax=docker/dockerfile:1
# Slim, non-root image with no telemetry. The web UI is built in its own stage.
# For air-gapped builds, point the base images at your internal registry. Behind a TLS-inspecting proxy pass its
# CA as a build secret (it is not copied into the image): docker build --secret id=ca,src=/path/ca.crt .
ARG BASE_IMAGE=python:3.12-slim
ARG NODE_IMAGE=node:20-slim

FROM ${NODE_IMAGE} AS ui
WORKDIR /web
COPY web/package*.json ./
RUN --mount=type=secret,id=ca,required=false sh -c '[ -f /run/secrets/ca ] && export NODE_EXTRA_CA_CERTS=/run/secrets/ca; npm ci --no-audit --no-fund'
COPY web ./
RUN npx tsc --noEmit && npx vite build --outDir /ui --emptyOutDir

FROM ${BASE_IMAGE} AS build
WORKDIR /src
COPY pyproject.toml ./
COPY dpdp ./dpdp
RUN --mount=type=secret,id=ca,required=false sh -c '[ -f /run/secrets/ca ] && export PIP_CERT=/run/secrets/ca; pip install --no-cache-dir --prefix=/install ".[s3]"'

FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DPDP_ENV=production
RUN useradd --uid 10001 --create-home dpdp
COPY --from=build /install /usr/local
WORKDIR /app
COPY dpdp ./dpdp
COPY --from=ui /ui ./dpdp/static/ui
COPY migrations ./migrations
COPY scripts ./scripts
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "dpdp.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
