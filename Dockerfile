# Distroless-style slim image; no telemetry, runs as non-root.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE} AS build
WORKDIR /src
COPY pyproject.toml ./
COPY dpdp ./dpdp
RUN pip install --no-cache-dir --prefix=/install .

FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DPDP_ENV=production
RUN useradd --uid 10001 --create-home dpdp
COPY --from=build /install /usr/local
WORKDIR /app
COPY dpdp ./dpdp
COPY migrations ./migrations
COPY scripts ./scripts
USER 10001
EXPOSE 8000
CMD ["uvicorn", "dpdp.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
