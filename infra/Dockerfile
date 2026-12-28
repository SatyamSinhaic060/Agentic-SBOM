FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN useradd --system --uid 10001 --create-home appuser \
    && mkdir -p /app/workspace /var/lib/sbom-agent \
    && chown -R appuser:appuser /app /var/lib/sbom-agent

COPY pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e ".[dev]"

COPY src/ ./src/
COPY fixtures/ ./fixtures/

# Optional offline scanner plane (pinned versions + checksum verification required).
# Do NOT run curl|sh unverified installers or refresh vulnerability DBs at request time.
# Example pinned install (replace versions & sha256 digests after verifying release artifacts):
#   ARG SYFT_VERSION=1.x.y
#   ARG GRYPE_VERSION=0.x.y
#   ADD --checksum=sha256:<SYFT_SHA256> https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz /tmp/syft.tar.gz
#   ADD --checksum=sha256:<GRYPE_SHA256> https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz /tmp/grype.tar.gz
#   RUN tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
#       && tar -xzf /tmp/grype.tar.gz -C /usr/local/bin grype \
#       && rm -f /tmp/syft.tar.gz /tmp/grype.tar.gz
# Mount a pre-populated read-only DB cache volume and set:
#   ENV GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false

USER 10001:10001
EXPOSE 8000

CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
