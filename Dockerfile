# syntax=docker/dockerfile:1
#
# llmwatch server image.
#   VARIANT=slim (default): core only, standard library, no extra packages.
#   VARIANT=full: adds Tesseract OCR + Pillow (image scanning), pymysql (MySQL history), pyyaml (YAML config).
#   TESSERACT_LANGS (full only): extra OCR languages, e.g. "spa fra deu" (English is always included).
#
# The base image is pinned by digest; Python packages are pinned by hash. Dependabot keeps both current.

ARG PYTHON_IMAGE=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# ---- build: a virtualenv holding llmwatch (+ extras for "full") ---------------------------------
FROM ${PYTHON_IMAGE} AS build
ARG VARIANT=slim
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements/build.txt requirements/full.txt /tmp/req/
RUN python -m venv /opt/llmwatch \
 && pip install --require-hashes --only-binary=:all: -r /tmp/req/build.txt \
 && if [ "$VARIANT" = "full" ]; then \
      /opt/llmwatch/bin/pip install --require-hashes --only-binary=:all: -r /tmp/req/full.txt; \
    elif [ "$VARIANT" != "slim" ]; then echo "VARIANT must be slim or full" >&2; exit 1; fi
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY llmwatch ./llmwatch
RUN pip wheel --no-deps --no-build-isolation -w /dist . \
 && /opt/llmwatch/bin/pip install --no-deps --no-index /dist/llmwatch-*.whl \
 && /opt/llmwatch/bin/pip uninstall -y pip \
 && rm -rf /opt/llmwatch/bin/activate*

# ---- runtime ------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE}
ARG VARIANT=slim
ARG TESSERACT_LANGS=""
ARG VERSION=dev
ARG REVISION=unknown

RUN if [ "$VARIANT" = "full" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends tesseract-ocr \
         $(for l in $TESSERACT_LANGS; do printf 'tesseract-ocr-%s ' "$l"; done) \
      && rm -rf /var/lib/apt/lists/*; \
    fi \
 && groupadd --system --gid 10001 llmwatch \
 && useradd --system --uid 10001 --gid 10001 --home-dir /home/llmwatch --create-home \
      --shell /usr/sbin/nologin llmwatch \
 && install -d -o 10001 -g 10001 -m 0700 /data \
 && install -d -o root -g root -m 0755 /config

COPY --from=build /opt/llmwatch /opt/llmwatch

# Config is read from /config/config.json (mount it read-only); all state (SQLite, alert log,
# archives, self-integrity baseline) goes to the /data volume.
ENV PATH=/opt/llmwatch/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LLMWATCH_CONFIG=/config/config.json \
    LLMWATCH_STATE_DIR=/data

LABEL org.opencontainers.image.title="llmwatch" \
      org.opencontainers.image.description="MCP server that detects compromised LLM deployments (log + alert only)" \
      org.opencontainers.image.source="https://github.com/pcmerc/llmwatch" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      io.github.pcmerc.llmwatch.variant="${VARIANT}"

USER 10001:10001
# A root-owned working directory, so a writable folder can't supply ./llmwatch.json
WORKDIR /
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=4)"]
ENTRYPOINT ["python", "-m", "llmwatch"]
CMD ["serve", "--http", "--host", "0.0.0.0", "--port", "8765"]
