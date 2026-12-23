FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# ProjectDiscovery binaries (linux amd64, pinned + SHA256 from official checksums.txt).
# Installed under /opt/koopa/bin so pip's httpx CLI cannot shadow the Go tool.
# subfinder v2.6.7  d988a481d3037c55e685afee023eb104a81a77dd2691fb902b59019a365f6103
# httpx v1.6.10     e7eb8473530c2d0eb4eb132c7253c0138745d622970f36413c1f349ddd60edb7
# nuclei v3.3.9     dfecedc31364d70b7291b347c74fd4d1d3185d30301c025b7490717d29daf28a
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates unzip \
    && mkdir -p /opt/koopa/bin \
    && curl -fsSL \
      "https://github.com/projectdiscovery/subfinder/releases/download/v2.6.7/subfinder_2.6.7_linux_amd64.zip" \
      -o /tmp/subfinder.zip \
    && curl -fsSL \
      "https://github.com/projectdiscovery/httpx/releases/download/v1.6.10/httpx_1.6.10_linux_amd64.zip" \
      -o /tmp/httpx.zip \
    && curl -fsSL \
      "https://github.com/projectdiscovery/nuclei/releases/download/v3.3.9/nuclei_3.3.9_linux_amd64.zip" \
      -o /tmp/nuclei.zip \
    && echo "d988a481d3037c55e685afee023eb104a81a77dd2691fb902b59019a365f6103  /tmp/subfinder.zip" | sha256sum -c - \
    && echo "e7eb8473530c2d0eb4eb132c7253c0138745d622970f36413c1f349ddd60edb7  /tmp/httpx.zip" | sha256sum -c - \
    && echo "dfecedc31364d70b7291b347c74fd4d1d3185d30301c025b7490717d29daf28a  /tmp/nuclei.zip" | sha256sum -c - \
    && unzip -o /tmp/subfinder.zip -d /opt/koopa/bin/ \
    && unzip -o /tmp/httpx.zip -d /opt/koopa/bin/ \
    && unzip -o /tmp/nuclei.zip -d /opt/koopa/bin/ \
    && chmod +x /opt/koopa/bin/subfinder /opt/koopa/bin/httpx /opt/koopa/bin/nuclei \
    && rm -rf /tmp/*.zip \
    && apt-get purge -y unzip \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

ENV KOOPA_SURFACE_SUBFINDER_PATH=/opt/koopa/bin/subfinder \
    KOOPA_SURFACE_HTTPX_PATH=/opt/koopa/bin/httpx \
    KOOPA_SURFACE_NUCLEI_PATH=/opt/koopa/bin/nuclei \
    HOME=/home/koopa

# Dependencies first, from pyproject.toml alone (with an empty package), so a code change
# reuses this layer and only the quick --no-deps install below runs again.
# Cache wheels across builds: unset PIP_NO_CACHE_DIR and pin the cache dir (HOME points at /home/koopa).
COPY pyproject.toml README.md ./
RUN --mount=type=cache,target=/root/.cache/pip mkdir -p koopa && touch koopa/__init__.py \
    && env -u PIP_NO_CACHE_DIR PIP_CACHE_DIR=/root/.cache/pip PIP_DEFAULT_TIMEOUT=60 PIP_RETRIES=10 pip install ".[exposure,fraud,analyst,detection,ai_threats,darkweb,surface]" \
    && useradd --system --uid 10001 --home-dir /home/koopa --create-home koopa \
    && mkdir -p /home/koopa/.config /home/koopa/.cache \
    && chown -R koopa:koopa /home/koopa /opt/koopa

COPY alembic.ini ./
COPY migrations ./migrations
COPY koopa ./koopa
RUN --mount=type=cache,target=/root/.cache/pip env -u PIP_NO_CACHE_DIR PIP_CACHE_DIR=/root/.cache/pip pip install --no-deps --force-reinstall .
USER koopa

EXPOSE 8000
CMD ["uvicorn", "koopa.main:app", "--host", "0.0.0.0", "--port", "8000"]
