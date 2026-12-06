# syntax=docker/dockerfile:1
#
# Recon-AI — single image holding the Python engine + the whole external
# toolchain, so "whatever tool runs, runs in this container". The subprocess
# wrappers are unchanged: they resolve binaries with shutil.which() and exec
# them, and every binary below lands on PATH (/usr/local/bin). This also makes
# the Windows "toolchain gotchas" irrelevant — the tools are built once, here,
# for Linux.
#
# Stages:
#   frontend  — build the React/Vite SPA (served by the API)
#   gobuild   — compile the Go-based tools + massdns + fetch prebuilt binaries
#   runtime   — python:3.12 + apt tools + the copied binaries + the app source
#
# Note: this is a large security-tooling image (several GB). Tool module paths
# use @latest for a first cut — pin them for fully reproducible rebuilds.

# ─────────────────────────────── frontend ────────────────────────────────────
FROM node:20-bookworm AS frontend
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build          # -> /app/frontend/dist

# ──────────────────────────────── gobuild ────────────────────────────────────
FROM golang:1.24-bookworm AS gobuild
# GOTOOLCHAIN=auto: the official golang image pins it to "local", but several
# tools (e.g. subfinder) now require a newer Go than the base — auto lets each
# `go install` fetch the exact toolchain it declares.
ENV GOBIN=/out GOFLAGS=-trimpath CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN apt-get update && apt-get install -y --no-install-recommends \
      git curl wget unzip build-essential libpcap-dev \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /out

# ProjectDiscovery + community Go tools. naabu needs libpcap (installed above);
# keep CGO off for the rest by overriding per-tool only where required.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install github.com/projectdiscovery/katana/cmd/katana@latest \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
 && go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest \
 && go install github.com/ffuf/ffuf/v2@latest \
 && go install github.com/lc/gau/v2/cmd/gau@latest \
 && go install github.com/sensepost/gowitness@latest \
 && go install github.com/owasp-amass/amass/v4/...@master \
 && go install github.com/tomnomnom/assetfinder@latest \
 && go install github.com/gwen001/github-subdomains@latest \
 && go install github.com/Josue87/gotator@latest \
 && go install github.com/hakluke/hakip2host@latest \
 && go install github.com/d3mondev/puredns/v2@latest \
 && go install github.com/sa7mon/s3scanner@latest
# naabu + jsluice need cgo: naabu for libpcap, jsluice for the go-tree-sitter C
# bindings (with CGO off, build constraints exclude all tree-sitter Go files).
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
 && CGO_ENABLED=1 go install github.com/BishopFox/jsluice/cmd/jsluice@latest

# trufflehog (prebuilt release — the project pins v3.97.9; the official install
# script fetches the matching binary and verifies its checksum). Staged in /out.
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
      | sh -s -- -b /out v3.97.9

# massdns (puredns' resolver backend)
RUN git clone --depth 1 https://github.com/blechschmidt/massdns.git /tmp/massdns \
 && make -C /tmp/massdns \
 && cp /tmp/massdns/bin/massdns /out/massdns

# findomain (prebuilt release)
RUN curl -fsSL -o /tmp/findomain.zip \
      https://github.com/findomain/findomain/releases/latest/download/findomain-linux.zip \
 && unzip -o /tmp/findomain.zip -d /out && chmod +x /out/findomain

# rustscan (prebuilt .deb, staged for the runtime apt install).
# The repo moved to bee-san/RustScan and now ships the .deb inside a zip
# (rustscan.deb.zip → rustscan_2.4.1-1_amd64.deb); extract and stage it as
# /out/rustscan.deb for the runtime stage.
RUN curl -fsSL -o /tmp/rustscan.deb.zip \
      https://github.com/bee-san/RustScan/releases/download/2.4.1/rustscan.deb.zip \
 && unzip -o /tmp/rustscan.deb.zip -d /tmp/rustscan \
 && cp /tmp/rustscan/rustscan_*_amd64.deb /out/rustscan.deb

# ──────────────────────────────── runtime ────────────────────────────────────
FROM python:3.12-slim-bookworm AS runtime

# System tools the modules shell out to (nmap, exiftool, whatweb+ruby, dig),
# chromium for gowitness screenshots, node for retire.js, libpcap for naabu.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git curl wget unzip \
      nmap dnsutils libpcap0.8 \
      libimage-exiftool-perl whatweb \
      chromium \
      nodejs npm \
 && npm install -g retire@latest \
 && rm -rf /var/lib/apt/lists/* /root/.npm

# Copy every compiled/fetched binary onto PATH.
COPY --from=gobuild /out/ /usr/local/bin/
RUN dpkg -i /usr/local/bin/rustscan.deb && rm -f /usr/local/bin/rustscan.deb

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    PATH=/usr/local/bin:$PATH \
    GOWITNESS_CHROME_PATH=/usr/bin/chromium

WORKDIR /app

# Bring in the source, then install. Editable install pulls the dependency
# extras + console scripts; PYTHONPATH=/app guarantees every package (incl.
# api/policy/vulnscan/net/scheduler/diagnostics/evidence, which are absent from
# the stale hatch wheel list) imports from source regardless.
COPY . .
RUN pip install --no-cache-dir -e ".[web,ai,mcp,postgres,sqlite,evidence]" waymore

# Bring the built SPA in so the API can serve it.
COPY --from=frontend /app/frontend/dist /app/frontend/dist

COPY docker/entrypoint.sh /usr/local/bin/recon-entrypoint
RUN chmod +x /usr/local/bin/recon-entrypoint

# Default results location inside the container (bind a volume here).
ENV RECON_AI_RESULTS_DIR=/data/results
RUN mkdir -p /data/results

EXPOSE 8787
ENTRYPOINT ["recon-entrypoint"]
CMD ["python", "-m", "api.app"]
