# Stage 1: Build Go recon binaries
FROM golang:1.23-bookworm AS go-builder

ENV CGO_ENABLED=0
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest && \
    go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest && \
    go install -v github.com/d3mondev/puredns/v2@latest && \
    go install -v github.com/tomnomnom/assetfinder@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/tomnomnom/waybackurls@latest

# Stage 2: Minimal Python runtime
FROM python:3.12-slim-bookworm

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl libpcap0.8 && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 10001 reconx

COPY --from=go-builder /go/bin/* /usr/local/bin/

WORKDIR /app
COPY reconx.py reconx_web.py ./
COPY ui ./ui

RUN mkdir -p /data/recon_out && chown -R reconx:reconx /app /data

USER reconx

ENV RECONX_HOST=0.0.0.0 \
    RECONX_PORT=8088 \
    RECONX_OUTPUT=/data/recon_out \
    PYTHONUNBUFFERED=1

EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8088/healthz || exit 1

ENTRYPOINT ["python3", "/app/reconx_web.py"]
