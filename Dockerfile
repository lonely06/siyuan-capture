# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm AS builder

ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}

WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY web ./web

ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/siyuan-capture ./cmd/siyuan-capture && \
    mkdir -m 0700 /out/data

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="siyuan-capture" \
      org.opencontainers.image.description="Lightweight self-hosted multi-channel capture service for SiYuan Note" \
      org.opencontainers.image.version="0.2.0" \
      org.opencontainers.image.source="https://github.com/lonely06/siyuan-capture" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY --from=builder /out/siyuan-capture /app/siyuan-capture
COPY --from=builder --chown=1000:1000 /out/data /data

# Align default UID:GID with official b3log/siyuan container & fnOS storage permissions
USER 1000:1000

EXPOSE 8090

ENV SIYUAN_CAPTURE_BIND_ADDR=0.0.0.0:8090 \
    SIYUAN_CAPTURE_DATA_DIR=/data \
    TZ=Asia/Shanghai

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/siyuan-capture", "healthcheck"]

ENTRYPOINT ["/app/siyuan-capture"]
CMD ["serve"]
