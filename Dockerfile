# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web ./
RUN npm run build

WORKDIR /src/web-glass
COPY web-glass/package.json web-glass/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web-glass ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=1.8.6
ARG COMMIT=unknown
ARG BUILT_AT=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend /src/internal/webui/static ./internal/webui/static

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X github.com/ceozero/cdt-management-go/internal/version.Version=${VERSION} -X github.com/ceozero/cdt-management-go/internal/version.Commit=${COMMIT} -X github.com/ceozero/cdt-management-go/internal/version.BuiltAt=${BUILT_AT}" \
    -o /out/cdt-management ./cmd/cdt-management

FROM alpine:3.21 AS runtime
ARG VERSION=1.8.6
ARG COMMIT=unknown
ARG BUILT_AT=unknown

RUN apk add --no-cache ca-certificates \
    && adduser -D -u 10001 -h /home/cdt -s /sbin/nologin cdt \
    && mkdir -p /data /app \
    && chown -R cdt:cdt /data /app

ENV CDT_DATA_DIR=/data \
    CDT_LISTEN_PORT=8080 \
    TZ=Asia/Shanghai

WORKDIR /app
COPY --from=builder /out/cdt-management /app/cdt-management

VOLUME ["/data"]
EXPOSE 8080

LABEL org.opencontainers.image.title="CDT-Management-Go" \
      org.opencontainers.image.description="阿里云 CDT 抢占实例保活与联合换班控制台 (Go Edition)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILT_AT}" \
      org.opencontainers.image.source="https://github.com/ceozero/cdt-management-go" \
      cn.cdt-management.version="${VERSION}"

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/cdt-management", "healthcheck"]

STOPSIGNAL SIGTERM

ENTRYPOINT ["/app/cdt-management"]
