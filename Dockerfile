# Stage 1: Build the Mobile-First React SPA into web/dist
FROM node:22-alpine AS web-builder

WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Stage 2: Build the static Go single binary with embedded web/dist
FROM golang:1.27.4-alpine AS go-builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY policies/ ./policies/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vexguard ./cmd/vexguard

# Stage 3: Minimal non-root runtime image
FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
    && addgroup -S vexguard \
    && adduser -S -G vexguard -h /app vexguard \
    && mkdir -p /app /data \
    && chown -R vexguard:vexguard /app /data

WORKDIR /app
COPY --from=go-builder --chown=vexguard:vexguard /out/vexguard /app/vexguard
COPY --chown=vexguard:vexguard policies/ /app/policies/

USER vexguard

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/app/vexguard", "serve", "--addr", ":8080", "--db", "/data/vexguard.db", "--policies", "/app/policies"]
