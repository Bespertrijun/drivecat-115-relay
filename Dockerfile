# syntax=docker/dockerfile:1

# ---- build: static, cgo-free binary (modernc.org/sqlite is pure Go) ----
FROM golang:1.25-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
RUN go build -trimpath -ldflags="-s -w" -o /out/relay ./cmd/relay \
 && mkdir -p /out/data

# ---- runtime: empty image, non-root, data on a volume ----
FROM scratch
COPY --from=build /out/relay /relay
COPY --from=build --chown=65532:65532 /out/data /data
ENV LISTEN_ADDR=:8080 \
    DB_PATH=/data/relay.db
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["/relay", "-healthcheck"]
ENTRYPOINT ["/relay"]
