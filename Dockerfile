# Multi-stage build: both binaries are pure Go (modernc.org/sqlite), so no
# libc or CGO is needed anywhere. Migrations are embedded in the binaries.

FROM golang:1.27-alpine AS build
WORKDIR /src

# Module deps in their own layer so source-only rebuilds skip the download.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/api ./cmd/api && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/bootstrap ./cmd/bootstrap

FROM alpine:3.22
RUN adduser -D -H -u 10001 authz && \
    mkdir -p /data && \
    chown authz:authz /data

COPY --from=build /out/api /out/bootstrap /usr/local/bin/

USER authz
WORKDIR /data
EXPOSE 9876

# CMD (not ENTRYPOINT) so `docker compose run --rm authz bootstrap -new-key`
# works directly. -bootstrap creates the root tenant on first start only and
# logs the first API key once; see README.
CMD ["api", "-bootstrap", "-addr=0.0.0.0:9876", "-db=/data/store.db"]
