# syntax=docker/dockerfile:1

# ---- build stage ----
FROM golang:1.27-bookworm AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=0.1.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/skillguard ./cmd/skillguard

# ---- runtime stage ----
FROM debian:bookworm-slim

ARG VERSION=0.1.0
LABEL org.opencontainers.image.title="SkillGuard" \
      org.opencontainers.image.description="Self-hosted registry, verifier, trust scanner and sandboxed runner for AI agent skills" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"

# bash, python3 and coreutils let example skills run inside the container;
# curl is used for the container healthcheck; CA certificates enable outbound TLS.
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash python3 coreutils curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin skillguard \
    && mkdir -p /data \
    && chown skillguard:skillguard /data \
    && chmod 700 /data

COPY --from=build /out/skillguard /usr/local/bin/skillguard

USER skillguard
VOLUME ["/data"]
EXPOSE 8080
ENV HOME=/data

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/v1/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/skillguard"]
CMD ["server", "--addr", ":8080", "--data-dir", "/data"]
