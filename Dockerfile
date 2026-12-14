FROM rust:1-trixie AS rust
WORKDIR /src
COPY engine/Cargo.toml engine/Cargo.lock ./
RUN touch lib.rs && cargo build --locked --release
COPY engine/lib.rs .
RUN touch lib.rs && cargo build --locked --release

FROM golang:1.27-trixie AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
RUN --mount=type=cache,target=/root/.cache/go-build go build github.com/caddyserver/caddy/v2/modules/standard
COPY --from=rust /src/target/release/libwaf.a /usr/local/lib/
COPY assets/ ./assets/
COPY *.go config/rules.txt ./
RUN --mount=type=cache,target=/root/.cache/go-build go test ./... && go build -ldflags="-s -w" -o /caddy .

FROM builder AS benchmark
RUN --mount=type=cache,target=/root/.cache/go-build go test -bench=. -benchmem -count=3

FROM debian:trixie-slim
LABEL org.opencontainers.image.title="The WAF" \
      org.opencontainers.image.description="Caddy reverse proxy with compiled Wirefilter request rules"
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /caddy /usr/bin/
COPY Caddyfile /etc/caddy/
COPY --chown=65534:65534 config/ /etc/caddy/policy/
RUN chown 65534:65534 /etc/caddy/policy
USER 65534:65534
ENV XDG_CONFIG_HOME=/tmp/config XDG_DATA_HOME=/tmp/data
RUN caddy validate --config /etc/caddy/Caddyfile
EXPOSE 8080
ENTRYPOINT ["caddy"]
CMD ["run","--config","/etc/caddy/Caddyfile"]
