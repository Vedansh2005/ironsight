# Container image for ironsight: the agent binary, the built dashboard and the default rules.
#
#   docker build -t ironsight .
#   docker run --rm --privileged --pid=host \
#     -v /sys/kernel/tracing:/sys/kernel/tracing:ro -v /etc/passwd:/etc/passwd:ro \
#     -p 127.0.0.1:9090:9090 ironsight
#
# --privileged: loading eBPF programs needs CAP_BPF/CAP_PERFMON (and more on older kernels).
# --pid=host:   see and enrich every process on the host, not just the container's.
# tracefs:      the agent reads tracepoint layouts from it at startup.
# /etc/passwd:  turn the host's user IDs into names.

FROM node:22-bookworm-slim AS dashboard
WORKDIR /src
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

FROM rust:1-bookworm AS agent
RUN apt-get update && apt-get install -y --no-install-recommends zstd && rm -rf /var/lib/apt/lists/* \
 && rustup toolchain install nightly --profile minimal --component rust-src \
 && curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-$(uname -m)-unknown-linux-musl.tar.zst" \
    | tar --zstd -x -C /usr/local/cargo/bin
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=agent /src/target/release/ironsight /usr/local/bin/ironsight
COPY --from=dashboard /src/dist /usr/share/ironsight/dashboard
COPY rules /etc/ironsight/rules
COPY deploy/ironsight.toml /etc/ironsight/ironsight.toml
EXPOSE 9090
ENTRYPOINT ["ironsight", "--config", "/etc/ironsight/ironsight.toml"]
