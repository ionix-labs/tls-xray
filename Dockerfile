# syntax=docker/dockerfile:1

# Optional fast multi-arch packaging stage used by release CI with natively compiled
# CO-RE binaries (built on native ubuntu-24.04 / ubuntu-24.04-arm runners with host BTF).
FROM ubuntu:24.04 AS prebuilt
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libelf1t64 \
        zlib1g \
        libzstd1 \
    && rm -rf /var/lib/apt/lists/*
COPY dist-bin/${TARGETARCH}/tls-xray /usr/local/bin/tls-xray
RUN chmod 0755 /usr/local/bin/tls-xray
USER 0
EXPOSE 9464
ENTRYPOINT ["/usr/local/bin/tls-xray"]
CMD ["--help"]

# Stage 1: Build CO-RE eBPF + Rust binary from source (supports linux/amd64 and linux/arm64).
FROM rust:1-bookworm AS builder
ARG TARGETARCH
ARG TLS_XRAY_VMLINUX_H=""
ENV PATH="/usr/sbin:${PATH}"
ENV TLS_XRAY_VMLINUX_H="${TLS_XRAY_VMLINUX_H}"
RUN apt-get update && apt-get install -y --no-install-recommends \
        bpftool \
        clang \
        libelf-dev \
        llvm \
        pkg-config \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/* \
    && rustup component add rustfmt
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY bpf ./bpf
COPY src ./src
RUN cargo build --release --locked

# Stage 2 (default): Minimal runtime image preserving UID 0 for CAP_BPF / CAP_PERFMON.
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libelf1 \
        libzstd1 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/tls-xray /usr/local/bin/tls-xray
RUN chmod 0755 /usr/local/bin/tls-xray
USER 0
EXPOSE 9464
ENTRYPOINT ["/usr/local/bin/tls-xray"]
CMD ["--help"]
