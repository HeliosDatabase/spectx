FROM rust:1.95-bookworm AS builder
WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    libclang-dev \
    cmake \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . .
RUN cargo build --release --locked --bin spectx-proxy

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 spectx

COPY --from=builder /build/target/release/spectx-proxy /usr/local/bin/spectx-proxy
USER spectx
WORKDIR /home/spectx
EXPOSE 6432 8080
ENTRYPOINT ["/usr/local/bin/spectx-proxy"]
CMD ["--demo"]
