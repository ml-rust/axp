FROM debian:bookworm-20250428-slim

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    LC_ALL=C

RUN apt-get update && apt-get install -y --no-install-recommends \
    bc \
    bison \
    ca-certificates \
    cpio \
    curl \
    e2fsprogs \
    flex \
    gcc \
    gcc-aarch64-linux-gnu \
    libelf-dev \
    libssl-dev \
    make \
    musl-tools \
    python3 \
    tar \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
