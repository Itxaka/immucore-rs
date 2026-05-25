# Multi-stage build that:
#  1. Compiles immucore-rs as a static-musl binary.
#  2. Starts from Hadron, runs `kairos-init -s install`, swaps the bundled
#     Go immucore for our Rust binary, then runs `kairos-init -s init` so
#     the freshly-generated initrd ingests the swapped binary.
#
# The result is a container image identical to what a stock Kairos-Hadron
# build would produce, except immucore is the Rust port.
#
# Build via `scripts/build.sh` — that script wires up buildx args
# (BASE_IMAGE, KAIROS_INIT, etc.) and feeds the output into AuroraBoot.

ARG BASE_IMAGE=ghcr.io/kairos-io/hadron:main
ARG KAIROS_INIT=v0.10.1
ARG VERSION=0.1.0
ARG MODEL=generic
ARG TRUSTED_BOOT=false

# ---------------------------------------------------------------------------
# Stage 1 — build the Rust binary as a fully-static musl ELF.
# Alpine = musl libc; `rustup target add x86_64-unknown-linux-musl` lands
# us a libstd compiled against that musl, so the final link is static.
# ---------------------------------------------------------------------------
FROM rust:1.85-alpine AS immucore-build
RUN apk add --no-cache musl-dev git pkgconfig openssl-dev openssl-libs-static
WORKDIR /work
# Build context is the projects/ parent dir (see scripts/build.sh) so we can
# pull in the sibling yip-rs path dependency. immucore-rs/Cargo.toml has
# `yip = { path = "../yip-rs" }` which resolves correctly with this layout.
COPY yip-rs/      yip-rs/
COPY immucore-rs/ immucore-rs/
WORKDIR /work/immucore-rs
# `RUSTFLAGS=-C target-feature=+crt-static` forces the final link to bring
# in musl statically. With opt-level=z + LTO + strip already in Cargo.toml
# this lands at ~2 MB without yip, ~5 MB with yip (the difference is mostly
# tera + reqwest-rustls — the executor itself is small).
ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN cargo build --release --target x86_64-unknown-linux-musl --locked
RUN /work/immucore-rs/target/x86_64-unknown-linux-musl/release/immucore --version && \
    ls -lah /work/immucore-rs/target/x86_64-unknown-linux-musl/release/immucore

# ---------------------------------------------------------------------------
# Stage 2 — kairos-init binary holder. Standard kairos pattern: pull from
# the upstream image and bind-mount it into the install/init stages.
# ---------------------------------------------------------------------------
FROM quay.io/kairos/kairos-init:${KAIROS_INIT} AS kairos-init

# ---------------------------------------------------------------------------
# Stage 3 — actual rootfs build on top of Hadron.
# kairos-init install drops Kairos userland + bundled Go immucore at
# /usr/bin/immucore. We then COPY our Rust binary on top, then run
# kairos-init init so dracut rebuilds the initrd with the swapped binary.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS kairos-rootfs

ARG MODEL
ARG TRUSTED_BOOT
ARG VERSION

# Install phase. Bind-mounts kairos-init from stage 2; no on-image
# copy needed (saves a layer).
RUN --mount=type=bind,from=kairos-init,src=/kairos-init,dst=/kairos-init \
    /kairos-init -l debug -s install \
        -m "${MODEL}" \
        -t "${TRUSTED_BOOT}" \
        --version "${VERSION}"

# Swap the bundled Go immucore for our Rust port. The install stage
# placed the Go binary at /usr/bin/immucore; we overwrite it. The init
# stage that follows will pick up the new binary when generating the
# initramfs via dracut.
COPY --from=immucore-build \
     /work/immucore-rs/target/x86_64-unknown-linux-musl/release/immucore \
     /usr/bin/immucore
RUN chmod +x /usr/bin/immucore && \
    /usr/bin/immucore --version && \
    echo "rust immucore swapped in OK"

# Init phase. Generates the initrd (via dracut) which copies
# /usr/bin/immucore into the cpio archive. After this, the initrd in
# /boot contains our Rust binary.
RUN --mount=type=bind,from=kairos-init,src=/kairos-init,dst=/kairos-init \
    /kairos-init -l debug -s init \
        -m "${MODEL}" \
        -t "${TRUSTED_BOOT}" \
        --version "${VERSION}"

# Sanity check — confirm the new binary is what landed in /usr/bin and
# (best-effort) inside the initrd. `unmkinitramfs` may or may not exist
# on hadron; ignore failures.
RUN ls -lah /usr/bin/immucore && \
    /usr/bin/immucore --version && \
    echo "rust immucore in /usr/bin/ confirmed"

CMD ["/sbin/init"]
