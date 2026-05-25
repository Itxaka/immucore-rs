#!/usr/bin/env bash
#
# Build a Kairos-Hadron image with the Rust immucore swapped in,
# turn it into a bootable ISO via AuroraBoot, and boot it under qemu.
#
# Phases:
#   1. docker buildx build  → kairos-immucore-rs:dev (OCI image)
#   2. auroraboot build-iso → build/kairos-immucore-rs.iso
#   3. qemu-system-x86_64   → boots the ISO in a VM
#
# Each phase can be skipped via the matching SKIP_* env var or
# --only=<phase>. Run `./build.sh --help` for the flag list.

set -euo pipefail

# ---------------------------------------------------------------------------
# Knobs
# ---------------------------------------------------------------------------
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build}"

IMAGE_TAG="${IMAGE_TAG:-kairos-immucore-rs:dev}"
BASE_IMAGE="${BASE_IMAGE:-ghcr.io/kairos-io/hadron:main}"
KAIROS_INIT_TAG="${KAIROS_INIT_TAG:-v0.10.1}"
MODEL="${MODEL:-generic}"
TRUSTED_BOOT="${TRUSTED_BOOT:-false}"
KAIROS_VERSION="${KAIROS_VERSION:-0.1.0-rs}"

AURORABOOT_TAG="${AURORABOOT_TAG:-v0.20.1}"
ISO_NAME="${ISO_NAME:-kairos-immucore-rs}"

QEMU_MEM="${QEMU_MEM:-4G}"
QEMU_CPUS="${QEMU_CPUS:-4}"
QEMU_ACCEL="${QEMU_ACCEL:-kvm}"
QEMU_DISPLAY="${QEMU_DISPLAY:-none}"  # set to "gtk" or "sdl" if you want a window

SKIP_BUILD="${SKIP_BUILD:-0}"
SKIP_ISO="${SKIP_ISO:-0}"
SKIP_QEMU="${SKIP_QEMU:-0}"

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
usage: $0 [--only=build|iso|qemu] [--no-build|--no-iso|--no-qemu]
          [--keep-disk] [--help]

Env-var overrides (all optional):
    IMAGE_TAG=${IMAGE_TAG}
    BASE_IMAGE=${BASE_IMAGE}
    KAIROS_INIT_TAG=${KAIROS_INIT_TAG}
    MODEL=${MODEL}
    TRUSTED_BOOT=${TRUSTED_BOOT}
    KAIROS_VERSION=${KAIROS_VERSION}
    AURORABOOT_TAG=${AURORABOOT_TAG}
    ISO_NAME=${ISO_NAME}
    QEMU_MEM=${QEMU_MEM}
    QEMU_CPUS=${QEMU_CPUS}
    QEMU_ACCEL=${QEMU_ACCEL}     (use "tcg" if no /dev/kvm)
    QEMU_DISPLAY=${QEMU_DISPLAY} ("none", "gtk", "sdl")
    BUILD_DIR=${BUILD_DIR}
EOF
}

KEEP_DISK=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --only=build) SKIP_ISO=1; SKIP_QEMU=1 ;;
        --only=iso)   SKIP_BUILD=1; SKIP_QEMU=1 ;;
        --only=qemu)  SKIP_BUILD=1; SKIP_ISO=1 ;;
        --no-build)   SKIP_BUILD=1 ;;
        --no-iso)     SKIP_ISO=1 ;;
        --no-qemu)    SKIP_QEMU=1 ;;
        --keep-disk)  KEEP_DISK=1 ;;
        --help|-h)    usage; exit 0 ;;
        *) echo "unknown flag: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

mkdir -p "$BUILD_DIR"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Phase 1 — build the OCI image
# ---------------------------------------------------------------------------
if [[ "$SKIP_BUILD" != "1" ]]; then
    log "building $IMAGE_TAG from $BASE_IMAGE (kairos-init $KAIROS_INIT_TAG, model=$MODEL)"
    # Build context is the projects/ parent dir so the Dockerfile can COPY
    # both immucore-rs/ and the sibling yip-rs/ (immucore-rs depends on
    # yip-rs as a path dependency).
    PARENT_DIR="$(cd "$REPO_ROOT/.." && pwd)"
    cd "$PARENT_DIR"
    DOCKER_BUILDKIT=1 docker build \
        --file "$REPO_ROOT/scripts/Dockerfile" \
        --tag "$IMAGE_TAG" \
        --build-arg BASE_IMAGE="$BASE_IMAGE" \
        --build-arg KAIROS_INIT="$KAIROS_INIT_TAG" \
        --build-arg MODEL="$MODEL" \
        --build-arg TRUSTED_BOOT="$TRUSTED_BOOT" \
        --build-arg VERSION="$KAIROS_VERSION" \
        .
else
    log "skipping image build (assuming $IMAGE_TAG already exists)"
fi

# ---------------------------------------------------------------------------
# Phase 2 — build the bootable ISO via AuroraBoot
# ---------------------------------------------------------------------------
ISO_PATH="$BUILD_DIR/${ISO_NAME}.iso"
if [[ "$SKIP_ISO" != "1" ]]; then
    log "building ISO via AuroraBoot $AURORABOOT_TAG → $ISO_PATH"
    docker run --rm \
        -v "$BUILD_DIR":/output \
        -v /var/run/docker.sock:/var/run/docker.sock \
        "quay.io/kairos/auroraboot:$AURORABOOT_TAG" \
        build-iso \
            --output /output \
            --override-name "$ISO_NAME" \
            "$IMAGE_TAG"
    [[ -f "$ISO_PATH" ]] || die "ISO not found at $ISO_PATH after build"
    log "ISO ready: $(ls -lah "$ISO_PATH" | awk '{print $5, $9}')"
else
    log "skipping ISO build"
fi

# ---------------------------------------------------------------------------
# Phase 3 — boot under qemu
# ---------------------------------------------------------------------------
if [[ "$SKIP_QEMU" != "1" ]]; then
    [[ -f "$ISO_PATH" ]] || die "no ISO at $ISO_PATH — run phase 2 first"

    DISK_PATH="$BUILD_DIR/${ISO_NAME}-disk.qcow2"
    if [[ "$KEEP_DISK" != "1" || ! -f "$DISK_PATH" ]]; then
        log "creating fresh 20G qcow2 at $DISK_PATH"
        rm -f "$DISK_PATH"
        qemu-img create -f qcow2 "$DISK_PATH" 20G >/dev/null
    else
        log "reusing existing disk $DISK_PATH (--keep-disk)"
    fi

    if [[ "$QEMU_ACCEL" == "kvm" && ! -e /dev/kvm ]]; then
        log "no /dev/kvm — falling back to TCG (slow)"
        QEMU_ACCEL=tcg
    fi
    ACCEL_FLAG=()
    case "$QEMU_ACCEL" in
        kvm) ACCEL_FLAG=(-enable-kvm -cpu host) ;;
        tcg) ACCEL_FLAG=(-accel tcg -cpu max) ;;
        *)   ACCEL_FLAG=(-accel "$QEMU_ACCEL") ;;
    esac

    OVMF_CODE="${OVMF_CODE:-}"
    for cand in \
        /usr/share/edk2/x64/OVMF_CODE.4m.fd \
        /usr/share/OVMF/OVMF_CODE.fd \
        /usr/share/ovmf/x64/OVMF_CODE.fd \
        /usr/share/edk2-ovmf/OVMF_CODE.fd \
        /usr/share/qemu/edk2-x86_64-code.fd; do
        [[ -z "$OVMF_CODE" && -f "$cand" ]] && OVMF_CODE="$cand"
    done

    UEFI_FLAGS=()
    if [[ -n "$OVMF_CODE" ]]; then
        log "booting UEFI via $OVMF_CODE"
        UEFI_FLAGS=(
            -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
        )
    else
        log "no OVMF firmware found — booting BIOS (UKI tests need UEFI; install edk2-ovmf for that)"
    fi

    log "starting qemu (mem=$QEMU_MEM cpus=$QEMU_CPUS accel=$QEMU_ACCEL display=$QEMU_DISPLAY)"
    log "console redirected to stdio; ^A x to quit, ^A c for monitor"
    exec qemu-system-x86_64 \
        "${ACCEL_FLAG[@]}" \
        -m "$QEMU_MEM" \
        -smp "$QEMU_CPUS" \
        -machine q35 \
        "${UEFI_FLAGS[@]}" \
        -drive "file=$DISK_PATH,if=virtio,format=qcow2" \
        -cdrom "$ISO_PATH" \
        -boot d \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0 \
        -nographic \
        -display "$QEMU_DISPLAY" \
        -serial mon:stdio
else
    log "skipping qemu boot"
fi

log "done"
