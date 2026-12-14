#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ARCH=""
VERSION=""
KERNEL_BIN=""
KERNEL_SRC=""
KERNEL_VERSION=""
PROC_VERSION=""
AGENT_BIN=""
MKE2FS_BIN="${MKE2FS_BIN:-}"
MKE2FS_VERSION=""
GPL_SOURCES_DIR=""
OUTPUT_DIR="${REPO_ROOT}/dist/guest-kit"
VERIFY_REPRODUCIBLE=0

usage() {
  cat <<'EOF'
Usage: build-kit.sh --arch <x86_64|aarch64> --version <ver> [options]

Options:
  --arch <arch>               Target architecture: x86_64 or aarch64
  --version <ver>             Kit version string (e.g. 0.7.0)
  --kernel <path>             Prebuilt kernel image (needs --kernel-version and --proc-version)
  --kernel-src <dir>          Linux kernel source tree (builds kernel if --kernel omitted)
  --kernel-version <ver>      Kernel version string (e.g. 7.1.0); read from the build with --kernel-src
  --proc-version <str>        Exact /proc/version string for manifest.json; read from the
                              build's generated headers with --kernel-src, and checked
                              against them when given
  --agent <path>              Prebuilt static musl axp-env-agent binary
  --mke2fs <path>             Prebuilt static mke2fs binary
  --mke2fs-version <ver>      mke2fs version string for SPDX SBOM
  --gpl-sources-dir <dir>     Directory of pinned GPL-2.0 source archives to stage
  --output-dir <dir>          Output directory (default: dist/guest-kit)
  --verify-reproducible       Build the kernel twice in separate build directories (with
                              --kernel-src) and assemble the kit twice, and require
                              byte-identical kernels, kits, SHA256SUMS and SBOMs
  -h, --help                  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --kernel) KERNEL_BIN="$2"; shift 2 ;;
    --kernel-src) KERNEL_SRC="$2"; shift 2 ;;
    --kernel-version) KERNEL_VERSION="$2"; shift 2 ;;
    --proc-version) PROC_VERSION="$2"; shift 2 ;;
    --agent) AGENT_BIN="$2"; shift 2 ;;
    --mke2fs) MKE2FS_BIN="$2"; shift 2 ;;
    --mke2fs-version) MKE2FS_VERSION="$2"; shift 2 ;;
    --gpl-sources-dir) GPL_SOURCES_DIR="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --verify-reproducible) VERIFY_REPRODUCIBLE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$ARCH" != "x86_64" && "$ARCH" != "aarch64" ]]; then
  echo "Invalid or missing --arch (expected x86_64 or aarch64)" >&2
  exit 2
fi

if [[ -z "$VERSION" ]]; then
  echo "Missing --version" >&2
  exit 2
fi

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct)"
  else
    SOURCE_DATE_EPOCH=0
  fi
fi
export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C

KERNEL_CONFIG="${SCRIPT_DIR}/config/kernel-${ARCH}.config"
if [[ ! -f "$KERNEL_CONFIG" ]]; then
  echo "Missing kernel config fragment: ${KERNEL_CONFIG}" >&2
  exit 1
fi

if [[ "$ARCH" == "x86_64" ]]; then
  KERNEL_FORMAT="bzImage"
  KARCH="x86_64"
  KERNEL_IMAGE_REL="arch/x86/boot/bzImage"
else
  KERNEL_FORMAT="Image"
  KARCH="arm64"
  KERNEL_IMAGE_REL="arch/arm64/boot/Image"
fi

if [[ -z "$MKE2FS_BIN" ]]; then
  if command -v mke2fs.static >/dev/null 2>&1; then
    MKE2FS_BIN="$(command -v mke2fs.static)"
  else
    echo "Missing static mke2fs: pass --mke2fs <path> or set MKE2FS_BIN" >&2
    exit 2
  fi
fi
if [[ ! -x "$MKE2FS_BIN" ]]; then
  echo "mke2fs binary is not executable: ${MKE2FS_BIN}" >&2
  exit 1
fi

if [[ -z "$MKE2FS_VERSION" ]]; then
  MKE2FS_VERSION="$("$MKE2FS_BIN" -V 2>&1 | head -n 1 | awk '{print $2}' || true)"
  MKE2FS_VERSION="${MKE2FS_VERSION:-unknown}"
fi

WORK_ROOT="$(mktemp -d)"
trap 'rm -rf "$WORK_ROOT"' EXIT

if [[ -z "$AGENT_BIN" ]]; then
  MUSL_TARGET="${ARCH}-unknown-linux-musl"
  cargo build --release --locked -p axp-env-agent --target "$MUSL_TARGET" --manifest-path "${REPO_ROOT}/Cargo.toml"
  AGENT_BIN="${REPO_ROOT}/target/${MUSL_TARGET}/release/axp-env-agent"
fi
if [[ ! -x "$AGENT_BIN" ]]; then
  echo "axp-env-agent binary is not executable: ${AGENT_BIN}" >&2
  exit 1
fi

AGENT_VERSION="$(awk -F'"' '/^version *=/{print $2; exit}' "${REPO_ROOT}/Cargo.toml")"
if [[ -f "${REPO_ROOT}/crates/axp-env-agent/Cargo.toml" ]]; then
  CRATE_VER="$(awk -F'"' '/^version *=/{print $2; exit}' "${REPO_ROOT}/crates/axp-env-agent/Cargo.toml" || true)"
  if [[ -n "$CRATE_VER" && "$CRATE_VER" != "version.workspace" ]]; then
    AGENT_VERSION="$CRATE_VER"
  fi
fi

build_kernel_from_src() {
  local src_dir="$1"
  local build_dir="$2"
  mkdir -p "$build_dir"

  export KBUILD_BUILD_TIMESTAMP="@${SOURCE_DATE_EPOCH}"
  export KBUILD_BUILD_USER="axp"
  export KBUILD_BUILD_HOST="reproducible"
  export KBUILD_BUILD_VERSION="1"

  local -a kmake_args=("ARCH=${KARCH}")
  if [[ "$ARCH" == "aarch64" && "$(uname -m)" != "aarch64" ]]; then
    kmake_args+=("CROSS_COMPILE=${CROSS_COMPILE:-aarch64-linux-gnu-}")
  elif [[ -n "${CROSS_COMPILE:-}" ]]; then
    kmake_args+=("CROSS_COMPILE=${CROSS_COMPILE}")
  fi

  make -C "$src_dir" O="$build_dir" "${kmake_args[@]}" defconfig
  "${src_dir}/scripts/kconfig/merge_config.sh" -m -O "$build_dir" "${build_dir}/.config" "$KERNEL_CONFIG"
  make -C "$src_dir" O="$build_dir" "${kmake_args[@]}" olddefconfig
  make -C "$src_dir" O="$build_dir" "${kmake_args[@]}" -j"$(nproc 2>/dev/null || echo 4)"
}

# Print the kernel's /proc/version line, built from the generated headers in the same
# format as `linux_banner` in init/version-timestamp.c. The agent reports /proc/version
# and check V2 compares it exactly with manifest.json (RFC 0008 §10).
kernel_proc_version() {
  local gen="$1/include/generated"
  local rel by host compiler ver
  rel="$(sed -n 's/^#define UTS_RELEASE "\(.*\)"$/\1/p' "${gen}/utsrelease.h")"
  by="$(sed -n 's/^#define LINUX_COMPILE_BY[[:space:]]*"\(.*\)"$/\1/p' "${gen}/compile.h")"
  host="$(sed -n 's/^#define LINUX_COMPILE_HOST[[:space:]]*"\(.*\)"$/\1/p' "${gen}/compile.h")"
  compiler="$(sed -n 's/^#define LINUX_COMPILER[[:space:]]*"\(.*\)"$/\1/p' "${gen}/compile.h")"
  ver="$(sed -n 's/^#define UTS_VERSION "\(.*\)"$/\1/p' "${gen}/utsversion.h")"
  if [[ -z "$rel" || -z "$by" || -z "$host" || -z "$compiler" || -z "$ver" ]]; then
    echo "Cannot read the kernel banner from ${gen}/{utsrelease,compile,utsversion}.h" >&2
    return 1
  fi
  printf 'Linux version %s (%s@%s) (%s) %s' "$rel" "$by" "$host" "$compiler" "$ver"
}

if [[ -z "$KERNEL_BIN" ]]; then
  if [[ -z "$KERNEL_SRC" ]]; then
    echo "Specify either --kernel <path> or --kernel-src <dir>" >&2
    exit 2
  fi
  KBUILD1="${WORK_ROOT}/kbuild1"
  build_kernel_from_src "$KERNEL_SRC" "$KBUILD1"
  KERNEL_BIN="${KBUILD1}/${KERNEL_IMAGE_REL}"
  built_version="$(cat "${KBUILD1}/include/config/kernel.release")"
  built_proc_version="$(kernel_proc_version "$KBUILD1")"
  if [[ -n "$KERNEL_VERSION" && "$KERNEL_VERSION" != "$built_version" ]]; then
    echo "--kernel-version ${KERNEL_VERSION} does not match the built kernel ${built_version}" >&2
    exit 1
  fi
  if [[ -n "$PROC_VERSION" && "$PROC_VERSION" != "$built_proc_version" ]]; then
    echo "--proc-version does not match the built kernel: ${built_proc_version}" >&2
    exit 1
  fi
  KERNEL_VERSION="$built_version"
  PROC_VERSION="$built_proc_version"

  if [[ "$VERIFY_REPRODUCIBLE" -eq 1 ]]; then
    KBUILD2="${WORK_ROOT}/kbuild2"
    build_kernel_from_src "$KERNEL_SRC" "$KBUILD2"
    cmp -s "$KERNEL_BIN" "${KBUILD2}/${KERNEL_IMAGE_REL}" || {
      echo "Reproducibility check failed: ${KERNEL_IMAGE_REL} differs between kernel builds" >&2
      exit 1
    }
    if [[ "$(kernel_proc_version "$KBUILD2")" != "$PROC_VERSION" ]]; then
      echo "Reproducibility check failed: kernel banner differs between kernel builds" >&2
      exit 1
    fi
  fi
else
  if [[ -z "$KERNEL_VERSION" || -z "$PROC_VERSION" ]]; then
    echo "A prebuilt --kernel needs --kernel-version and --proc-version (its exact /proc/version line)" >&2
    exit 2
  fi
fi

if [[ ! -f "$KERNEL_BIN" ]]; then
  echo "Kernel image not found: ${KERNEL_BIN}" >&2
  exit 1
fi
CONFIG_SHA256="$(sha256sum "$KERNEL_CONFIG" | awk '{print $1}')"
CREATED_ISO="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -r "${SOURCE_DATE_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ')"

assemble_kit() {
  local stage_dir="$1"
  local initrd_root="${stage_dir}/initramfs-root"
  local kit_dir="${stage_dir}/kit"
  mkdir -p "$initrd_root"/{dev,proc,sys,tmp,run,mnt,sbin,axp-boot} "$kit_dir"

  chmod 0755 "$initrd_root"/{dev,proc,sys,run,mnt,sbin,axp-boot}
  chmod 1777 "$initrd_root/tmp"

  cp "$AGENT_BIN" "${initrd_root}/init"
  chmod 0755 "${initrd_root}/init"

  cp "$MKE2FS_BIN" "${initrd_root}/sbin/mke2fs"
  chmod 0755 "${initrd_root}/sbin/mke2fs"

  find "$initrd_root" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} + 2>/dev/null || true

  (
    cd "$initrd_root"
    if cpio --help 2>&1 | grep -q -- '--reproducible'; then
      find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --reproducible --owner=+0:+0 --quiet | gzip -n -9 > "${kit_dir}/initramfs"
    else
      find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=+0:+0 --quiet | gzip -n -9 > "${kit_dir}/initramfs"
    fi
  )

  cp "$KERNEL_BIN" "${kit_dir}/kernel"
  chmod 0644 "${kit_dir}/kernel" "${kit_dir}/initramfs"

  cat > "${kit_dir}/manifest.json" <<EOF
{
  "kit_version": "${VERSION}",
  "arch": "${ARCH}",
  "kernel_format": "${KERNEL_FORMAT}",
  "proc_version": "${PROC_VERSION}",
  "agent_version": "${AGENT_VERSION}"
}
EOF
  chmod 0644 "${kit_dir}/manifest.json"

  (
    cd "$kit_dir"
    sha256sum kernel initramfs manifest.json > SHA256SUMS
  )
  chmod 0644 "${kit_dir}/SHA256SUMS"

  local tar_name="axp-env-guest-${VERSION}-${ARCH}.tar"
  tar \
    --sort=name \
    --mtime="@${SOURCE_DATE_EPOCH}" \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    -C "$kit_dir" \
    -cf "${stage_dir}/${tar_name}" \
    kernel initramfs manifest.json SHA256SUMS

  local kit_sha256
  kit_sha256="$(sha256sum "${stage_dir}/${tar_name}" | awk '{print $1}')"

  cat > "${stage_dir}/axp-env-guest-${VERSION}-${ARCH}.spdx.json" <<EOF
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "axp-env-guest-${VERSION}-${ARCH}",
  "documentNamespace": "https://github.com/ml-rust/axp/spdx/axp-env-guest-${VERSION}-${ARCH}-${kit_sha256}",
  "creationInfo": {
    "created": "${CREATED_ISO}",
    "creators": ["Tool: guest-kit/build-kit.sh"]
  },
  "packages": [
    {
      "name": "linux-kernel",
      "SPDXID": "SPDXRef-linux-kernel",
      "versionInfo": "${KERNEL_VERSION}",
      "downloadLocation": "https://cdn.kernel.org/pub/linux/kernel/",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only",
      "comment": "config=${KERNEL_CONFIG##*/} sha256=${CONFIG_SHA256}"
    },
    {
      "name": "axp-env-agent",
      "SPDXID": "SPDXRef-axp-env-agent",
      "versionInfo": "${AGENT_VERSION}",
      "downloadLocation": "https://github.com/ml-rust/axp",
      "licenseConcluded": "Apache-2.0",
      "licenseDeclared": "Apache-2.0"
    },
    {
      "name": "mke2fs",
      "SPDXID": "SPDXRef-mke2fs",
      "versionInfo": "${MKE2FS_VERSION}",
      "downloadLocation": "https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only"
    }
  ]
}
EOF
}

mkdir -p "$OUTPUT_DIR"
PASS1="${WORK_ROOT}/pass1"
mkdir -p "$PASS1"
assemble_kit "$PASS1"

TAR_NAME="axp-env-guest-${VERSION}-${ARCH}.tar"
SBOM_NAME="axp-env-guest-${VERSION}-${ARCH}.spdx.json"

if [[ "$VERIFY_REPRODUCIBLE" -eq 1 ]]; then
  PASS2="${WORK_ROOT}/pass2"
  mkdir -p "$PASS2"
  assemble_kit "$PASS2"

  cmp -s "${PASS1}/${TAR_NAME}" "${PASS2}/${TAR_NAME}" || {
    echo "Reproducibility check failed: ${TAR_NAME} differs between passes" >&2
    exit 1
  }
  cmp -s "${PASS1}/kit/SHA256SUMS" "${PASS2}/kit/SHA256SUMS" || {
    echo "Reproducibility check failed: SHA256SUMS differs between passes" >&2
    exit 1
  }
  cmp -s "${PASS1}/${SBOM_NAME}" "${PASS2}/${SBOM_NAME}" || {
    echo "Reproducibility check failed: ${SBOM_NAME} differs between passes" >&2
    exit 1
  }
  echo "Reproducible build verified (byte-identical): ${TAR_NAME}"
fi

cp "${PASS1}/${TAR_NAME}" "${OUTPUT_DIR}/${TAR_NAME}"
cp "${PASS1}/${SBOM_NAME}" "${OUTPUT_DIR}/${SBOM_NAME}"
cp "${PASS1}/kit/SHA256SUMS" "${OUTPUT_DIR}/SHA256SUMS"
cp "$KERNEL_CONFIG" "${OUTPUT_DIR}/${KERNEL_CONFIG##*/}"

if [[ -n "$GPL_SOURCES_DIR" ]]; then
  if [[ ! -d "$GPL_SOURCES_DIR" ]]; then
    echo "GPL sources directory not found: ${GPL_SOURCES_DIR}" >&2
    exit 1
  fi
  mkdir -p "${OUTPUT_DIR}/gpl-sources"
  shopt -s nullglob
  gpl_files=("${GPL_SOURCES_DIR}"/*)
  shopt -u nullglob
  if [[ "${#gpl_files[@]}" -eq 0 ]]; then
    echo "GPL sources directory is empty: ${GPL_SOURCES_DIR}" >&2
    exit 1
  fi
  for f in "${gpl_files[@]}"; do
    if [[ -f "$f" ]]; then
      cp "$f" "${OUTPUT_DIR}/gpl-sources/$(basename "$f")"
    fi
  done
fi
echo "Built ${OUTPUT_DIR}/${TAR_NAME}"
