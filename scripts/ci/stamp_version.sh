#!/usr/bin/env bash
# Stamp workspace package and internal dependency versions from release versions.
#
#   scripts/ci/stamp_version.sh <stable_version> [internal_version]
#
# Supports RFC 0010 §10's two version lines:
#   - Stable crates: axp-proto, axp-client, axp-cli -> <stable_version>
#   - Internal 0.x crates: axp-core, axp-transport, axp-sandbox, axp-codemode,
#     axp-studio, axp-env-* (excluding publish = false crates like
#     axp-conformance) -> <internal_version>
#
# When [internal_version] is omitted, all publishable crates are stamped with
# <stable_version> for backward compatibility. Re-running is idempotent.

set -euo pipefail

STABLE_VERSION="${1:?usage: stamp_version.sh <stable_version> [internal_version]}"
INTERNAL_VERSION="${2:-$STABLE_VERSION}"

METADATA=$(cargo metadata --no-deps --format-version=1)

is_stable_crate() {
    case "$1" in
        axp-proto|axp-client|axp-cli) return 0 ;;
        *) return 1 ;;
    esac
}

for crate in axp-proto axp-client axp-cli; do
    if ! jq -e --arg name "$crate" '.packages[] | select(.name == $name)' <<< "$METADATA" > /dev/null; then
        echo "::error::Stable crate '$crate' not found in cargo metadata"
        exit 1
    fi
done

mapfile -t PUBLISHABLE_CRATES < <(
    jq -r '.packages[] | select(.publish == null or (.publish | length) > 0) | .name' <<< "$METADATA"
)

ALL_MATCH=true
for crate in "${PUBLISHABLE_CRATES[@]}"; do
    CUR=$(jq -r --arg name "$crate" '.packages[] | select(.name == $name) | .version' <<< "$METADATA")
    if is_stable_crate "$crate"; then
        TARGET="$STABLE_VERSION"
    else
        TARGET="$INTERNAL_VERSION"
    fi
    if [[ "$CUR" != "$TARGET" ]]; then
        ALL_MATCH=false
    fi
done

if [[ "$ALL_MATCH" == true ]]; then
    echo "Versions already match (stable=${STABLE_VERSION}, internal=${INTERNAL_VERSION}) — nothing to stamp."
    exit 0
fi

# Rewrite [workspace.package] version in root Cargo.toml to the internal version
# (inherited by internal crates using `version.workspace = true`).
INTERNAL_VERSION="$INTERNAL_VERSION" perl -i -pe '
    if (/^\[workspace\.package\]/) { $in_pkg = 1 }
    elsif (/^\[/) { $in_pkg = 0 }
    if ($in_pkg && /^version\s*=\s*"/) {
        s/^version\s*=\s*"[^"]*"/version = "$ENV{INTERNAL_VERSION}"/;
        $in_pkg = 0;
    }
' Cargo.toml

# Stamp crate manifests where needed (explicit versions, or stable crates
# diverging from [workspace.package] when two version lines are active).
for crate in "${PUBLISHABLE_CRATES[@]}"; do
    MANIFEST=$(jq -r --arg name "$crate" '.packages[] | select(.name == $name) | .manifest_path' <<< "$METADATA")
    if is_stable_crate "$crate"; then
        if [[ "$STABLE_VERSION" != "$INTERNAL_VERSION" ]]; then
            TARGET_VER="$STABLE_VERSION" perl -i -pe '
                if (/^\[package\]/) { $in_pkg = 1 }
                elsif (/^\[/) { $in_pkg = 0 }
                if ($in_pkg && /^version(?:\.workspace\s*=\s*true|\s*=\s*"[^"]*")/) {
                    s/^version(?:\.workspace\s*=\s*true|\s*=\s*"[^"]*")/version = "$ENV{TARGET_VER}"/;
                    $in_pkg = 0;
                }
            ' "$MANIFEST"
        else
            TARGET_VER="$STABLE_VERSION" perl -i -pe '
                if (/^\[package\]/) { $in_pkg = 1 }
                elsif (/^\[/) { $in_pkg = 0 }
                if ($in_pkg && /^version\s*=\s*"/) {
                    s/^version\s*=\s*"[^"]*"/version = "$ENV{TARGET_VER}"/;
                    $in_pkg = 0;
                }
            ' "$MANIFEST"
        fi
    else
        TARGET_VER="$INTERNAL_VERSION" perl -i -pe '
            if (/^\[package\]/) { $in_pkg = 1 }
            elsif (/^\[/) { $in_pkg = 0 }
            if ($in_pkg && /^version\s*=\s*"/) {
                s/^version\s*=\s*"[^"]*"/version = "$ENV{TARGET_VER}"/;
                $in_pkg = 0;
            }
        ' "$MANIFEST"
    fi
done

# Pin [workspace.dependencies] axp-* entries to exact `=<version>` per group so
# prereleases and 0.x crates resolve deterministically on crates.io.
STABLE_VERSION="$STABLE_VERSION" INTERNAL_VERSION="$INTERNAL_VERSION" perl -i -pe '
    if (/^\[workspace\.dependencies\]/) { $in_deps = 1 }
    elsif (/^\[/) { $in_deps = 0 }
    if ($in_deps && /^(axp-[a-z0-9-]+)\s*=/) {
        my $dep = $1;
        my $v = ($dep eq "axp-proto" || $dep eq "axp-client" || $dep eq "axp-cli")
            ? $ENV{STABLE_VERSION}
            : $ENV{INTERNAL_VERSION};
        s/(version\s*=\s*)"[^"]*"/$1"=$v"/;
    }
' Cargo.toml

echo "Stamped workspace versions: stable=${STABLE_VERSION}, internal=${INTERNAL_VERSION}"
