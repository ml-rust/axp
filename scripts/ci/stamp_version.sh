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
# Both versions can carry a pre-release suffix, such as 1.0.0-rc.1 and
# 0.11.0-rc.1. The stamp also pins each axp-* entry in [workspace.dependencies]
# to `=<version>` of its line.
#
# A pre-release stamp changes the version of the workspace crates, so the
# workspace entries of Cargo.lock go stale. Run `cargo update --workspace` before
# a `--locked` build. It changes only those entries.
#
# When [internal_version] is omitted, all publishable crates are stamped with
# <stable_version>. Re-running is idempotent. The script always runs every
# step, so the dependency pins are right even when the manifests already
# carry the right versions. At the end it reads the versions back and fails when
# a crate or a pin does not have the version it must have.
#
# Needs bash, cargo, jq and perl. It runs on bash 3.2 (macOS) and on Git Bash
# (Windows).

set -euo pipefail

STABLE_VERSION="${1:?usage: stamp_version.sh <stable_version> [internal_version]}"
INTERNAL_VERSION="${2:-$STABLE_VERSION}"

# jq on Windows ends each line with CRLF. The carriage return would become part of
# the crate name and the path.
jq_lines() {
    jq -r "$@" | tr -d '\r'
}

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

# bash 3.2 has no mapfile. Read the names line by line.
PUBLISHABLE_CRATES=()
while IFS= read -r crate; do
    PUBLISHABLE_CRATES+=("$crate")
done < <(
    jq_lines '.packages[] | select(.publish == null or (.publish | length) > 0) | .name' <<< "$METADATA"
)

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
    MANIFEST=$(jq_lines --arg name "$crate" '.packages[] | select(.name == $name) | .manifest_path' <<< "$METADATA")
    if [[ ! -f "$MANIFEST" ]]; then
        echo "::error::Manifest of crate '$crate' not found at '$MANIFEST'"
        exit 1
    fi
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

# perl reports a missed line or file with exit code 0, so read the result back.
STAMPED=$(cargo metadata --no-deps --format-version=1)
STAMP_ERRORS=0
for crate in "${PUBLISHABLE_CRATES[@]}"; do
    if is_stable_crate "$crate"; then
        WANTED="$STABLE_VERSION"
    else
        WANTED="$INTERNAL_VERSION"
    fi
    FOUND=$(jq_lines --arg name "$crate" '.packages[] | select(.name == $name) | .version' <<< "$STAMPED")
    if [[ "$FOUND" != "$WANTED" ]]; then
        echo "::error::Crate '$crate' has version '$FOUND' after the stamp, expected '$WANTED'"
        STAMP_ERRORS=1
    fi
    # Every requirement on this crate in the workspace must be the exact pin. A
    # dev-dependency with only a path has no version (`*`), and `cargo publish`
    # leaves it out.
    while IFS= read -r req; do
        if [[ "$req" != "=$WANTED" ]]; then
            echo "::error::A dependency on '$crate' asks for '$req' after the stamp, expected '=$WANTED'"
            STAMP_ERRORS=1
        fi
    done < <(
        jq_lines --arg name "$crate" \
            '[.packages[].dependencies[] | select(.name == $name and .path != null)
                | select((.kind == "dev" and .req == "*") | not) | .req] | unique | .[]' \
            <<< "$STAMPED"
    )
done
if [[ "$STAMP_ERRORS" -ne 0 ]]; then
    exit 1
fi

echo "Stamped workspace versions: stable=${STABLE_VERSION}, internal=${INTERNAL_VERSION}"
