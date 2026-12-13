#!/usr/bin/env bash
# Stamp workspace package and internal dependency versions from a release tag.
#
#   scripts/ci/stamp_version.sh <version>       # e.g. 0.1.0, 0.1.0-beta.2
#
# Rewrites `[workspace.package] version` in the root Cargo.toml and pins all
# `[workspace.dependencies]` `axp-*` entries to `=<version>` when `<version>`
# differs from the current workspace crate versions.
#
# Only a prerelease tag changes anything. release-validate.yml has already
# proved the tag's base version matches all workspace manifests, so for `v0.1.0`
# this is a no-op and for `v0.1.0-beta.2` it appends the suffix. Re-running a
# release stage is idempotent.

set -euo pipefail

VERSION="${1:?usage: stamp_version.sh <version>}"

METADATA=$(cargo metadata --no-deps --format-version=1)
CRATES=(axp-proto axp-codemode axp-sandbox axp-core axp-transport axp-studio axp-client axp-env-agent axp-env-vm axp-env-vz axp-env-hcs axp-cli axp-env-oci)

ALL_MATCH=true
CURRENT_VERSION=""
for crate in "${CRATES[@]}"; do
    CUR=$(jq -r --arg name "$crate" '.packages[] | select(.name == $name) | .version' <<< "$METADATA")
    if [[ -z "$CURRENT_VERSION" ]]; then
        CURRENT_VERSION="$CUR"
    fi
    if [[ "$CUR" != "$VERSION" ]]; then
        ALL_MATCH=false
    fi
done

if [[ "$ALL_MATCH" == true ]]; then
    echo "Versions already $VERSION — nothing to stamp."
    exit 0
fi

# Rewrite [workspace.package] version in root Cargo.toml.
perl -i -pe '
    if (/^\[workspace\.package\]/) { $in_pkg = 1 }
    elsif (/^\[/) { $in_pkg = 0 }
    if ($in_pkg && /^version\s*=\s*"/) {
        s/^version\s*=\s*"[^"]*"/version = "'"$VERSION"'"/;
        $in_pkg = 0;
    }
' Cargo.toml

# A prerelease satisfies no caret requirement on its base version, so internal
# workspace dependencies carry the exact `=<version>` pin.
perl -i -pe '
    if (/^\[workspace\.dependencies\]/) { $in_deps = 1 }
    elsif (/^\[/) { $in_deps = 0 }
    if ($in_deps && /^axp-[a-z-]+\s*=/) {
        s/(version\s*=\s*)"[^"]*"/$1"='"$VERSION"'"/;
    }
' Cargo.toml

echo "Stamped workspace version: $CURRENT_VERSION -> $VERSION"
