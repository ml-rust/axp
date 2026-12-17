#!/usr/bin/env bash
# Compare the public API of every published library crate with its last release.
#
#   scripts/ci/semver_check.sh report    # pull requests
#   scripts/ci/semver_check.sh enforce   # release tags
#
# The release commit sets the versions, so a pull request still carries the
# version of the last release. In `report` mode a break in such a crate is a
# warning that names the version step that the next release needs. A crate whose
# version is already higher must fit its new version, in both modes.
#
# In `enforce` mode every crate must fit its version. A crate that keeps a
# version that crates.io already has must not have changed since the last release
# tag, because the release skips it. That needs the full git history.
#
# axp-cli is a program and has no Rust API (RFC 0010 section 10), so only the
# second rule covers it.
#
# For a 0.x crate, a "major" step is a new minor version, such as 0.10 to 0.11.
#
# The script fails when crates.io gives no usable answer. Only a 404 means that
# a crate was never published.
#
# Needs cargo, cargo-semver-checks, curl, git and jq.

set -euo pipefail

MODE="${1:-}"
if [[ "$MODE" != report && "$MODE" != enforce ]]; then
    echo "::error::usage: semver_check.sh report|enforce"
    exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Print the newest full release of a crate that is not yanked, or nothing when
# the crate was never published.
last_release() {
    local crate="$1" status
    status="$(curl -sS --retry 5 --retry-all-errors --max-time 60 \
        -H 'User-Agent: axp-ci (github.com/ml-rust/axp)' \
        -o "$WORK/index" -w '%{http_code}' \
        "https://index.crates.io/${crate:0:2}/${crate:2:2}/${crate}")" || status="none"
    case "$status" in
        200) ;;
        404) return 0 ;;
        *)
            echo "::error::crates.io gave no answer for ${crate} (HTTP ${status})" >&2
            return 1
            ;;
    esac
    jq -rs '[ .[] | select(.yanked | not) | .vers | select(test("^[0-9]+\\.[0-9]+\\.[0-9]+$")) ]
            | sort_by(split(".") | map(tonumber)) | last // empty' "$WORK/index"
}

METADATA="$(cargo metadata --no-deps --format-version=1)"
jq -r '.packages[]
       | select(.publish == null or (.publish | length) > 0)
       | "\(.name) \(.version) \(.manifest_path | sub("/Cargo.toml$"; ""))"' <<< "$METADATA" > "$WORK/crates"
test -s "$WORK/crates"

LAST_TAG=""
if [[ "$MODE" == enforce ]]; then
    LAST_TAG="$(git tag -l 'v*' --sort=-v:refname --no-contains HEAD | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n1 || true)"
fi

failed=0
while read -r crate version dir <&3; do
    baseline="$(last_release "$crate")"
    if [[ -z "$baseline" ]]; then
        echo "::notice::${crate} was never published. Nothing to compare."
        continue
    fi

    if [[ "$MODE" == enforce && "$version" == "$baseline" && -n "$LAST_TAG" ]] \
        && ! git diff --quiet "$LAST_TAG" HEAD -- "$dir"; then
        echo "::error::${crate} changed since ${LAST_TAG}, but its version ${version} is already published. Raise the version."
        failed=1
    fi

    if [[ "$crate" == axp-cli ]]; then
        continue
    fi

    echo "::group::${crate} ${version} against ${baseline}"
    code=0
    cargo semver-checks check-release -p "$crate" --baseline-version "$baseline" 2>&1 \
        | tee "$WORK/log" || code=$?
    echo "::endgroup::"
    if [[ "$code" -eq 0 ]]; then
        continue
    fi
    need="$(sed -n 's/.*semver requires new \(major\|minor\) version.*/\1/p' "$WORK/log" | head -n1)"
    if [[ -z "$need" ]]; then
        echo "::error::cargo semver-checks could not compare ${crate} with ${baseline}."
        failed=1
    elif [[ "$MODE" == report && "$version" == "$baseline" ]]; then
        echo "::warning::${crate} has API changes since ${baseline} that need a new ${need} version in the next release."
    else
        echo "::error::${crate} ${version} is too low. The API changes since ${baseline} need a new ${need} version."
        failed=1
    fi
done 3< "$WORK/crates"

exit "$failed"
