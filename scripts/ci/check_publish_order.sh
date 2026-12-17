#!/usr/bin/env bash
# Check a crates.io publish order against the workspace.
#
#   cargo metadata --no-deps --format-version=1 \
#     | scripts/ci/check_publish_order.sh <crate>...
#
# Reads `cargo metadata` on stdin. The crates on the command line are the
# publish order. The script exits non-zero when:
#   - a publishable workspace crate is missing from the list, or listed twice
#   - the list names a crate that is not publishable
#   - a crate comes before a workspace crate it depends on
#
# A dependency counts when it carries a version requirement, which includes
# optional, build and dev dependencies. cargo publish resolves all of them
# against the registry. A dependency with only a path has no requirement, and
# cargo removes it from the published manifest.

set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "::error::usage: check_publish_order.sh <crate>... < metadata.json"
    exit 2
fi

ORDER_JSON="$(printf '%s\n' "$@" | jq -R . | jq -s .)"

ERRORS="$(jq -r --argjson order "$ORDER_JSON" '
    [ .packages[]
      | select(.publish == null or (.publish | length) > 0) ] as $pub
    | ($pub | map(.name)) as $names
    | ($order | to_entries | map({key: .value, value: .key}) | from_entries) as $index
    | (
        ( $order | group_by(.) | map(select(length > 1) | .[0])
          | .[] | "listed twice: \(.)" ),
        ( ($order - $names)[] | "not a publishable workspace crate: \(.)" ),
        ( ($names - $order)[] | "missing from the order: \(.)" ),
        ( $pub[]
          | . as $p
          | select($index[$p.name] != null)
          | $p.dependencies[]
          | select(.req != "*" and (.name as $n | $names | index($n)) != null)
          | select($index[.name] != null and $index[.name] >= $index[$p.name])
          | "\($p.name) depends on \(.name) but is listed before it" )
      )
' )" || { echo "::error::Cannot read the cargo metadata on stdin"; exit 2; }

if [[ -n "$ERRORS" ]]; then
    while IFS= read -r line; do
        echo "::error::Publish order: ${line}"
    done <<< "$ERRORS"
    exit 1
fi

echo "Publish order covers every publishable crate and respects dependencies."
