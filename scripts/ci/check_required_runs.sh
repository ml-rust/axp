#!/usr/bin/env bash
# Refuse a tag unless every required workflow ran for it and its latest run passed.
#
#   gh api --paginate "repos/<repo>/actions/runs?head_sha=<sha>&per_page=100" \
#     | scripts/ci/check_required_runs.sh <tag> <workflow-path>...
#
# Reads the pages of the run list on stdin. A run counts only when it was
# started by a push of <tag>. For each required workflow the script takes the
# newest run: the highest run number, then the highest attempt. A rerun is a
# new attempt of the same run, and the list reports the attempt that ran last,
# so a rerun that passes replaces the failed attempt before it.
#
# The script exits non-zero when a required workflow has no run, when its
# newest run is still running, or when it ended in anything but success
# (failure, cancelled, timed_out, skipped, ...). One passing run of another
# workflow never covers for it.
#
# Workflows that another workflow calls, such as ci.yml and audit.yml inside
# release-prepare.yml, have no run of their own. Their result is part of the
# caller's conclusion, so name the caller.

set -euo pipefail

TAG="${1:?usage: check_required_runs.sh <tag> <workflow-path>... < runs.json}"
shift
if [[ $# -eq 0 ]]; then
    echo "::error::check_required_runs.sh needs at least one workflow path"
    exit 2
fi

RUNS="$(cat)"
if [[ -z "$RUNS" ]]; then
    echo "::error::The run list on stdin is empty"
    exit 2
fi

failed=0
for path in "$@"; do
    # `path` can carry an `@<ref>` suffix. Compare the file name only.
    verdict="$(jq -rs --arg path "$path" --arg tag "$TAG" '
        [ .[].workflow_runs[]?
          | select((.path | sub("@.*$"; "")) == $path
                   and .event == "push"
                   and .head_branch == $tag) ]
        | sort_by([.run_number, .run_attempt])
        | last
        | if . == null then "missing"
          elif .status != "completed" then "unfinished \(.id) \(.status)"
          elif .conclusion != "success" then "failed \(.id) \(.conclusion)"
          else "ok \(.id) \(.run_attempt)" end
    ' <<< "$RUNS")"

    case "$verdict" in
        missing)
            echo "::error::No run of ${path} exists for ${TAG} on this commit."
            failed=1
            ;;
        unfinished*)
            echo "::error::The newest run of ${path} for ${TAG} has not finished (${verdict#unfinished })."
            failed=1
            ;;
        failed*)
            echo "::error::The newest run of ${path} for ${TAG} did not succeed (${verdict#failed })."
            failed=1
            ;;
        ok*)
            echo "${path}: run ${verdict#ok } passed."
            ;;
        *)
            echo "::error::Unexpected result for ${path}: ${verdict}"
            failed=1
            ;;
    esac
done

exit "$failed"
