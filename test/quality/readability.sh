#!/bin/sh
# Readability gate (doc/CODING_STYLE.md): compare this checkout with the
# target branch and fail when the change crosses a limit.
#
#   readability.sh hard   fail on a hard limit crossed (the blocking check)
#   readability.sh soft   fail on any limit crossed, and post or update the
#                         pull request comment when PR_NUMBER and a token are set
#
# Environment:
#   READABILITY_BASE  commit to compare against; empty or all zeros means the
#                     merge base with origin/master
#   PR_NUMBER         pull request number (soft only: enables the comment)
#   READABILITY_TOKEN API token for the comment (bot account); falls back to
#                     FORGEJO_TOKEN
#   RUN_URL           job log URL linked from the comment
#
# The base tree is checked out as a git worktree under .zig-cache, which the
# report skips and .gitignore already covers.
set -eu

LEVEL=${1:?usage: readability.sh soft|hard}
case "$LEVEL" in soft|hard) ;; *) echo "readability.sh: level must be soft or hard" >&2; exit 2 ;; esac

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
BASE_DIR=.zig-cache/readability-base
MARKDOWN=.zig-cache/readability-comment.md

base=${READABILITY_BASE:-}
if [ -z "$base" ] || [ "$base" = "0000000000000000000000000000000000000000" ]; then
    git fetch --quiet origin master
    base=$(git merge-base HEAD FETCH_HEAD)
else
    base=$(git merge-base HEAD "$base")
fi
echo "readability: comparing $(git rev-parse --short HEAD) against base $(git rev-parse --short "$base")"

if [ -e "$BASE_DIR" ]; then
    git worktree remove --force "$BASE_DIR"
fi
git worktree add --quiet --detach "$BASE_DIR" "$base"

zig build quality-report-install
status=0
./zig-out/bin/quality-report src lib tools --base "$BASE_DIR" --fail-on "$LEVEL" \
    --markdown "$MARKDOWN" --run-url "${RUN_URL:-}" || status=$?

git worktree remove --force "$BASE_DIR"

if [ "$LEVEL" = soft ] && [ -n "${PR_NUMBER:-}" ]; then
    triggered=no
    [ "$status" -ne 0 ] && triggered=yes
    php test/quality/readability_comment.php "$PR_NUMBER" "$MARKDOWN" "$triggered" ||
        echo "readability: the pull request comment step failed (reason above); the verdict stands"
fi

if [ "$status" -ne 0 ]; then
    echo
    echo "readability: the $LEVEL check FAILED; see the report above and doc/CODING_STYLE.md"
fi
exit "$status"
