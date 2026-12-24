#!/usr/bin/env bash
#
# Keeps one open issue, labelled `security-audit`, for as long as the weekly
# Actions audit fails. GitHub's own "Run failed" email looks like every other
# CI failure and is easy to clear away with them; an open issue stays on the
# repository until the audit passes again.
#
#   audit-issue.sh open    audit failed: open the issue, or comment on the open one
#   audit-issue.sh close   audit passed: close the open issue, if there is one
#
# Needs GH_TOKEN with `issues: write`, and the GITHUB_* variables Actions sets.
# `open` reads what the audit found from AUDIT_SUMMARY.

set -euo pipefail

LABEL=security-audit
# Written into the body of every issue this script opens. The label alone is
# not proof: someone could put it on an unrelated issue by hand.
MARKER='<!-- security-audit-tracker -->'
RUN_URL="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
export GH_REPO="$GITHUB_REPOSITORY"

# Open issues this script created, oldest first, one number per line.
open_issues() {
    MARKER="$MARKER" gh issue list --label "$LABEL" --state open --limit 1000 \
        --json number,body \
        --jq 'map(select((.body // "") | contains(env.MARKER))) | sort_by(.number) | .[].number'
}

case "${1:-}" in
    open)
        summary=$(printf '%s\n' "${AUDIT_SUMMARY:-}" | sed '/^[[:space:]]*$/d')
        # The audit says what's wrong on lines starting "Found" or "Some".
        headline=$(printf '%s\n' "$summary" | sed -n 's/^Found //p; s/^Some /some /p' | sed 's/:$//' \
            | paste -sd '|' | sed 's/|/, and /g')
        headline=${headline:-it stopped before the lookup}

        body=$(mktemp)
        {
            echo "The weekly Actions audit failed on \`$GITHUB_REF_NAME\` ($(date -u +%Y-%m-%d))."
            echo
            echo '```'
            printf '%s\n' "${summary:-(no summary was captured)}"
            echo '```'
            echo
            echo "The run: $RUN_URL"
            echo
            echo "Usual fix: on a branch from \`dev\`, change the Action's commit hash and version in"
            echo '`.github/workflows/` to a fixed release, and check that'
            echo '`.github/scripts/audit-actions.sh` is clean. This issue closes itself the next time'
            echo 'the audit passes on `main`.'
            echo
            echo "$MARKER"
        } > "$body"

        gh label create "$LABEL" --color B60205 --force \
            --description 'The weekly Actions audit is failing'

        number=$(open_issues | head -n 1)
        if [ -n "$number" ]; then
            gh issue comment "$number" --body-file "$body"
        else
            title="Actions audit failing: $headline"
            gh issue create --title "$title" --label "$LABEL" --body-file "$body" \
                --assignee "$GITHUB_REPOSITORY_OWNER" \
                || gh issue create --title "$title" --label "$LABEL" --body-file "$body"
        fi
        ;;
    close)
        for number in $(open_issues); do
            gh issue close "$number" --comment "The Actions audit passes again: $RUN_URL"
        done
        ;;
    *)
        echo "usage: $0 open|close" >&2
        exit 2
        ;;
esac
