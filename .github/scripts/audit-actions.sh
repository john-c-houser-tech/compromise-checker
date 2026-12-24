#!/usr/bin/env bash
#
# Looks up every GitHub Action the workflows use in GitHub's advisory list, by the version
# in the comment beside its commit hash. GitHub itself raises no security alert for an
# action pinned to a hash, so without this a fix would only be noticed as an ordinary
# update.
#
#   audit-actions.sh [FOLDER]    FOLDER: the workflows, .github/workflows if not given
#
# Exits 0 when there's none, 1 when there are some, 2 when it couldn't be checked. What it
# found, or what went wrong, is on stdout. Needs GH_TOKEN; any token that can read will do.

set -euo pipefail

folder=${1:-"$(dirname "$0")/../workflows"}

stop() {
    echo "The pinned GitHub Actions couldn't be checked: $1"
    exit 2
}

# A few tries, so a moment's trouble at GitHub isn't reported as a problem here.
advisories() {
    local try listed
    for try in 1 2 3; do
        [ "$try" = 1 ] || sleep "${AUDIT_RETRY_SECONDS:-10}"
        # The advisory list knows an action by its repository: owner/name, with no folder.
        # Printed only once it worked: on an error gh writes GitHub's reply to stdout.
        if listed=$(gh api --method GET /advisories -f ecosystem=actions -f per_page=100 \
            -f "affects=$1@$2" --jq '.[] | select(.withdrawn_at == null)
                | "\(.ghsa_id) (\(.severity)) \(.html_url)"'); then
            printf '%s\n' "$listed"
            return
        fi
    done
    return 1
}

pinned='uses:[[:space:]]*([[:alnum:]_.-]+/[[:alnum:]_.-]+)[^@[:space:]]*@[0-9a-f]{40}[[:space:]]+#[[:space:]]*v?([0-9]+(\.[0-9]+)*)[[:space:]]*$'
actions=()
while IFS= read -r line; do
    [[ $line =~ $pinned ]] || stop "no commit hash with its version in: ${line#"${line%%[![:space:]]*}"}"
    actions+=("${BASH_REMATCH[1]} ${BASH_REMATCH[2]}")
done < <(grep -rhE --include='*.yml' --include='*.yaml' \
    '^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*[^.[:space:]]' "$folder")
[ ${#actions[@]} -gt 0 ] || stop "no actions found in $folder"

count=0
found=''
while read -r name version; do
    listed=$(advisories "$name" "$version") || stop "GitHub's advisory list didn't answer for $name"
    while IFS= read -r advisory; do
        [ -n "$advisory" ] || continue
        count=$((count + 1))
        found+="$name $version: $advisory"$'\n'
    done <<< "$listed"
done < <(printf '%s\n' "${actions[@]}" | sort -u)

if [ "$count" -gt 0 ]; then
    [ "$count" = 1 ] && what='security advisory' || what='security advisories'
    printf 'Found %d %s affecting the pinned GitHub Actions:\n%s' "$count" "$what" "$found"
    exit 1
fi
echo "No security advisories for the pinned GitHub Actions."
