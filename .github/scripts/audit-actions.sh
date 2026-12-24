#!/usr/bin/env bash
#
# Looks up every GitHub Action the workflows use in GitHub's advisory list, by the version
# in the comment beside its commit hash, once it has checked that the hash is that version's.
# GitHub itself raises no security alert for an action pinned to a hash, so without this a
# fix would only be noticed as an ordinary update.
#
#   audit-actions.sh [FOLDER]    FOLDER: the workflows, .github/workflows if not given
#
# Exits 0 when there's none, 1 when there are some, 2 when there are none but not every
# action could be checked. What it found, and what went wrong, is on stdout. Needs GH_TOKEN;
# any token that can read will do.

set -euo pipefail

folder=${1:-"$(dirname "$0")/../workflows"}
found=()
problems=()

# Asks GitHub's API. A few tries, so a moment's trouble there isn't reported as a problem here.
ask() {
    local try reply
    for try in 1 2 3; do
        [ "$try" = 1 ] || sleep "${AUDIT_RETRY_SECONDS:-10}"
        # Printed only once it worked: on an error gh writes GitHub's reply to stdout.
        if reply=$(gh api --method GET "$@"); then
            printf '%s\n' "$reply"
            return
        fi
    done
    return 1
}

advisories() {
    ask /advisories -f ecosystem=actions -f per_page=100 -f "affects=$1" --jq "$2"
}

# One action: owner/name, the hash, the tag its comment names.
check() {
    local name=$1 hash=$2 tag=$3 commit spelling spellings listed advisory
    if ! commit=$(ask "repos/$name/commits/refs/tags/$tag" --jq .sha); then
        problems+=("$name: GitHub didn't say which commit $tag is")
    elif [ "$commit" != "$hash" ]; then
        problems+=("$name: the hash $hash isn't $tag, which is $commit")
    fi

    # With a version, the list only answers to its own spelling of a name (Azure/, not
    # azure/). Without one it answers to any, so that is asked first.
    if ! spellings=$(advisories "$name" '.[].vulnerabilities[].package.name'); then
        problems+=("$name: GitHub's advisory list didn't answer")
        return
    fi
    while IFS= read -r spelling; do
        [ "${spelling,,}" = "${name,,}" ] || continue
        if ! listed=$(advisories "$spelling@${tag#v}" '.[] | select(.withdrawn_at == null)
            | "\(.ghsa_id) (\(.severity)) \(.html_url)"'); then
            problems+=("$name: GitHub's advisory list didn't answer")
            continue
        fi
        while IFS= read -r advisory; do
            [ -z "$advisory" ] || found+=("$name $tag: $advisory")
        done <<< "$listed"
    done <<< "$(printf '%s\n' "$name" "$spellings" | sort -u)"
}

# Any line with a `uses` key in its usual spellings, so one that can't be read is reported.
# -a and tr: grep would leave out a line with a stray byte, and YAML also ends one at a \r.
# All three parts of the version are needed: the list takes "v3" for 3.0.0.
uses='(^|[^[:alnum:]_-])uses["'\'']?[[:space:]]*:'
pinned='^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]+([[:alnum:]_.-]+/[[:alnum:]_.-]+)(/[^@[:space:]]*)?@([0-9a-f]{40})[[:space:]]+#[[:space:]]*(v?[0-9]+\.[0-9]+\.[0-9]+)[[:space:]]*$'
if ! lines=$(grep -arhE --include='*.yml' --include='*.yaml' "$uses" "$folder" | tr '\r' '\n'); then
    problems+=("no actions found in $folder, or not all of it could be read")
fi
actions=()
while IFS= read -r line; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ $line =~ $pinned ]]; then
        # The advisory list goes by the repository, so an action's folder is left out.
        actions+=("${BASH_REMATCH[2]} ${BASH_REMATCH[4]} ${BASH_REMATCH[5]}")
    else
        problems+=("no commit hash with its full version in: ${line#"${line%%[![:space:]]*}"}")
    fi
done <<< "$lines"
if [ ${#actions[@]} -gt 0 ]; then
    distinct=$(printf '%s\n' "${actions[@]}" | sort -u)
    while read -r name hash tag; do
        check "$name" "$hash" "$tag"
    done <<< "$distinct"
fi

if [ ${#found[@]} -gt 0 ]; then
    [ ${#found[@]} = 1 ] && what='security advisory' || what='security advisories'
    echo "Found ${#found[@]} $what affecting the pinned GitHub Actions:"
    printf '%s\n' "${found[@]}"
fi
if [ ${#problems[@]} -gt 0 ]; then
    echo "Some pinned GitHub Actions couldn't be checked:"
    printf '%s\n' "${problems[@]}"
fi
[ ${#found[@]} -eq 0 ] || exit 1
[ ${#problems[@]} -eq 0 ] || exit 2
echo "No security advisories for the pinned GitHub Actions."
