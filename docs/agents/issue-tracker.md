# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues. Use the `gh` CLI for
all operations. Infer the repo from `git remote -v`.

## Conventions

- **Create**: `gh issue create --title "..." --body "..."` (heredoc for multiline bodies).
- **Read**: `gh issue view <number> --json number,title,body,labels,comments ...`
- **List**: `gh issue list --state open --json number,title,body,labels,comments --jq ...`
  with `--label` / `--state` filters.
- **Comment**: `gh issue comment <number> --body "..."`
- **Labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Close**: `gh issue close <number> --comment "..."`

## Pull requests as a triage surface

No. PRs run on the normal review path, not through triage. Issues carry the
ticket state.

## Wayfinding operations

No wayfinding labels are used here.
