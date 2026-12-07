#!/usr/bin/env bash
# Sets the issue-approved commit status on PRs: pr-issue-gate.sh [--issue N] [PR...]
# env: GH_TOKEN, REPO; optional APPROVED_LABELS (space-separated, default "accepted"), DRY_RUN=1 (print, don't post)
set -euo pipefail
dir=$(dirname "$0")
read -ra labels <<<"${APPROVED_LABELS:-accepted}"
approved=$(jq -cn '$ARGS.positional' --args "${labels[@]}")
url="https://github.com/$REPO/blob/main/CONTRIBUTING.md#submitting-a-pull-request-pr"
comment="<!-- pr-issue-gate -->
Thanks for the pull request! This repository asks for an issue before code: open or find one that describes the change, \
wait until a maintainer adds the \`accepted\` label or assigns the issue to you, then link it here with \`Closes #<number>\` \
in the description or via the Development sidebar. The \`issue-approved\` check updates automatically. \
See [Submitting a pull request]($url)."
gql() { gh api graphql -F owner="${REPO%/*}" -F name="${REPO#*/}" -F n="$2" -f query="query(\$owner:String!,\$name:String!,\$n:Int!){ repository(owner:\$owner,name:\$name){ $1 } }" "${@:3}"; }

if [[ "${1:-}" == --issue ]]; then
  # open PRs that would close the issue (closing keywords or Development sidebar)
  mapfile -t prs < <(gql 'issue(number:$n){ closedByPullRequestsReferences(first:20, includeClosedPrs:false){ nodes{ number } } }' "$2" \
    --jq '.data.repository.issue.closedByPullRequestsReferences.nodes[].number')
  shift 2
  set -- "${prs[@]}" "$@"
fi

for n in "$@"; do
  pr=$(gql 'pullRequest(number:$n){ state headRefOid author{ login __typename }
    closingIssuesReferences(first:10){ nodes{ number state repository{ nameWithOwner }
      labels(first:50){ nodes{ name } } assignees(first:20){ nodes{ login } } } } }' "$n" --jq .data.repository.pullRequest)
  [[ $(jq -r .state <<<"$pr") == OPEN ]] || continue
  author=$(jq -r .author.login <<<"$pr")
  staff=false
  if [[ $(jq -r .author.__typename <<<"$pr") != Bot && "$author" != *"[bot]" ]]; then
    # non-collaborators get "read", so an error here is a real failure, not "not staff"
    case $(gh api "repos/$REPO/collaborators/$author/permission" --jq .permission) in admin|maintain|write) staff=true ;; esac
  fi
  IFS=$'\t' read -r state desc < <(jq -r --arg repo "$REPO" --argjson staff "$staff" --argjson approved "$approved" -f "$dir/pr-issue-gate.jq" <<<"$pr")
  echo "PR #$n: $state — $desc" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  [[ -z "${DRY_RUN:-}" ]] || continue
  gh api "repos/$REPO/statuses/$(jq -r .headRefOid <<<"$pr")" -f state="$state" -f context=issue-approved -f description="$desc" -f target_url="$url" >/dev/null
  [[ $state == failure ]] || continue
  # one comment per PR: our own earlier comments carry the marker
  posted=$(gh api --paginate "repos/$REPO/issues/$n/comments" \
    --jq '[.[] | select(.user.login == "github-actions[bot]" and ((.body // "") | contains("<!-- pr-issue-gate -->")))] | length' \
    | awk '{s+=$1} END{print s+0}')
  (( posted > 0 )) || gh api "repos/$REPO/issues/$n/comments" -f body="$comment" >/dev/null
done
