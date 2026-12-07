#!/usr/bin/env bash
set -euo pipefail
issue=$(gh api "repos/$REPO/issues/$N")
author=$(jq -r .user.login <<<"$issue")
author_type=$(jq -r .user.type <<<"$issue")
type=$(jq -r '.type.name // ""' <<<"$issue")
state=$(jq -r .state <<<"$issue")
# non-collaborators get "read", so an error here is a real failure, not "not staff"
perm=$(gh api "repos/$REPO/collaborators/$author/permission" --jq .permission)
case "$perm" in
  admin|maintain|write) staff=true ;;
  *) staff=false ;;
esac
# staff Epics are planning items; a non-staff "Epic" gets triaged and reclassified
if [[ "$author" == *"[bot]" || "$author_type" == Bot || "$state" != open || ( "$type" == Epic && "$staff" == true ) ]]; then
  echo "skipping: author=$author type=$type state=$state" >> "$GITHUB_STEP_SUMMARY"
  echo "skip=true" >> "$GITHUB_OUTPUT"
  exit 0
fi
# shortcut: per-author cap against issue spam; the spend limit on the Anthropic workspace is the real ceiling.
# a maintainer's manual dispatch is never capped (GITHUB_EVENT_NAME is the caller's event)
if [[ "$staff" != true && "$GITHUB_EVENT_NAME" != workflow_dispatch ]]; then
  since=$(date -u -d '-1 day' +%Y-%m-%dT%H:%M:%SZ)
  recent=$(gh api -X GET search/issues -f q="repo:$REPO is:issue author:$author created:>=$since" --jq .total_count)
  if (( recent > 3 )); then
    echo "skipping: $author opened $recent issues in the last day" >> "$GITHUB_STEP_SUMMARY"
    echo "skip=true" >> "$GITHUB_OUTPUT"
    exit 0
  fi
fi
# earlier clarification rounds = our own comments carrying the questions marker
rounds=$(gh api --paginate "repos/$REPO/issues/$N/comments" \
  --jq '[.[] | select(.user.login == "github-actions[bot]" and ((.body // "") | contains("<!-- issue-ai:questions -->")))] | length' \
  | awk '{s+=$1} END{print s+0}')
{
  echo "skip=false"
  echo "is_staff=$staff"
  echo "current_type=$type"
  echo "rounds=$rounds"
} >> "$GITHUB_OUTPUT"
