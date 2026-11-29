#!/usr/bin/env bash
set -euo pipefail
issue=$(gh api "repos/$REPO/issues/$N")
author=$(jq -r .user.login <<<"$issue")
author_type=$(jq -r .user.type <<<"$issue")
type=$(jq -r '.type.name // ""' <<<"$issue")
state=$(jq -r .state <<<"$issue")
perm=$(gh api "repos/$REPO/collaborators/$author/permission" --jq .permission 2>/dev/null || echo none)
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
