#!/usr/bin/env bash
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
mkdir -p "$RUNNER_TEMP/issue-ai"
issue=$(gh api "repos/$REPO/issues/$N")
author=$(jq -r .user.login <<<"$issue")
{
  jq -r '"# " + .title + "\n\n" + (.body // "")' <<<"$issue"
  # only the author's answers and our questions: other commenters are not vetted by the maintainer who labelled
  gh api --paginate "repos/$REPO/issues/$N/comments" | jq -r --arg a "$author" \
    '.[] | select(.user.login == $a or (.user.login == "github-actions[bot]" and ((.body // "") | contains("<!-- issue-ai:questions -->")))) |"\n---\n" + .user.login + ":\n" + (.body // "")'
} | tr -d '\r' > "$RUNNER_TEMP/issue-ai/issue.md"
ver=$(awk '/^### Version/{f=1;next} /^###/{f=0} f' "$RUNNER_TEMP/issue-ai/issue.md" | semver)
ref=""
if [[ -n "$ver" ]]; then
  for cand in "v$ver" "$ver"; do
    if gh api "repos/$REPO/git/ref/tags/$cand" --silent 2>/dev/null; then ref=$cand; break; fi
  done
fi
echo "ref=$ref" >> "$GITHUB_OUTPUT"
echo "reported version: ${ver:-none}, tag: ${ref:-none}"
