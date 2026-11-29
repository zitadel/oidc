#!/usr/bin/env bash
set -euo pipefail
sanitize() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/\[/\\[/g; s/@/@\xe2\x80\x8b/g'; }
v() { jq -r "$1" <<<"$VERDICT"; }

outcome=$(v .outcome)
case "$outcome" in
  reproduced) headline="Reproduced" ;;
  reproduced_with_fixes) headline="Reproduced, with fixes to the steps" ;;
  not_reproduced) headline="Not reproduced" ;;
  gave_up) headline="Could not attempt automatically" ;;
  *) echo "unexpected outcome: $outcome" >&2; exit 1 ;;
esac

body="<!-- issue-ai:repro -->"$'\n'"### Automated reproduction attempt: $headline"$'\n\n'"$(v '.reason // "" | .[:3000]' | sanitize)"
fixes=$(v '.fixes | map("- " + .) | join("\n") | .[:3000]' | sanitize)
if [[ -n "$fixes" ]]; then body+=$'\n\n'"**Fixes applied to the steps:**"$'\n'"$fixes"; fi
# code goes into a fenced block: only strip fences and neutralise @mentions
code=$(v '.code // "" | .[:6000]' | sed 's/```//g; s/@/@\xe2\x80\x8b/g')
if [[ -n "$code" ]]; then body+=$'\n\n```go\n'"$code"$'\n```'; fi

{
  echo "## Issue AI repro for #$N (dry_run=$DRY_RUN)"
  echo "- outcome: $outcome"
  echo "- comment:"
  echo
  # shellcheck disable=SC2001 # per-line quote prefix, not a plain substitution
  sed 's/^/> /' <<<"$body"
} >> "$GITHUB_STEP_SUMMARY"
if [[ "$DRY_RUN" == true ]]; then exit 0; fi

gh issue comment "$N" -R "$REPO" --body-file - <<<"$body" >/dev/null
if [[ "$outcome" == reproduced* ]]; then
  gh api -X POST "repos/$REPO/issues/$N/labels" -f 'labels[]=reproduced' >/dev/null
fi
gh api -X DELETE "repos/$REPO/issues/$N/labels/repro" >/dev/null 2>&1 || true
