#!/usr/bin/env bash
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
: "${ISSUE_AI_KEY:?secret ISSUE_AI_KEY is not set}"
VERDICT=$(base64 -d <<<"$SEALED_VERDICT" | openssl enc -d -aes-256-cbc -pbkdf2 -pass env:ISSUE_AI_KEY) # see seal.sh

safety=$(v .safety)
next=$(v .next)
type=$(v .type)
labels=()
remove_labels=()
comment=()
new_type=""
is_dup=false

case "$safety" in
  suspicious)
    next=stop
    ;;
  security_report)
    comment+=("This issue looks like it may describe a security vulnerability. Please do not disclose details publicly: report it as described in https://github.com/zitadel/zitadel/blob/main/SECURITY.md. A maintainer will follow up.")
    next=stop
    ;;
  ok)
    case "$type" in
      Bug|Enhancement|Task) ;;
      *) echo "unexpected type: $type" >&2; exit 1 ;;
    esac
    if [[ "$IS_STAFF" != true && "$type" == Task ]]; then
      next=human
    # re-triage after questions keeps the type: by then the first run or a maintainer decided it
    # (a manual dispatch with no question rounds still retypes)
    elif [[ "$ROUNDS" -eq 0 && "$type" != "$CURRENT_TYPE" ]]; then
      if [[ "$IS_STAFF" == true ]]; then
        # never override a type a maintainer chose
        if [[ -z "$CURRENT_TYPE" ]]; then new_type=$type; fi
      else
        new_type=$type
        comment+=("Issue type set to **$type**: $(v '.type_reason // "" | .[:3000]' | sanitize)")
      fi
    fi

    if [[ "$next" != human && $(v '.questions | length') -gt 0 ]]; then
      if [[ "$ROUNDS" -ge 2 ]]; then
        next=human
      else
        comment+=("<!-- issue-ai:questions -->"$'\n'"Thanks for the report! Before we can triage it, could you answer the following in a comment?"$'\n'"$(v '.questions | map("- " + .) | join("\n") | .[:3000]' | sanitize)")
        next=waiting
      fi
    elif [[ "$next" == waiting ]]; then
      next=human # waiting without questions would loop forever
    fi

    dup=$(v '.duplicate_of // empty')
    if [[ "$dup" =~ ^[0-9]+$ && "$dup" != "$N" && $(v '.duplicate_confidence >= 0.8') == true ]] \
      && gh api "repos/$REPO/issues/$dup" --jq 'select(.pull_request == null) | .number' 2>/dev/null | grep -qx "$dup"; then
      comment+=("Possible duplicate of #$dup."$'\n'"$(v '.new_details // "" | .[:3000]' | sanitize)")
      is_dup=true
    fi

    if [[ "$IS_STAFF" != true ]]; then
      title=$(v '.suggested_title // "" | .[:3000]' | sanitize)
      if [[ -n "$title" ]]; then comment+=("Suggested title: $title"); fi
    fi

    while read -r l; do
      if [[ -n "$l" && "$l" != *" "* && " $ALLOWED_LABELS " == *" $l "* ]]; then labels+=("$l"); fi
    done < <(v '.labels[]')

    if [[ "$next" == ok && "${new_type:-$CURRENT_TYPE}" == Bug ]]; then labels+=(needs-reproduction); fi
    ;;
  *)
    echo "unexpected safety: $safety" >&2
    exit 1
    ;;
esac
# own label: the repo's general `waiting` label must not re-trigger triage
if [[ "$next" == waiting ]]; then labels+=(waiting-for-author); else remove_labels+=(waiting-for-author); fi

# private org-level "triage" issue field, one state by severity; waiting leaves it untouched
state="" rationale=""
if [[ "$safety" == suspicious ]]; then
  state=suspicious rationale=$(v '.safety_reasons | join("; ") | .[:280]')
elif [[ "$is_dup" == true ]]; then
  state=possible-duplicate rationale="#$dup, confidence $(v .duplicate_confidence)"
elif [[ "$next" == human || "$next" == stop ]]; then
  state=needs-maintainer
elif [[ "$next" == ok ]]; then
  state=triaged
fi
issue_id="" field_id="" option_id=""
if [[ -n "$state" ]]; then
  # shellcheck disable=SC2016 # $o etc. are GraphQL variables, not shell
  fields=$(gh api graphql -F n="$N" -f o="${REPO%/*}" -f r="${REPO#*/}" -f query='
    query($o: String!, $r: String!, $n: Int!) { repository(owner: $o, name: $r) {
      issue(number: $n) { id }
      owner { ... on Organization { issueFields(first: 100) { nodes {
        ... on IssueFieldSingleSelect { id name options { id name } } } } } } } }' || echo '{}')
  issue_id=$(jq -r '.data.repository.issue.id // ""' <<<"$fields")
  field_id=$(jq -r '[.data.repository.owner.issueFields.nodes[]? | select(.name == "triage")][0].id // ""' <<<"$fields")
  option_id=$(jq -r --arg s "$state" '[.data.repository.owner.issueFields.nodes[]? | select(.name == "triage") | .options[] | select(.name == $s)][0].id // ""' <<<"$fields")
fi

body=$(printf '%s\n\n' "${comment[@]}")
# the step summary is public on public repos: the private triage state and reasons only go there
# for dry-run manual dispatches
if [[ "$DRY_RUN" == true ]]; then
  {
    echo "## Issue AI triage for #$N (dry_run=$DRY_RUN)"
    echo "- next: $next"
    echo "- add labels: ${labels[*]:-none}"
    echo "- remove labels: ${remove_labels[*]:-none}"
    echo "- set type: ${new_type:-unchanged} (current: ${CURRENT_TYPE:-untyped})"
    echo "- comment:"
    echo
    # shellcheck disable=SC2001 # per-line quote prefix, not a plain substitution
    if [[ -n "$body" ]]; then sed 's/^/> /' <<<"$body"; else echo "> (none)"; fi
    if [[ "$SHOW_PRIVATE" == true ]]; then
      echo
      echo "- triage field: ${state:-unchanged} (field: ${field_id:-NOT VISIBLE}, option: ${option_id:-NOT VISIBLE})"
      echo
      echo '<details><summary>Raw verdict</summary>'
      echo
      echo '```json'
      jq . <<<"$VERDICT"
      echo '```'
      echo '</details>'
    fi
  } >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi

if [[ -n "$new_type" ]]; then
  gh api -X PATCH "repos/$REPO/issues/$N" -f type="$new_type" >/dev/null
fi
if [[ ${#labels[@]} -gt 0 ]]; then
  jq -n '{labels: $ARGS.positional}' --args "${labels[@]}" \
    | gh api -X POST "repos/$REPO/issues/$N/labels" --input - >/dev/null
fi
for l in "${remove_labels[@]}"; do
  gh api -X DELETE "repos/$REPO/issues/$N/labels/$l" >/dev/null 2>&1 || true
done
if [[ -n "$body" ]]; then
  gh issue comment "$N" -R "$REPO" --body-file - <<<"$body" >/dev/null
fi

# last: the field API is new, so a failure here must not block the visible actions above
if [[ -n "$state" ]]; then
  if [[ -z "$issue_id" || -z "$field_id" || -z "$option_id" ]]; then
    echo "::error::issue field triage or one of its options is not visible to this token"
    exit 1
  fi
  # shellcheck disable=SC2016 # $i etc. are GraphQL variables, not shell
  gh api graphql -f i="$issue_id" -f f="$field_id" -f s="$option_id" -f r="$rationale" -f query='
    mutation($i: ID!, $f: ID!, $s: ID!, $r: String) {
      setIssueFieldValue(input: { issueId: $i, issueFields: [{ fieldId: $f, singleSelectOptionId: $s, rationale: $r }] }) { clientMutationId } }' >/dev/null
fi
