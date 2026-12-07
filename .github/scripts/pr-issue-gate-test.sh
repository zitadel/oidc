#!/usr/bin/env bash
# checks for the issue-approved decision in pr-issue-gate.jq: bash .github/scripts/pr-issue-gate-test.sh
set -uo pipefail
t=$'\t' fail=0
check() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }
# decide STAFF PR_JSON
decide() { jq -r --arg repo o/r --argjson staff "$1" --argjson approved '["accepted"]' -f "$(dirname "$0")/pr-issue-gate.jq" <<<"$2"; }
# pr LOGIN TYPENAME [ISSUE_JSON...]
pr() { jq -cn --arg login "$1" --arg type "$2" '{author:{login:$login,__typename:$type},closingIssuesReferences:{nodes:$ARGS.positional|map(fromjson)}}' --args "${@:3}"; }
# issue STATE REPO LABELS_JSON ASSIGNEES_JSON
issue() { jq -cn --arg state "$1" --arg repo "$2" --argjson labels "$3" --argjson assignees "$4" '{number:7,state:$state,repository:{nameWithOwner:$repo},labels:{nodes:$labels},assignees:{nodes:$assignees}}'; }
acc='[{"name":"accepted"}]'

check "bot by typename" "$(decide false "$(pr dependabot Bot)")" "success${t}bot"
check "bot by login" "$(decide false "$(pr 'x[bot]' User)")" "success${t}bot"
check "staff" "$(decide true "$(pr ann User)")" "success${t}maintainer"
check "no linked issue" "$(decide false "$(pr ann User)")" "failure${t}no linked issue"
check "linked but unapproved" "$(decide false "$(pr ann User "$(issue OPEN o/r '[]' '[]')")")" "failure${t}linked issue is not approved yet"
check "accepted label" "$(decide false "$(pr ann User "$(issue OPEN o/r "$acc" '[]')")")" "success${t}approved issue #7"
check "assigned to author" "$(decide false "$(pr ann User "$(issue OPEN o/r '[]' '[{"login":"ann"}]')")")" "success${t}approved issue #7"
check "assigned to someone else" "$(decide false "$(pr ann User "$(issue OPEN o/r '[]' '[{"login":"bob"}]')")")" "failure${t}linked issue is not approved yet"
check "approved but closed" "$(decide false "$(pr ann User "$(issue CLOSED o/r "$acc" '[]')")")" "failure${t}linked issue is not approved yet"
check "approved in another repo" "$(decide false "$(pr ann User "$(issue OPEN x/y "$acc" '[]')")")" "failure${t}linked issue is not approved yet"
check "one approved among several" "$(decide false "$(pr ann User "$(issue OPEN x/y "$acc" '[]')" "$(issue OPEN o/r "$acc" '[]')")")" "success${t}approved issue #7"
exit $fail
