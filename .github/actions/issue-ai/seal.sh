#!/usr/bin/env bash
set -euo pipefail
# a step's env and job outputs are printed in the public log, so the verdict crosses to the apply job
# encrypted; it is read from the action's execution file instead of its structured_output output.
# the key must be long (openssl rand -base64 32): the runner drops outputs that contain a secret's masks
: "${ISSUE_AI_KEY:?secret ISSUE_AI_KEY is not set}"
verdict=$(jq -ce '[.[] | select(.type == "result")][-1].structured_output' "${EXECUTION_FILE:?}")
echo "verdict=$(openssl enc -aes-256-cbc -pbkdf2 -pass env:ISSUE_AI_KEY <<<"$verdict" | base64 -w0)" >> "$GITHUB_OUTPUT"
