# shellcheck shell=bash
# shared by apply.sh and report.sh
# agent text: escape html/markdown links and neutralise @mentions (zero-width space); length is capped in jq
sanitize() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/\[/\\[/g; s/@/@\xe2\x80\x8b/g'; }
v() { jq -r "$1" <<<"$VERDICT"; }
