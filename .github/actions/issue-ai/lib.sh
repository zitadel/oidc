# shellcheck shell=bash
# shared by apply.sh, report.sh and fetch.sh; checked by test.sh
# agent text: drop code spans (entities don't decode inside them), escape html/markdown links, and break
# @mentions, bare URLs and issue references with a zero-width space; length is capped in jq
sanitize() { sed 's/`//g; s/\\/\\\\/g; s/&/\&amp;/g; s/</\&lt;/g; s/\[/\\[/g; s/@/@\xe2\x80\x8b/g; s|://|:\xe2\x80\x8b//|g; s/www\./www\xe2\x80\x8b./g; s/#\([0-9]\)/#\xe2\x80\x8b\1/g; s/\(GH-\)\([0-9]\)/\1\xe2\x80\x8b\2/gI'; }
v() { jq -r "$1" <<<"$VERDICT"; }
# first semver in the text, in any form: v3.1.2, `v3.1.2`, github.com/zitadel/oidc/v3 v3.1.2; printed without the v
semver() { { grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' || true; } | head -n1 | sed 's/^v//'; }
