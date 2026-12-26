#!/usr/bin/env bash
# checks for the security and parsing helpers in lib.sh: bash .github/actions/issue-ai/test.sh
# shellcheck disable=SC2016 # backticks in single quotes are literal test input
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
zw=$'\xe2\x80\x8b' fail=0
check() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }

check "escaped link stays escaped" "$(sanitize <<<'\[x](u)')" '\\\[x](u)'
check "bare urls" "$(sanitize <<<'https://e.x www.e.x')" "https:$zw//e.x www$zw.e.x"
check "issue references" "$(sanitize <<<'#12 o/r#3 GH-4 gh-5')" "#${zw}12 o/r#${zw}3 GH-${zw}4 gh-${zw}5"
check "mentions and html" "$(sanitize <<<'@bob <b> a&b')" "@${zw}bob &lt;b> a&amp;b"
check "code spans dropped" "$(sanitize <<<'`<nil>`')" '&lt;nil>'

check "bare version" "$(semver <<<'v3.30.1')" 3.30.1
check "backticked version" "$(semver <<<'`v3.30.1`')" 3.30.1
check "go.mod form" "$(semver <<<'github.com/zitadel/oidc/v3 v3.30.1')" 3.30.1
check "prerelease" "$(semver <<<'v4.0.0-next.3')" 4.0.0-next.3
check "no version" "$(semver <<<'latest')" ""
exit $fail
