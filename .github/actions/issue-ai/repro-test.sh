#!/usr/bin/env bash
set -euo pipefail
# GOROOT and GOMODCACHE of setup-go's Go, written by the workflow: the agent's PATH finds the image's Go first
# shellcheck source=/dev/null
. /etc/repro-test.env
# go test in a throwaway container: no network, no secrets, read-only source, toolchain and module cache;
# --init and the default -timeout stop hung tests (a later -timeout from the caller wins)
exec docker run --rm --init --network none --read-only --tmpfs /tmp:exec \
  -v "$PWD:/src:ro" \
  -v "${GOROOT:?}:/usr/local/go:ro" \
  -v "${GOMODCACHE:?}:/go/pkg/mod:ro" \
  -e GOMODCACHE=/go/pkg/mod -e GOCACHE=/tmp/gocache -e HOME=/tmp \
  -e GOPROXY=off -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  -w /src ubuntu:24.04 /usr/local/go/bin/go test -timeout=100s "$@"
