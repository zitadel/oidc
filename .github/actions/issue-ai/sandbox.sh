#!/usr/bin/env bash
set -euo pipefail
# install repro-test outside every folder the repro agent can write to, and pre-pull its image
sudo install -m 0755 "$(dirname "$0")/repro-test.sh" /usr/local/bin/repro-test
docker pull -q ubuntu:24.04 >/dev/null
