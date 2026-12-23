#!/usr/bin/env bash
# Runs the OpenID Foundation conformance suite against the example OP.
#
# Usage: conformance/run.sh [test-plan ...]
#
# Without arguments all plans in PLANS are run. Results and container logs are
# exported to conformance/results. Set KEEP_RUNNING=1 to leave the containers
# up afterwards, so the results can be inspected at
# https://localhost.emobix.co.uk:8443.
set -euo pipefail

cd "$(dirname "$0")"

CONFORMANCE_SUITE_VERSION="${CONFORMANCE_SUITE_VERSION:-release-v5.3.1}"
export CONFORMANCE_SUITE_VERSION
SUITE_DIR=.suite/${CONFORMANCE_SUITE_VERSION}
CONFIG=config/oidcc.json
# Host ports are only used to wait for the suite and to browse the results.
# COMPOSE_PROJECT_NAME, CONFORMANCE_SUITE_PORT and CONFORMANCE_OP_PORT can be
# set to run several instances side by side.
AVAILABLE_URL="https://localhost:${CONFORMANCE_SUITE_PORT:-8443}/api/runner/available"
STATIC="[server_metadata=discovery][client_registration=static_client]"

PLANS=(
	"oidcc-config-certification-test-plan"
	"oidcc-basic-certification-test-plan${STATIC}"
	"oidcc-implicit-certification-test-plan${STATIC}"
	"oidcc-formpost-basic-certification-test-plan${STATIC}"
	"oidcc-formpost-implicit-certification-test-plan${STATIC}"
)
if [ "$#" -gt 0 ]; then
	PLANS=("$@")
fi

compose() {
	docker compose "$@"
}

cleanup() {
	mkdir -p results
	compose logs --no-color op >results/op.log 2>&1 || true
	compose logs --no-color server >results/server.log 2>&1 || true
	if [ "${KEEP_RUNNING:-}" != "1" ]; then
		compose --profile runner down --volumes --remove-orphans >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

if [ ! -d "${SUITE_DIR}" ]; then
	echo "Fetching conformance suite scripts ${CONFORMANCE_SUITE_VERSION}"
	git clone --quiet --depth 1 --branch "${CONFORMANCE_SUITE_VERSION}" \
		https://gitlab.com/openid/conformance-suite.git "${SUITE_DIR}"
fi

rm -rf results
mkdir -p results
compose up --detach --build mongodb server nginx op

echo "Waiting for the conformance suite to become available"
for _ in $(seq 1 120); do
	if curl --silent --insecure --fail --output /dev/null "${AVAILABLE_URL}"; then
		break
	fi
	sleep 2
done
curl --silent --insecure --fail --output /dev/null "${AVAILABLE_URL}"

args=()
for plan in "${PLANS[@]}"; do
	args+=("${plan}" "${CONFIG}")
done

# Run as the current user, so the exported results are not owned by root.
compose run --rm --user "$(id -u):$(id -g)" runner sh -c '
	pip install --quiet --disable-pip-version-check --target /tmp/deps -r "$0/scripts/requirements.txt" &&
	PYTHONPATH=/tmp/deps exec python "$0/scripts/run-test-plan.py" \
		--expected-failures-file expected-failures.json \
		--expected-skips-file expected-skips.json \
		--export-dir results \
		--verbose \
		"$@"
' "${SUITE_DIR}" "${args[@]}"
