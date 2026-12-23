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
# Every plan also runs against the op-server service, with a generated copy of
# its configuration that differs in hostname and alias. The alias lets the suite
# run both in parallel.
SERVER_CONFIG_SUFFIX=-op-server.json
# Host ports are only used to wait for the suite and to browse the results.
# COMPOSE_PROJECT_NAME, CONFORMANCE_SUITE_PORT and CONFORMANCE_OP_PORT can be
# set to run several instances side by side.
AVAILABLE_URL="https://localhost:${CONFORMANCE_SUITE_PORT:-8443}/api/runner/available"
STATIC="[server_metadata=discovery][client_registration=static_client]"
# oidcc-test-plan sets server_metadata=discovery itself.
CODE_STATIC="[response_type=code][response_mode=default][client_registration=static_client]"

PLANS=(
	"oidcc-config-certification-test-plan"
	"oidcc-basic-certification-test-plan${STATIC}"
	"oidcc-implicit-certification-test-plan${STATIC}"
	"oidcc-formpost-basic-certification-test-plan${STATIC}"
	"oidcc-formpost-implicit-certification-test-plan${STATIC}"
	"oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]"
	"oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]"
	"oidcc-test-plan[client_auth_type=client_secret_post]${CODE_STATIC}"
	"oidcc-test-plan[client_auth_type=private_key_jwt]${CODE_STATIC}"
	# op.Provider requires PKCE from public clients and only one module sends it,
	# so this runs that module, oidcc-server to notice when that changes, and the
	# modules that end before the token request.
	"oidcc-test-plan[client_auth_type=none]${CODE_STATIC}:oidcc-server,oidcc-ensure-request-with-valid-pkce-succeeds,oidcc-ensure-request-without-nonce-succeeds-for-code-flow,oidcc-prompt-none-not-logged-in,oidcc-ensure-registered-redirect-uri,oidcc-redirect-uri-query-added,oidcc-response-type-missing"
)
# In the oidcc-client plans the suite is the OP and conformance/rp the relying
# party under test. Their test modules have no alias, so each has its own issuer.
RP_CONFIG=config/oidcc-rp.json
RP_STATIC="[client_registration=static_client][request_type=plain_http_request]"
RP_CODE="[response_type=code][response_mode=default]${RP_STATIC}"
PLANS+=(
	"oidcc-client-basic-certification-test-plan${RP_STATIC}"
	# All modules of the plan are named, because the suite's runner leaves out
	# the two key rotation modules otherwise.
	"oidcc-client-config-certification-test-plan[client_auth_type=client_secret_basic][response_mode=default]${RP_STATIC}:oidcc-client-test-discovery-openid-config,oidcc-client-test-discovery-jwks-uri-keys,oidcc-client-test-discovery-issuer-mismatch,oidcc-client-test-idtoken-sig-none,oidcc-client-test-signing-key-rotation-just-before-signing,oidcc-client-test-signing-key-rotation"
	"oidcc-client-refreshtoken-test-plan[client_auth_type=client_secret_basic]${RP_CODE}"
	# The comprehensive plan, limited to the modules that are not in the plans
	# above and that test a feature of the library.
	"oidcc-client-test-plan[client_auth_type=client_secret_basic]${RP_CODE}:oidcc-client-test-missing-aud,oidcc-client-test-invalid-sig-es256,oidcc-client-test-invalid-sig-hs256,oidcc-client-test-userinfo-bearer-header"
	"oidcc-client-test-plan[client_auth_type=client_secret_post]${RP_CODE}:oidcc-client-test"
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
	compose logs --no-color op-server >results/op-server.log 2>&1 || true
	compose logs --no-color rp >results/rp.log 2>&1 || true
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
compose up --detach --build mongodb server nginx op op-server rp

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
	# The suite authenticates as the clients in the configuration, so each
	# client authentication method has its own configuration.
	case "${plan}" in
	oidcc-client-*)
		args+=("${plan}" "${RP_CONFIG}")
		continue
		;;
	*"[client_auth_type=client_secret_post]"*) config=config/oidcc-client-secret-post.json ;;
	*"[client_auth_type=private_key_jwt]"*) config=config/oidcc-private-key-jwt.json ;;
	*"[client_auth_type=none]"*) config=config/oidcc-public-client.json ;;
	*) config=${CONFIG} ;;
	esac
	server_config=${config%.json}${SERVER_CONFIG_SUFFIX}
	sed -e 's|https://op:9998|https://op-server:9998|g' \
		-e 's|"alias": "zitadel-oidc"|"alias": "zitadel-oidc-server"|' \
		"${config}" >"${server_config}"
	args+=("${plan}" "${config}" "${plan}" "${server_config}")
done

# Run as the current user, so the exported results are not owned by root.
compose run --rm --user "$(id -u):$(id -g)" runner sh -c '
	pip install --quiet --disable-pip-version-check --target /tmp/deps -r "$0/scripts/requirements.txt" &&
	PYTHONPATH=/tmp/deps exec python "$0/scripts/run-test-plan.py" \
		--expected-failures-file "expected-failures.json|expected-failures-rp.json" \
		--expected-skips-file "expected-skips.json|expected-skips-rp.json" \
		--export-dir results \
		--verbose \
		"$@"
' "${SUITE_DIR}" "${args[@]}"
