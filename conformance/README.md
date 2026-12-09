# OpenID Connect conformance tests

This directory runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)
against the example OP of this library. The
[OpenID Conformance](../.github/workflows/conformance.yml) workflow runs it on
every push and pull request.

## Running locally

Requirements: Docker with the compose plugin, `git` and `curl`.

```bash
./conformance/run.sh
```

This starts the suite (MongoDB, the suite server and its nginx proxy) and the
conformance OP with docker compose, then runs the test plans with the suite's
`run-test-plan.py`. The exit code is non-zero when a test produces a failure or
warning that is not listed in [expected-failures.json](expected-failures.json),
or when an expected failure no longer occurs.

Results and container logs are written to `conformance/results`. To run a
single plan, pass it as an argument:

```bash
./conformance/run.sh 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]'
```

Set `KEEP_RUNNING=1` to keep the containers running after the tests, then open
<https://localhost.emobix.co.uk:8443> to browse the detailed logs. The hostname
resolves to `127.0.0.1`; accept the self-signed certificate. Stop the
containers with `docker compose -f conformance/docker-compose.yml --profile runner down -v`.

The suite version is pinned with `CONFORMANCE_SUITE_VERSION` (default
`release-v5.3.1`). It is used for both the container images and the runner
scripts.

## Test plans

| Plan | Variant |
| --- | --- |
| `oidcc-config-certification-test-plan` | |
| `oidcc-basic-certification-test-plan` | discovery, static clients |
| `oidcc-implicit-certification-test-plan` | discovery, static clients |
| `oidcc-formpost-basic-certification-test-plan` | discovery, static clients |
| `oidcc-formpost-implicit-certification-test-plan` | discovery, static clients |

The hybrid and dynamic registration plans are not run, because the library
does not support hybrid response types or dynamic client registration. The
logout plans are not included yet.

## Layout

- [op](op): the OP under test. It is the [example OP](../example/server/exampleop),
  served over TLS on `https://op:9998/`, with the clients from the test
  configuration. It also adds a minimal cookie based login session
  ([session.go](op/session.go)), which the prompt=none, id_token_hint and
  max_age tests need.
- [config/oidcc.json](config/oidcc.json): the test configuration. It holds the
  clients and the browser automation that logs in as `test-user2` on the
  example login page.
- [expected-failures.json](expected-failures.json) and
  [expected-skips.json](expected-skips.json): known warnings and skipped tests,
  each with the reason.
- [docker-compose.yml](docker-compose.yml): the suite and the OP.

## Updating the expectations

When a change fixes a known warning, the run fails because the expected warning
no longer occurs. Remove the entry from `expected-failures.json`. When a change
introduces a new failure or warning, fix it, or add it to the file with a
comment that explains why it is accepted. `run.sh` passes `--verbose`, so the
output contains a template entry for every unexpected result.
