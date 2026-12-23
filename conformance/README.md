# OpenID Connect conformance tests

This directory runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)
against the example OP of this library and against its relying party
implementation (`pkg/client/rp`). The
[OpenID Conformance](../.github/workflows/conformance.yml) workflow runs it on
every push and pull request.

## Running locally

Requirements: Docker with the compose plugin, `git` and `curl`.

```bash
./conformance/run.sh
```

This starts the suite (MongoDB, the suite server and its nginx proxy) and the
conformance OP and RP with docker compose, then runs the test plans with the suite's
`run-test-plan.py`, the OP plans once against each of the two
[OP implementations](#op-implementations). The exit code is non-zero when a test
produces a failure or warning that is not listed in [expected-failures.json](expected-failures.json),
or when an expected failure no longer occurs.

Results and container logs are written to `conformance/results`. To run a
single plan, pass it as an argument:

```bash
./conformance/run.sh 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]'
```

Such a partial run exits non-zero even when the plan behaves as expected,
because the runner also fails on expected failures and skips of the plans that
did not run. Read the results per test module instead.

Set `KEEP_RUNNING=1` to keep the containers running after the tests, then open
<https://localhost.emobix.co.uk:8443> to browse the detailed logs. The hostname
resolves to `127.0.0.1`; accept the self-signed certificate. Stop the
containers with `docker compose -f conformance/docker-compose.yml --profile runner down -v`.

The suite version is pinned with `CONFORMANCE_SUITE_VERSION` (default
`release-v5.3.1`). It is used for both the container images and the runner
scripts.

## OP implementations

The library has two OP implementations, and every test plan runs against both:

| Compose service | Serves | Test configuration |
| --- | --- | --- |
| `op` | the handlers of `op.Provider` | `config/<name>.json` |
| `op-server` | the same provider through the `op.Server` interface (`op.RegisterLegacyServer`) | `config/<name>-op-server.json` |

`run.sh` generates each `config/<name>-op-server.json` from `config/<name>.json`
by replacing the hostname and the alias of the OP, so only edit the latter. The
distinct aliases let the suite run the two in parallel.

The runner reports results per plan and configuration file. In
`expected-failures.json` and `expected-skips.json`, an entry with
`"configuration-filename": "*"` applies to both implementations and has to occur
in at least one of them, so fixing it in only one implementation does not fail
the run. Use one of the file names above for a deviation of one implementation
only.

## Test plans

| Plan | Variant |
| --- | --- |
| `oidcc-config-certification-test-plan` | |
| `oidcc-basic-certification-test-plan` | discovery, static clients |
| `oidcc-implicit-certification-test-plan` | discovery, static clients |
| `oidcc-formpost-basic-certification-test-plan` | discovery, static clients |
| `oidcc-formpost-implicit-certification-test-plan` | discovery, static clients |
| `oidcc-rp-initiated-logout-certification-test-plan` | code, static clients |
| `oidcc-backchannel-rp-initiated-logout-certification-test-plan` | code, static clients |
| `oidcc-test-plan` | `client_secret_post`, code, static clients |
| `oidcc-test-plan` | `private_key_jwt`, code, static clients |
| `oidcc-test-plan` | `none` (public client), code, static clients, selected modules |

The certification plans authenticate the client with `client_secret_basic`,
except for one module. `oidcc-test-plan` is not part of the certification
program; it runs the comprehensive module list with the other client
authentication methods of the library:

- `private_key_jwt`: the suite puts the token endpoint URL in the audience of
  the client assertion, but the library only accepts the issuer. Every module
  that calls the token endpoint therefore fails as expected, except
  `oidcc-ensure-client-assertion-with-iss-aud-succeeds`.
- `none`: `op.Provider` requires PKCE from public clients, but only
  `oidcc-ensure-request-with-valid-pkce-succeeds` sends it. `run.sh` selects
  that module and the ones that end before the token request, plus
  `oidcc-server` as an expected failure. `op.Server` does not require PKCE, so
  `oidcc-server` passes on the `op-server` configuration and the expected
  failure is listed for `config/oidcc-public-client.json` only.
- `client_secret_jwt` and `mtls` are not run, because the library does not
  support them.

The hybrid and dynamic registration plans are not run, because the library
does not support hybrid response types or dynamic client registration.

The other two logout plans are not run either:

- `oidcc-frontchannel-rp-initiated-logout-certification-test-plan`: the library
  does not support front-channel logout. It has no discovery metadata for it.
- `oidcc-session-management-certification-test-plan`: the library does not
  support session management. It has no `check_session_iframe` endpoint and
  cannot announce one.

For back-channel logout the library provides the discovery metadata, the logout
token claims and the signing. Registering the `backchannel_logout_uri`, setting
the `sid` claim and sending the logout token is up to the OP, so that part of the
plan tests [logout.go](op/logout.go) and not the library.

## Relying party test plans

In these plans the suite is the OpenID Provider, and [rp](rp) is the relying
party under test. All of them use the code flow with a static client.

| Plan | Client authentication | Modules |
| --- | --- | --- |
| `oidcc-client-basic-certification-test-plan` | `client_secret_basic` | all |
| `oidcc-client-config-certification-test-plan` | `client_secret_basic` | all, including the two key rotation modules that the suite's runner leaves out unless they are named |
| `oidcc-client-refreshtoken-test-plan` | `client_secret_basic` | all |
| `oidcc-client-test-plan` | `client_secret_basic` | `oidcc-client-test-missing-aud`, `-invalid-sig-es256`, `-invalid-sig-hs256`, `-userinfo-bearer-header` |
| `oidcc-client-test-plan` | `client_secret_post` | `oidcc-client-test` |

`oidcc-client-test-plan` is the suite's comprehensive plan. Only the modules
that the other plans lack and that test a feature of the library are selected
from it. The others need something the library does not have (WebFinger,
distributed claims, signed userinfo responses, request objects, the access
token as a form parameter, mutual TLS, dynamic client registration or another
flow), or pass whatever the relying party does with the response (aggregated
claims).

The implicit, hybrid and dynamic registration plans are not run, because the
relying party of the library supports neither these flows nor dynamic client
registration. The form post plans and the logout plans of the relying party
are not included yet.

A test module only sees the requests of the relying party. A module that
returns an invalid ID token passes when no request follows it, and most other
modules pass as soon as the userinfo request arrives. What the library made of
a response is in `results/rp.log`, which has one line per module with the
outcome of the login.

To run only relying party plans, pass them as arguments:

```bash
./conformance/run.sh 'oidcc-client-basic-certification-test-plan[client_registration=static_client][request_type=plain_http_request]'
```

## Layout

- [op](op): the OP under test. It is the [example OP](../example/server/exampleop),
  served over TLS on `https://op:9998/`, with the clients from the test
  configuration. It also adds a minimal cookie based login session
  ([session.go](op/session.go)), which the prompt=none, id_token_hint and
  max_age tests need. [logout.go](op/logout.go) ends that session on logout,
  asks for a confirmation when the request has no usable `id_token_hint`, and
  sends the back-channel logout tokens. With `WRAP_SERVER=true` it serves the
  provider through `op.Server`.
- [config/oidcc.json](config/oidcc.json): the test configuration. It holds the
  clients and the browser automation that logs in as `test-user2` on the
  example login page.
- [config/oidcc-client-secret-post.json](config/oidcc-client-secret-post.json),
  [config/oidcc-private-key-jwt.json](config/oidcc-private-key-jwt.json) and
  [config/oidcc-public-client.json](config/oidcc-public-client.json): the same
  configuration with the clients of the other authentication methods. `run.sh`
  selects them by the `client_auth_type` of the plan. The private keys are only
  used by these tests; [op/client_jwks.json](op/client_jwks.json) holds the
  matching public keys. Apply changes to the browser automation to all files.
- [expected-failures.json](expected-failures.json) and
  [expected-skips.json](expected-skips.json): known failures, warnings and skipped
  tests, each with the reason.
- [docker-compose.yml](docker-compose.yml): the suite, both OP services and the RP.
- [rp](rp): the relying party under test, the `rp` service of docker compose.
  The suite's test runner can only start the suite's own sample client, so
  the relying party asks the suite which of its test modules are waiting and
  logs in once at each of them. A login uses the handlers of `pkg/client/rp`
  and a user agent that follows the redirects between them and the suite. It
  does not verify the suite's self-signed certificate.
- [config/oidcc-rp.json](config/oidcc-rp.json): the test configuration of the
  relying party plans, which holds the static client. It has no alias, so that
  every test module gets an issuer of its own.
- [expected-failures-rp.json](expected-failures-rp.json) and
  [expected-skips-rp.json](expected-skips-rp.json): the known failures and
  skipped tests of the relying party plans.

## Updating the expectations

When a change fixes a known failure or warning, the run fails because the
expected result no longer occurs. Remove the entry from `expected-failures.json`. When a change
introduces a new failure or warning, fix it, or add it to the file with a
comment that explains why it is accepted. `run.sh` passes `--verbose`, so the
output contains a template entry for every unexpected result. The entries of
the relying party plans go into `expected-failures-rp.json` and
`expected-skips-rp.json`.
