# Repository context for issue triage

`github.com/zitadel/oidc` is a Go library implementing OpenID Connect and OAuth2:
`pkg/op` is the OpenID Provider (server), `pkg/client/rp` the Relying Party (client),
`pkg/client/rs` the Resource Server (introspection); `example/` has runnable examples.

## Which specs are supported

The library implements the specs marked "yes" in the "Features" table in `README.md`
for the relevant side (Relying party / OpenID Provider), plus these, which the table
leaves out:

- OAuth 2.0 core and bearer tokens (RFC 6749, RFC 6750)
- Token revocation (RFC 7009, `pkg/op/token_revocation.go`)
- Token introspection (RFC 7662, `pkg/op`, `pkg/client/rs`)
- RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0, end_session endpoint)

An issue asking for a spec the library does not implement, or reporting that the
library does not follow it, is an Enhancement, not a Bug.

## Versions

- v3 is the `main` branch, module `github.com/zitadel/oidc/v3`, tagged `v3.x.y`.
- v4 is in prerelease: tagged `v4.0.0-next.N`, module `github.com/zitadel/oidc/v4`.
- Label `version/v3` or `version/v4` according to the version the author reports
  (bug template field `### Version`); use both when the report applies to both.

## Allowed labels

| Label | Meaning |
|---|---|
| `area/docs` | Documentation |
| `area/auth` | Authentication & authorization — OIDC, OAuth2 protocol behaviour |
| `area/api` | Public Go API of the library (op, rp, rs packages) |
| `area/devx` | Developer experience — tooling, ergonomics, examples |
| `standards/oauth2` | OAuth2 family of RFCs, not directly governed by the OpenID Foundation |
| `version/v3` | Affects a v3.x release |
| `version/v4` | Affects a v4.x release |
| `regression` | Worked before, broke in a later version |
| `performance` | Performance investigation or improvement |
