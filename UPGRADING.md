# Upgrading

All commands are executed from the root of the project that imports oidc packages.
`sed` commands are created with **GNU sed** in mind and might need alternate syntax
on non-GNU systems, such as MacOS.
Alternatively, GNU sed can be installed on such systems. (`coreutils` package?).

## V3 to V4

**TL;DR** this chapter has no full `sed` script: the module path can be replaced
automatically; the other changes in this chapter must be done by hand.

As first steps we will:
1. Download the latest v4 module;
2. Replace imports in all Go files;
3. Tidy the module file;

```bash
go get -u github.com/zitadel/oidc/v4
find . -type f -name '*.go' | xargs sed -i \
    -e 's/github\.com\/zitadel\/oidc\/v3/github.com\/zitadel\/oidc\/v4/g'
go mod tidy
```

### oidc

#### `exp` claim in `AccessTokenResponse` and `TokenExchangeResponse`

The type of the `ExpiresIn` field has been changed from an `int64` to an `oidc.Duration` type. 
Unfortunately this upgrade cannot be described in a sed command and has to be done manually.

Example:
```go
validity := 30 * time.Seconds
oidc.AccessTokenResponse{
    AccessToken: accessToken,
    TokenType:   oidc.BearerToken,
    ExpiresIn:   uint64(validity.Seconds()),
    Scope:       tokenRequest.GetScopes(),
}
```
becomes
```go
validity := 30 * time.Seconds
oidc.AccessTokenResponse{
    AccessToken: accessToken,
    TokenType:   oidc.BearerToken,
    ExpiresIn:   oidc.Duration(validity),
    Scope:       tokenRequest.GetScopes(),
}
```

### Provider constructors

`op.NewOpenIDProvider`, `op.NewDynamicOpenIDProvider` and `op.NewForwardedOpenIDProvider` have been removed.
Use `op.NewProvider` with the matching issuer function:

- `op.NewOpenIDProvider(issuer, config, storage, opts...)` becomes `op.NewProvider(config, storage, op.StaticIssuer(issuer), opts...)`
- `op.NewDynamicOpenIDProvider(path, config, storage, opts...)` becomes `op.NewProvider(config, storage, op.IssuerFromHost(path), opts...)`
- `op.NewForwardedOpenIDProvider(path, config, storage, opts...)` becomes `op.NewProvider(config, storage, op.IssuerFromForwardedOrHost(path), opts...)`

`HttpHandler()` has been removed from `op.OpenIDProvider` and `*op.Provider`. The provider is an `http.Handler` itself,
so pass it directly where `provider.HttpHandler()` was used.

### Logging

Logging is configured with `slog.SetDefault`, see [Global `slog` logger migration](#global-slog-logger-migration). The deprecated accessors and options that were kept for source compatibility in V3 are removed:

- `op.WithLogger` and `op.WithFallbackLogger`: delete the option, call `slog.SetDefault` instead.
- `op.Provider.Logger()` and the `Logger()` method on the `op.OpenIDProvider`, `op.Authorizer`, `op.Exchanger` and `op.SessionEnder` interfaces: use `slog.Default()`.
- `rp.WithLogger` and `rp.RelyingParty.Logger(ctx)`: delete the option, use `slog.Default()`. In V3, `rp.WithLogger` stored the given logger and `Logger(ctx)` returned it; callers that read a custom logger back this way must keep their own reference to it.
- The ignored `*slog.Logger` parameter on `op.RequestError`, `op.WriteError` and `op.TryErrorRedirect`: drop the final argument.

### AES-CFB encryption removed

The unauthenticated AES-CFB helpers are gone:

- `crypto.EncryptAES`, `crypto.EncryptBytesAES`, `crypto.DecryptAES`, `crypto.DecryptBytesAES` and `crypto.ErrCipherTextBlockSize`
- `op.NewAESCrypto` and `op.NewAESDecrypter`

Use `op.NewAES256GCMCrypto(key, keyID)` instead. `op.NewProvider` now uses it directly, without the AES-CFB
decrypt fallback it had in v3.

Since v3.47.0, `NewProvider` already encrypted with AES-GCM and used AES-CFB only to decrypt older values.
Authorization codes and opaque access tokens that were encrypted with AES-CFB can no longer be decrypted
after the upgrade. That covers values issued before v3.47.0 and values issued with
`WithCrypto(op.NewAESCrypto(...))`. Let them expire before upgrading.

### Signature check errors

`oidc.CheckSignature` now wraps the underlying go-jose error instead of returning a bare
`ErrSignatureUnsupportedAlg` or `ErrParse`. `errors.Is` against those sentinels still matches, but
`err.Error()` carries the jose message after the sentinel text, and the jose error can be read with
`errors.As`. Code that compared the error with `==` must switch to `errors.Is`.


### Client authentication helpers

The deprecated `Auth(*http.Request)` methods were removed, because they set HTTP basic auth
on top of the `client_secret` form field, which violates RFC 6749 §2.3 (one authentication
method per request). Removed:

- `client.ClientSecretBasicAuthRequest` interface
- `client.RevokeRequest.Auth`
- `client.DeviceAccessTokenRequest.Auth`
- `oidc.ClientCredentialsRequest.Auth`
- `rp.RefreshTokenRequest.Auth`

Configure the OAuth2 endpoint `AuthStyle` (e.g. `oauth2.AuthStyleInHeader`) instead,
or pass an `authFn` to the functions that accept one.

`client.CallDeviceAccessTokenEndpoint` and `client.PollDeviceAccessTokenEndpoint` were
removed in favor of their `WithAuthFn` variants; pass `nil` to keep the old behavior:

```go
client.CallDeviceAccessTokenEndpointWithAuthFn(ctx, req, caller, nil)
client.PollDeviceAccessTokenEndpointWithAuthFn(ctx, interval, req, caller, nil)
```

### Key file helpers

The ZITADEL key file helpers were removed:

- `client.KeyFile`, `client.ConfigFromKeyFile`, `client.ConfigFromKeyFileData`
- `profile.NewJWTProfileTokenSourceFromKeyFile`, `profile.NewJWTProfileTokenSourceFromKeyFileData`
- `rp.WithClientKey`, `rp.SignerFromKeyPath`, `rp.SignerFromKeyFile`
- `rs.NewResourceServerFromKeyFile`

Use `KeyFile` and `ConfigFromKeyFile` from `github.com/zitadel/zitadel-go/v3/pkg/client`,
or parse the JSON yourself, and pass the fields to `profile.NewJWTProfileTokenSource`,
`rp.WithJWTProfile(rp.SignerFromKeyAndKeyID(...))` or `rs.NewResourceServerJWTProfile`.

```go
provider, err := rs.NewResourceServerFromKeyFile(ctx, issuer, keyPath)
```
becomes
```go
key, err := client.ConfigFromKeyFile(keyPath) // github.com/zitadel/zitadel-go/v3/pkg/client
if err != nil {
    return err
}
provider, err := rs.NewResourceServerJWTProfile(ctx, issuer, key.ClientID, key.KeyID, key.Key)
```

### Storage: `SetUserinfoFromRequest` is required

`op.Storage` (through `OPStorage`) now requires `SetUserinfoFromRequest`, and the optional
`op.CanSetUserinfoFromRequest` interface is gone. `SetUserinfoFromScopes` was removed from `OPStorage`:
it was only kept for compatibility and had to be implemented empty.

Delete your `SetUserinfoFromScopes` method. A leftover one still compiles but is never called, so any claims
it set silently disappear from the id_token. Move that logic into
`SetUserinfoFromRequest`, which receives the `op.IDTokenRequest`:

```go
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	return s.setUserinfo(ctx, userinfo, request.GetSubject(), request.GetClientID(), scopes)
}
```

### Superseded helpers

These deprecated functions and packages were removed. Use their replacements:

| Removed | Replacement |
|---|---|
| `pkg/strings` package (`strings.Contains`) | `slices.Contains` |
| `oidc.CheckIssuer(claims, issuer)` | `oidc.CheckIssuerWithISSVerifier(claims, issuer, nil)` |
| `oidc.FindKey(...)` returning `(key, bool)` | `oidc.FindMatchingKey(...)` returning `(key, error)` |
| `op.ParseJWTProfileRequest` | `op.ParseJWTProfileGrantRequest` |
| `op.ValidateAuthRequest(ctx, authReq, storage, verifier)` | load the client, then `op.ValidateAuthRequestClient(ctx, authReq, client, verifier)`; see below |

The `AuthorizeValidator.ValidateAuthRequest` interface method is unchanged. A custom validator that called
`op.ValidateAuthRequest` must keep its client-lookup error wrapped in `oidc.ErrInvalidRequestRedirectURI()`.
That error disables the redirect, so an unknown `client_id` is never redirected to an unvalidated `redirect_uri`:

```go
client, err := storage.GetClientByClientID(ctx, authReq.ClientID)
if err != nil {
	return "", oidc.ErrInvalidRequestRedirectURI().WithDescription("unable to retrieve client by id").WithParent(err)
}
return op.ValidateAuthRequestClient(ctx, authReq, client, verifier)
```

### Device authorization

- `DeviceAuthorizationConfig.UserFormURL` is removed: set `UserFormPath` instead; the host is taken from the request issuer by `IssuerFromContext`.
  `UserFormPath` replaces the issuer's path, so the verification URI is always on the issuer's host: with the
  issuer `https://host/tenant` and the path `/device` it is `https://host/device`. A user form on another host
  is no longer possible; redirect from `UserFormPath` to it instead.
- `op.NewDeviceCode` returns only a `string`: drop the error from `code, _ := op.NewDeviceCode(n)`.
- `op.CreateDeviceTokenResponse` takes a `*op.DeviceAuthorizationState` instead of an `op.TokenRequest`: pass the state returned by `op.CheckDeviceAuthorizationState` directly.

### Signature algorithm types

Signature algorithms that feed signature verification are now typed as
`jose.SignatureAlgorithm` (`github.com/go-jose/go-jose/v4`) instead of `string`:

- `oidc.Verifier.SupportedSignAlgs` is `[]jose.SignatureAlgorithm`
- `oidc.CheckSignature(ctx, token, payload, claims, supportedSigAlgs []jose.SignatureAlgorithm, set)`
- `rp.WithSupportedSigningAlgorithms(algs ...jose.SignatureAlgorithm)`
- `op.WithSupportedAccessTokenSigningAlgorithms(algs ...jose.SignatureAlgorithm)`
- `op.WithSupportedIDTokenHintSigningAlgorithms(algs ...jose.SignatureAlgorithm)`

Pass the jose constants (`jose.RS256`, `jose.ES256`, ...) or convert a string with
`jose.SignatureAlgorithm(s)`. Discovery metadata types such as
`oidc.DiscoveryConfiguration.IDTokenSigningAlgValuesSupported` remain `[]string`.

### Server discovery

`op.Server.Discovery` and `op.UnimplementedServer.Discovery` have been removed, and
`op.RegisterServer` no longer routes `/.well-known/openid-configuration`.
Implement `op.MetadataServer` instead (embed `op.UnimplementedMetadataServer`) and
serve it with `op.RegisterMetadataServer`, routed in front of the `op.RegisterServer`
handler:

```go
meta := op.RegisterMetadataServer(ms, options...)
srv := op.RegisterServer(s, endpoints, options...)
handler := meta.Intercept(srv)
```

`op.RegisterLegacyServer` does this for you: `op.LegacyServer` implements
`op.MetadataServer`, `op.ExtendedLegacyServer` includes it, and the returned handler
now also serves `/.well-known/oauth-authorization-server` (RFC 8414). The options are
applied to both handlers, so a `op.WithSetRouter` func runs twice and must be idempotent.

A type that embeds `op.LegacyServer` and overrides `Discovery` still compiles, but the
override is no longer called. Rename it to `OpenIDConfiguration`, taking
`*op.Request[op.MetadataRequest]`, and override `AuthorizationServerMetadata` as well,
or the default document is served on `/.well-known/oauth-authorization-server`:

```go
func (s *MyServer) OpenIDConfiguration(ctx context.Context, r *op.Request[op.MetadataRequest]) (*op.Response, error) {
    // custom document
}

func (s *MyServer) AuthorizationServerMetadata(ctx context.Context, r *op.Request[op.MetadataRequest]) (*op.Response, error) {
    return s.OpenIDConfiguration(ctx, r)
}
```

### Client authentication errors

On the `op.Server` path (`op.RegisterServer`), a failed client authentication is now answered with
401 `invalid_client`. It was 400. This covers an `invalid_client` returned by `Server.VerifyClient`
(token, device authorization and revocation endpoints) or by `Server.Introspect`, and a Basic header
with broken percent-encoding. The answer has `WWW-Authenticate: Basic realm="oauth"` only when the
request carried Basic credentials (RFC 6749 section 5.2). An error wrapped in a `StatusError` keeps
its status, so `op.NewStatusError(oidc.ErrInvalidClient(), http.StatusBadRequest)` keeps the old 400.

The `LegacyServer` and the shared helpers `ClientJWTAuth`, `ClientBasicAuth` and
`AuthorizePrivateJWTKey` now report a failed client authentication as `invalid_client`. The helpers
are also used by the Provider path, so some of its answers change too:

| Request | Before | Now |
|---|---|---|
| Introspection with a wrong secret, an unknown client or a bad `client_assertion` | `unauthorized_client` | 401 `invalid_client` |
| Device authorization (Provider path) with a wrong Basic secret or a bad `client_assertion` | 400 `unauthorized_client` | 401 `invalid_client` |
| Malformed `private_key_jwt` assertion | 400 `invalid_request` | 401 `invalid_client` |
| `private_key_jwt` assertion that fails the check | 400 `invalid_grant` | 401 `invalid_client` |
| Valid `private_key_jwt` assertion of a client the `Storage` does not know | 500 `server_error` | 401 `invalid_client` |
| `client_credentials` on the `LegacyServer` with a wrong secret | 500 `server_error` | 401 `invalid_client` |

During client authentication by the `LegacyServer`, an `oidc.ErrServerError()`, a
`context.DeadlineExceeded` or a `context.Canceled` from the `Storage` is answered as 500
`server_error`. Every other error counts as a failed authentication and is answered as 401
`invalid_client`. For `ClientCredentialsStorage.ClientCredentials`, and for `GetClientByClientID`
during `private_key_jwt` authentication, a plain error was a 500 before. Return
`oidc.ErrServerError()` from your `Storage` for a server fault.

When the `Storage` returns an `invalid_client` with a description, that description is sent to the
client as `error_description`. It is public text. A `Storage` that uses different descriptions for an
unknown client and a wrong secret tells a caller whether a client exists.

`WWW-Authenticate` is now in the exposed headers of the default CORS options.

### Authorization response `iss` check

`rp.CodeExchangeHandler` now checks the `iss` parameter of authorization responses (RFC 9207).
The unauthorized handler is called when `iss` differs from the issuer of the `rp.RelyingParty`, or
when it is missing and the OP advertises `authorization_response_iss_parameter_supported`.

`rp.RelyingParty` has a new method, `AuthorizationResponseIssRequired() bool`. An implementation
that does not embed another `rp.RelyingParty` must add it.

## Global `slog` logger migration

OIDC now logs through the global `log/slog` functions. Configure the process-wide default before constructing an OP or RP:

```go
slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
```

To disable OIDC logs, install a discard handler instead:

```go
slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
```

OIDC package logging always uses the process-wide `slog` default.

Remove uses of `logging.ToContext` and `github.com/zitadel/logging` middleware. Applications that need request logging or context enrichment should provide their own middleware and `slog.Handler`. Discovery debug records are now sent to the global logger without first checking for a context logger; use the global handler's level configuration to suppress them. RP records no longer receive the `rp` attribute group or its function-name enrichment.

## V2 to V3

**TL;DR** at the [bottom](#full-script) of this chapter is a full `sed` script
containing all automatic steps at once.


As first steps we will:
1. Download the latest v3 module;
2. Replace imports in all Go files;
3. Tidy the module file;

```bash
go get -u github.com/zitadel/oidc/v3
find . -type f -name '*.go' | xargs sed -i \
    -e 's/github\.com\/zitadel\/oidc\/v2/github.com\/zitadel\/oidc\/v3/g'
go mod tidy
```

### global

#### go-jose package

`gopkg.in/square/go-jose.v2` import has been changed to `github.com/go-jose/go-jose/v3`.
That means that the imported types are also changed and imports need to be adapted.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/gopkg.in\/square\/go-jose\.v2/github.com\/go-jose\/go-jose\/v3/g'
go mod tidy
```

### op

```go
import "github.com/zitadel/oidc/v3/pkg/op"
```

#### Logger

> [!NOTE]
> Current versions use the process-wide logger described in [Global `slog` logger migration](#global-slog-logger-migration). The text below describes the historical V2 to V3 change.

This version of OIDC adds logging to the framework. For this we use the new Go standard library `log/slog`. (Until v3.12.0 we used `x/exp/slog`).
Mostly OIDC will use error level logs where it's returning an error through an HTTP handler. OIDC errors that are user facing don't carry much context, also for security reasons. With logging we are now able to print the error context, so that developers can more easily find the source of their issues. Previously we just discarded such context.

Most users of the OP package with the storage interface will not experience breaking changes. However, if you use `RequestError()` directly in your code, you now need to give it a `Logger` as final argument.

The `OpenIDProvider` and sub-interfaces like `Authorizer` and `Exchanger` got a `Logger()` method to return the configured logger. This logger is in turn used by `AuthRequestError()`. You configure the logger with the `WithLogger()` for the `Provider`. By default, the `slog.Default()` is used.

We also provide a new optional interface: [`LogAuthRequest`](https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/op#LogAuthRequest). If an `AuthRequest` implements this interface, it is completely passed into the logger after an error. Its `LogValue()` will be used by `slog` to print desired fields. This allows omitting sensitive fields you wish not no print. If the interface is not implemented, no `AuthRequest` details will ever be printed.

#### Server interface

We've added a new [`Server`](https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/op#Server) interface. This interface is experimental and subject to change. See [issue 440](https://github.com/zitadel/oidc/issues/440) for the motivation and discussion around this new interface.
Usage of the new interface is not required, but may be used for advanced scenarios when working with the `Storage` interface isn't the optimal solution for your app (like we experienced in [Zitadel](https://github.com/zitadel/zitadel)).

#### AuthRequestError

`AuthRequestError` now takes the complete `Authorizer` as final argument, instead of only the encoder.
This is to facilitate the use of the `Logger` as described above.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/\bAuthRequestError(w, r, authReq, err, authorizer.Encoder())/AuthRequestError(w, r, authReq, err, authorizer)/g'
```

Note: the sed regex might not find all uses if the local variables of the passed arguments use different names.

#### AccessTokenVerifier

`AccessTokenVerifier` interface has become a struct type. `NewAccessTokenVerifier` now returns a pointer to `AccessTokenVerifier`.
Variable and struct fields declarations need to be changed from `op.AccessTokenVerifier` to `*op.AccessTokenVerifier`.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/\bop\.AccessTokenVerifier\b/*op.AccessTokenVerifier/g'
```

#### JWTProfileVerifier

`JWTProfileVerifier` interface has become a struct type. `NewJWTProfileVerifier` now returns a pointer to `JWTProfileVerifier`.
Variable and struct fields declarations need to be changed from `op.JWTProfileVerifier` to `*op.JWTProfileVerifier`.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/\bop\.JWTProfileVerifier\b/*op.JWTProfileVerifier/g'
```

#### IDTokenHintVerifier

`IDTokenHintVerifier` interface has become a struct type. `NewIDTokenHintVerifier` now returns a pointer to `IDTokenHintVerifier`.
Variable and struct fields declarations need to be changed from `op.IDTokenHintVerifier` to `*op.IDTokenHintVerifier`.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/\bop\.IDTokenHintVerifier\b/*op.IDTokenHintVerifier/g'
```

#### ParseRequestObject

`ParseRequestObject` no longer returns `*oidc.AuthRequest` as it already operates on the pointer for the passed `authReq` argument. As such the argument and the return value were the same pointer. Callers can just use the original `*oidc.AuthRequest` now.

#### Endpoint Configuration

`Endpoint`s returned from `Configuration` interface methods are now pointers. Usually, `op.Provider` is the main implementation of the `Configuration` interface. However, if a custom implementation is used, you should be able to update it using the following:

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/AuthorizationEndpoint() Endpoint/AuthorizationEndpoint() *Endpoint/g' \
    -e 's/TokenEndpoint() Endpoint/TokenEndpoint() *Endpoint/g' \
    -e 's/IntrospectionEndpoint() Endpoint/IntrospectionEndpoint() *Endpoint/g' \
    -e 's/UserinfoEndpoint() Endpoint/UserinfoEndpoint() *Endpoint/g' \
    -e 's/RevocationEndpoint() Endpoint/RevocationEndpoint() *Endpoint/g' \
    -e 's/EndSessionEndpoint() Endpoint/EndSessionEndpoint() *Endpoint/g' \
    -e 's/KeysEndpoint() Endpoint/KeysEndpoint() *Endpoint/g' \
    -e 's/DeviceAuthorizationEndpoint() Endpoint/DeviceAuthorizationEndpoint() *Endpoint/g'
```

#### CreateDiscoveryConfig

`CreateDiscoveryConfig` now takes a context as first argument. The following adds `context.TODO()` to the function:

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/op\.CreateDiscoveryConfig(/op.CreateDiscoveryConfig(context.TODO(), /g'
```

It now takes the issuer out of the context using the [`IssuerFromContext`](https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/op#IssuerFromContext) functionality,
instead of the `config.IssuerFromRequest()` method.

#### CreateRouter

`CreateRouter` now returns a `chi.Router` instead of `*mux.Router`.
Usually this function is called when the Provider is constructed and not by package consumers.
However, if your project does call this function directly, manual update of the code is required.

#### DeviceAuthorizationStorage

`DeviceAuthorizationStorage` dropped the following methods:

- `GetDeviceAuthorizationByUserCode`
- `CompleteDeviceAuthorization`
- `DenyDeviceAuthorization`

These methods proved not to be required from a library point of view.
Implementations of a device authorization flow may take care of these calls in a way they see fit.

#### AuthorizeCodeChallenge

The `AuthorizeCodeChallenge` function now only takes the `CodeVerifier` argument, instead of the complete `*oidc.AccessTokenRequest`.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/op\.AuthorizeCodeChallenge(tokenReq/op.AuthorizeCodeChallenge(tokenReq.CodeVerifier/g'
```

### client

```go
import "github.com/zitadel/oidc/v3/pkg/client"
```

#### Context

All client calls now take a context as first argument. The following adds `context.TODO()` to all the affected functions:

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/client\.Discover(/client.Discover(context.TODO(), /g' \
    -e 's/client\.CallTokenEndpoint(/client.CallTokenEndpoint(context.TODO(), /g' \
    -e 's/client\.CallEndSessionEndpoint(/client.CallEndSessionEndpoint(context.TODO(), /g' \
    -e 's/client\.CallRevokeEndpoint(/client.CallRevokeEndpoint(context.TODO(), /g' \
    -e 's/client\.CallTokenExchangeEndpoint(/client.CallTokenExchangeEndpoint(context.TODO(), /g' \
    -e 's/client\.CallDeviceAuthorizationEndpoint(/client.CallDeviceAuthorizationEndpoint(context.TODO(), /g' \
    -e 's/client\.JWTProfileExchange(/client.JWTProfileExchange(context.TODO(), /g'
```

#### keyFile type

The `keyFile` struct type is now exported a `KeyFile` and returned by the `ConfigFromKeyFile` and `ConfigFromKeyFileData`. No changes are needed on the caller's side.

### client/profile

The package now defines a new interface `TokenSource` which compliments the `oauth2.TokenSource` with a `TokenCtx` method, so that a context can be explicitly added on each call. Users can migrate to the new method when they wish.

`NewJWTProfileTokenSource` now takes a context as first argument, so do the related `NewJWTProfileTokenSourceFromKeyFile` and `NewJWTProfileTokenSourceFromKeyFileData`. The context is used for the Discovery request.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/profile\.NewJWTProfileTokenSource(/profile.NewJWTProfileTokenSource(context.TODO(), /g' \
    -e 's/profile\.NewJWTProfileTokenSourceFromKeyFileData(/profile.NewJWTProfileTokenSourceFromKeyFileData(context.TODO(), /g' \
    -e 's/profile\.NewJWTProfileTokenSourceFromKeyFile(/profile.NewJWTProfileTokenSourceFromKeyFile(context.TODO(), /g'
```


### client/rp

```go
import "github.com/zitadel/oidc/v3/pkg/client/rs"
```

#### Discover

The `Discover` function has been removed. Use `client.Discover` instead.

#### Context

Most `rp` functions now require a context as first argument. The following adds `context.TODO()` to the function that have no additional changes. Functions with more complex changes are documented below.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/rp\.NewRelyingPartyOIDC(/rp.NewRelyingPartyOIDC(context.TODO(), /g' \
    -e 's/rp\.EndSession(/rp.EndSession(context.TODO(), /g' \
    -e 's/rp\.RevokeToken(/rp.RevokeToken(context.TODO(), /g' \
    -e 's/rp\.DeviceAuthorization(/rp.DeviceAuthorization(context.TODO(), /g'
```

Remember to replace `context.TODO()` with a context that is applicable for your app, where possible.

#### RefreshAccessToken

1. Renamed to `RefreshTokens`;
2. A context must be passed;
3. An `*oidc.Tokens` object is now returned, which included an ID Token if it was returned by the server;
4. The function is now generic and requires a type argument for the `IDTokenClaims` implementation inside the returned `oidc.Tokens` object;

For most use cases `*oidc.IDTokenClaims` can be used as type argument. A custom implementation of `oidc.IDClaims` can be used if type-safe access to custom claims is required.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/rp\.RefreshAccessToken(/rp.RefreshTokens[*oidc.IDTokenClaims](context.TODO(), /g'
```

Users that called `tokens.Extra("id_token").(string)` and a subsequent `VerifyTokens` to get the claims, no longer need to do this. The ID token is verified (when present) by `RefreshTokens` already.


#### Userinfo

1. A context must be passed as first argument;
2. The function is now generic and requires a type argument for the returned user info object;

For most use cases `*oidc.UserInfo` can be used a type argument. A [custom implementation](https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/client/rp#example-Userinfo-Custom) of `rp.SubjectGetter` can be used if type-safe access to custom claims is required.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/rp\.Userinfo(/rp.Userinfo[*oidc.UserInfo](context.TODO(), /g'
```

#### UserinfoCallback

`UserinfoCallback` has an additional type argument for the `UserInfo` object. Typically, the type argument can be inferred by the compiler, by the function that is passed. The actual code update cannot be done by a simple `sed` script and depends on how the caller implemented the function.


#### IDTokenVerifier

`IDTokenVerifier` interface has become a struct type. `NewIDTokenVerifier` now returns a pointer to `IDTokenVerifier`.
Variable and struct fields declarations need to be changed from `rp.IDTokenVerifier` to `*rp.AccessTokenVerifier`.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/\brp\.IDTokenVerifier\b/*rp.IDTokenVerifier/g'
```

### client/rs

```go
import "github.com/zitadel/oidc/v3/pkg/client/rs"
```

#### NewResourceServer

The `NewResourceServerClientCredentials` and `NewResourceServerJWTProfile` constructor functions now take a context as first argument.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/rs\.NewResourceServerClientCredentials(/rs.NewResourceServerClientCredentials(context.TODO(), /g' \
    -e 's/rs\.NewResourceServerJWTProfile(/rs.NewResourceServerJWTProfile(context.TODO(), /g'
```

#### Introspect

`Introspect` is now generic and requires a type argument for the returned introspection response. For most use cases `*oidc.IntrospectionResponse` can be used as type argument. Any other response type if type-safe access to [custom claims](https://pkg.go.dev/github.com/zitadel/oidc/v3/pkg/client/rs#example-Introspect-Custom) is required.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/rs\.Introspect(/rs.Introspect[*oidc.IntrospectionResponse](/g'
```

### client/tokenexchange

The `TokenExchanger` constructor functions `NewTokenExchanger` and `NewTokenExchangerClientCredentials` now take a context as first argument.
As well as the `ExchangeToken` function.

```bash
find . -type f -name '*.go' | xargs sed -i \
    -e 's/tokenexchange\.NewTokenExchanger(/tokenexchange.NewTokenExchanger(context.TODO(), /g' \
    -e 's/tokenexchange\.NewTokenExchangerClientCredentials(/tokenexchange.NewTokenExchangerClientCredentials(context.TODO(), /g' \
    -e 's/tokenexchange\.ExchangeToken(/tokenexchange.ExchangeToken(context.TODO(), /g'
```

### oidc

#### SpaceDelimitedArray

The `SpaceDelimitedArray` type's `Encode()` function has been renamed to `String()` so it implements the `fmt.Stringer` interface. If the `Encode` method was called by a package consumer, it should be changed manually.

#### Verifier

The `Verifier` interface as been changed into a struct type. The struct type is aliased in the `op` and `rp` packages for the specific token use cases. See the relevant section above.

### Full script

For the courageous this is the full `sed` script which combines all the steps described above.
It should migrate most of the code in a repository to a more-or-less compilable state,
using defaults such as `context.TODO()` where possible.

Warnings:
- Again, this is written for **GNU sed** not the posix variant.
- Assumes imports that use the package names, not aliases.
- Do this on a project with version control (e.g. Git), that allows you to rollback if things went wrong.
- The script has been tested on the [ZITADEL](https://github.com/zitadel/zitadel) project, but we do not use all affected symbols. Parts of the script are mere guesswork.

```bash
go get -u github.com/zitadel/oidc/v3
find . -type f -name '*.go' | xargs sed -i \
    -e 's/github\.com\/zitadel\/oidc\/v2/github.com\/zitadel\/oidc\/v3/g' \
    -e 's/gopkg.in\/square\/go-jose\.v2/github.com\/go-jose\/go-jose\/v3/g' \
    -e 's/\bAuthRequestError(w, r, authReq, err, authorizer.Encoder())/AuthRequestError(w, r, authReq, err, authorizer)/g' \
    -e 's/\bop\.AccessTokenVerifier\b/*op.AccessTokenVerifier/g' \
    -e 's/\bop\.JWTProfileVerifier\b/*op.JWTProfileVerifier/g' \
    -e 's/\bop\.IDTokenHintVerifier\b/*op.IDTokenHintVerifier/g' \
    -e 's/AuthorizationEndpoint() Endpoint/AuthorizationEndpoint() *Endpoint/g' \
    -e 's/TokenEndpoint() Endpoint/TokenEndpoint() *Endpoint/g' \
    -e 's/IntrospectionEndpoint() Endpoint/IntrospectionEndpoint() *Endpoint/g' \
    -e 's/UserinfoEndpoint() Endpoint/UserinfoEndpoint() *Endpoint/g' \
    -e 's/RevocationEndpoint() Endpoint/RevocationEndpoint() *Endpoint/g' \
    -e 's/EndSessionEndpoint() Endpoint/EndSessionEndpoint() *Endpoint/g' \
    -e 's/KeysEndpoint() Endpoint/KeysEndpoint() *Endpoint/g' \
    -e 's/DeviceAuthorizationEndpoint() Endpoint/DeviceAuthorizationEndpoint() *Endpoint/g' \
    -e 's/op\.CreateDiscoveryConfig(/op.CreateDiscoveryConfig(context.TODO(), /g' \
    -e 's/op\.AuthorizeCodeChallenge(tokenReq/op.AuthorizeCodeChallenge(tokenReq.CodeVerifier/g' \
    -e 's/client\.Discover(/client.Discover(context.TODO(), /g' \
    -e 's/client\.CallTokenEndpoint(/client.CallTokenEndpoint(context.TODO(), /g' \
    -e 's/client\.CallEndSessionEndpoint(/client.CallEndSessionEndpoint(context.TODO(), /g' \
    -e 's/client\.CallRevokeEndpoint(/client.CallRevokeEndpoint(context.TODO(), /g' \
    -e 's/client\.CallTokenExchangeEndpoint(/client.CallTokenExchangeEndpoint(context.TODO(), /g' \
    -e 's/client\.CallDeviceAuthorizationEndpoint(/client.CallDeviceAuthorizationEndpoint(context.TODO(), /g' \
    -e 's/client\.JWTProfileExchange(/client.JWTProfileExchange(context.TODO(), /g' \
    -e 's/profile\.NewJWTProfileTokenSource(/profile.NewJWTProfileTokenSource(context.TODO(), /g' \
    -e 's/profile\.NewJWTProfileTokenSourceFromKeyFileData(/profile.NewJWTProfileTokenSourceFromKeyFileData(context.TODO(), /g' \
    -e 's/profile\.NewJWTProfileTokenSourceFromKeyFile(/profile.NewJWTProfileTokenSourceFromKeyFile(context.TODO(), /g' \
    -e 's/rp\.NewRelyingPartyOIDC(/rp.NewRelyingPartyOIDC(context.TODO(), /g' \
    -e 's/rp\.EndSession(/rp.EndSession(context.TODO(), /g' \
    -e 's/rp\.RevokeToken(/rp.RevokeToken(context.TODO(), /g' \
    -e 's/rp\.DeviceAuthorization(/rp.DeviceAuthorization(context.TODO(), /g' \
    -e 's/rp\.RefreshAccessToken(/rp.RefreshTokens[*oidc.IDTokenClaims](context.TODO(), /g' \
    -e 's/rp\.Userinfo(/rp.Userinfo[*oidc.UserInfo](context.TODO(), /g' \
    -e 's/\brp\.IDTokenVerifier\b/*rp.IDTokenVerifier/g' \
    -e 's/rs\.NewResourceServerClientCredentials(/rs.NewResourceServerClientCredentials(context.TODO(), /g' \
    -e 's/rs\.NewResourceServerJWTProfile(/rs.NewResourceServerJWTProfile(context.TODO(), /g' \
    -e 's/rs\.Introspect(/rs.Introspect[*oidc.IntrospectionResponse](/g' \
    -e 's/tokenexchange\.NewTokenExchanger(/tokenexchange.NewTokenExchanger(context.TODO(), /g' \
    -e 's/tokenexchange\.NewTokenExchangerClientCredentials(/tokenexchange.NewTokenExchangerClientCredentials(context.TODO(), /g' \
    -e 's/tokenexchange\.ExchangeToken(/tokenexchange.ExchangeToken(context.TODO(), /g'
go mod tidy
```
