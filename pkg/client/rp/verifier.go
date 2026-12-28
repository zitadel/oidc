package rp

import (
	"context"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// VerifyTokens implement the Token Response Validation as defined in OIDC specification
// https://openid.net/specs/openid-connect-core-1_0.html#TokenResponseValidation
func VerifyTokens[C oidc.IDClaims](ctx context.Context, accessToken, idToken string, v *IDTokenVerifier) (claims C, err error) {
	return verifyTokens[C](ctx, accessToken, idToken, v, false)
}

// verifyTokens is [VerifyTokens]. With refreshed, the ID token is checked as one
// from a refresh token response (see [verifyIDToken]).
func verifyTokens[C oidc.IDClaims](ctx context.Context, accessToken, idToken string, v *IDTokenVerifier, refreshed bool) (claims C, err error) {
	ctx, span := client.Tracer.Start(ctx, "VerifyTokens")
	defer span.End()

	var nilClaims C

	claims, err = verifyIDToken[C](ctx, idToken, v, refreshed)
	if err != nil {
		return nilClaims, err
	}
	if err := VerifyAccessToken(accessToken, claims.GetAccessTokenHash(), claims.GetSignatureAlgorithm()); err != nil {
		return nilClaims, err
	}
	return claims, nil
}

// VerifyIDToken validates the id token according to
// https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation
func VerifyIDToken[C oidc.Claims](ctx context.Context, token string, v *IDTokenVerifier) (claims C, err error) {
	return verifyIDToken[C](ctx, token, v, false)
}

// verifyIDToken is [VerifyIDToken]. With refreshed, the token is an ID token from
// a refresh token response, which differs from the original ID token as described in
// https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse:
// it SHOULD NOT have a nonce, so a missing one is accepted while a present one is
// still checked, and its auth_time is that of the original authentication, so
// max_age is not checked. That section also requires iss, sub and aud to match the
// original ID token, which is not known here: iss and aud are checked against the
// issuer and the client ID of the verifier, and sub by [RefreshTokensForSubject].
func verifyIDToken[C oidc.Claims](ctx context.Context, token string, v *IDTokenVerifier, refreshed bool) (claims C, err error) {
	ctx, span := client.Tracer.Start(ctx, "VerifyIDToken")
	defer span.End()

	var nilClaims C

	decrypted, err := oidc.DecryptToken(token)
	if err != nil {
		return nilClaims, err
	}
	payload, err := oidc.ParseToken(decrypted, &claims)
	if err != nil {
		return nilClaims, err
	}

	if err := oidc.CheckSubject(claims); err != nil {
		return nilClaims, err
	}

	if err := oidc.CheckIssuerWithISSVerifier(claims, v.Issuer, v.ISS); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckAudience(claims, v.ClientID); err != nil {
		return nilClaims, err
	}

	azp := v.AZP
	if azp == nil {
		// An IDTokenVerifier built as a struct literal, as was common before the
		// AZP field existed, leaves it nil. Keep the default check it had then
		// instead of calling a nil function.
		azp = oidc.DefaultAZPVerifier(v.ClientID)
	}
	if err = oidc.CheckAZPVerifier(claims, azp); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckSignature(ctx, decrypted, payload, claims, v.SupportedSignAlgs, v.KeySet); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckExpiration(claims, expirationOffset(v.Offset, v.ExpirationLeeway)); err != nil {
		return nilClaims, err
	}

	if err = oidc.CheckIssuedAt(claims, v.MaxAgeIAT, v.Offset); err != nil {
		return nilClaims, err
	}

	if v.Nonce != nil && !(refreshed && claims.GetNonce() == "") {
		if err = oidc.CheckNonce(claims, v.Nonce(ctx)); err != nil {
			return nilClaims, err
		}
	}

	if err = oidc.CheckAuthorizationContextClassReference(claims, v.ACR); err != nil {
		return nilClaims, err
	}

	if !refreshed {
		if err = oidc.CheckAuthTime(claims, v.MaxAge); err != nil {
			return nilClaims, err
		}
	}

	return claims, nil
}

type IDTokenVerifier oidc.Verifier

// VerifyAccessToken validates the access token according to
// https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowTokenValidation
func VerifyAccessToken(accessToken, atHash string, sigAlgorithm jose.SignatureAlgorithm) error {
	if atHash == "" {
		return nil
	}

	actual, err := oidc.ClaimHash(accessToken, sigAlgorithm)
	if err != nil {
		return err
	}
	if actual != atHash {
		return oidc.ErrAtHash
	}
	return nil
}

// NewIDTokenVerifier returns a oidc.Verifier suitable for ID token verification.
func NewIDTokenVerifier(issuer, clientID string, keySet oidc.KeySet, options ...VerifierOption) *IDTokenVerifier {
	v := &IDTokenVerifier{
		Issuer:   issuer,
		ClientID: clientID,
		KeySet:   keySet,
		Offset:   time.Second,
		Nonce: func(_ context.Context) string {
			return ""
		},
		AZP: oidc.DefaultAZPVerifier(clientID),
	}

	for _, opts := range options {
		opts(v)
	}

	return v
}

// VerifierOption is the type for providing dynamic options to the IDTokenVerifier
type VerifierOption func(*IDTokenVerifier)

// WithISSVerifier sets a custom verifier for validating the `iss` (issuer) claim.
func WithISSVerifier(verifier oidc.ISSVerifier) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.ISS = verifier
	}
}

// WithIssuedAtOffset mitigates the risk of iat to be in the future
// because of clock skews with the ability to add an offset to the current time.
// Unless WithExpirationLeeway is set, the offset also applies to the exp check,
// so a larger offset makes tokens expire earlier.
func WithIssuedAtOffset(offset time.Duration) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.Offset = offset
	}
}

// WithExpirationLeeway accepts an ID token until leeway after its exp, to
// allow for clock skew between the RP and the OP. When leeway is positive,
// the offset from WithIssuedAtOffset applies only to the iat check, so that a
// large offset for iat no longer makes tokens expire early. A leeway of zero
// or less keeps the previous behavior, where the offset also applies to exp.
func WithExpirationLeeway(leeway time.Duration) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.ExpirationLeeway = leeway
	}
}

// WithIssuedAtMaxAge provides the ability to define the maximum duration between iat and now
func WithIssuedAtMaxAge(maxAge time.Duration) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.MaxAgeIAT = maxAge
	}
}

// WithNonce sets the function to check the nonce
func WithNonce(nonce func(context.Context) string) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.Nonce = nonce
	}
}

// WithACRVerifier sets the verifier for the acr claim
func WithACRVerifier(verifier oidc.ACRVerifier) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.ACR = verifier
	}
}

// WithAZPVerifier sets the verifier for the azp claim
func WithAZPVerifier(verifier oidc.AZPVerifier) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.AZP = verifier
	}
}

// WithAuthTimeMaxAge provides the ability to define the maximum duration between auth_time and now
func WithAuthTimeMaxAge(maxAge time.Duration) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.MaxAge = maxAge
	}
}

// WithSupportedSigningAlgorithms overwrites the default RS256 signing algorithm
func WithSupportedSigningAlgorithms(algs ...string) VerifierOption {
	return func(v *IDTokenVerifier) {
		v.SupportedSignAlgs = algs
	}
}

// expirationOffset returns the offset to pass to oidc.CheckExpiration. A
// positive leeway accepts a token until leeway after its exp, in place of
// offset, which is added to the current time and so shortens the token's
// lifetime instead.
func expirationOffset(offset, leeway time.Duration) time.Duration {
	if leeway > 0 {
		return -leeway
	}
	return offset
}
