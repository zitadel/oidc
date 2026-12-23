//go:build go1.27 && !fips140v1.0

package rp

import (
	"crypto/elliptic"
	"crypto/mldsa"
	"net/http"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestKeyBindingAlgMatchesKey_MLDSA(t *testing.T) {
	mustPub := func(params mldsa.Parameters) *mldsa.PublicKey {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		return key.PublicKey()
	}
	mldsa44 := mustPub(mldsa.MLDSA44())
	mldsa65 := mustPub(mldsa.MLDSA65())
	mldsa87 := mustPub(mldsa.MLDSA87())
	ecP256 := &mustECKey(t, elliptic.P256()).PublicKey

	tests := []struct {
		name string
		alg  jose.SignatureAlgorithm
		pub  any
		want bool
	}{
		{name: "ML-DSA-44 key with ML-DSA-44", alg: jose.MLDSA44, pub: mldsa44, want: true},
		{name: "ML-DSA-65 key with ML-DSA-65", alg: jose.MLDSA65, pub: mldsa65, want: true},
		{name: "ML-DSA-87 key with ML-DSA-87", alg: jose.MLDSA87, pub: mldsa87, want: true},
		{name: "ML-DSA-44 key with ML-DSA-65", alg: jose.MLDSA65, pub: mldsa44, want: false},
		{name: "ML-DSA-65 key with ES256", alg: jose.ES256, pub: mldsa65, want: false},
		{name: "ML-DSA-65 key with EdDSA", alg: jose.EdDSA, pub: mldsa65, want: false},
		{name: "P-256 key with ML-DSA-65", alg: jose.MLDSA65, pub: ecP256, want: false},
		{name: "opaque key with ML-DSA-65", alg: jose.MLDSA65, pub: "opaque", want: true},
		{name: "nil ML-DSA key", alg: jose.MLDSA65, pub: (*mldsa.PublicKey)(nil), want: false},
		{name: "zero value ML-DSA key", alg: jose.MLDSA65, pub: &mldsa.PublicKey{}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, keyBindingAlgMatchesKey(tt.alg, tt.pub))
		})
	}
}

func TestWithKeyBinding_MLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	rp := &relyingParty{oauthConfig: &oauth2.Config{Scopes: []string{"openid"}}}
	require.ErrorIs(t, WithKeyBinding(key, jose.MLDSA44)(rp), ErrInvalidKeyBinding)
	require.NoError(t, WithKeyBinding(key, jose.MLDSA65)(rp))

	const htu = "https://op.example.com/token"
	proof, err := rp.SignDPoPProof(http.MethodPost, htu, "authorization-code")
	require.NoError(t, err)

	jws, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.MLDSA65})
	require.NoError(t, err)
	require.Len(t, jws.Signatures, 1)
	embedded := jws.Signatures[0].Header.JSONWebKey
	require.NotNil(t, embedded, "proof must embed the public jwk")
	assert.True(t, embedded.IsPublic())
	assert.True(t, key.PublicKey().Equal(embedded.Key))

	_, err = jws.Verify(embedded)
	require.NoError(t, err)

	thumbprint, err := oidc.JWKThumbprint(embedded)
	require.NoError(t, err)
	assert.Equal(t, rp.KeyBindingThumbprint(), thumbprint)
}

func TestVerifyKeyBindingIDToken_MLDSACnf(t *testing.T) {
	opKey := mustECKey(t, elliptic.P256())
	boundKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	expectedJKT, err := oidc.JWKThumbprint(&jose.JSONWebKey{Key: boundKey.PublicKey()})
	require.NoError(t, err)

	token := signKeyBoundIDToken(t, opKey, string(oidc.IDTokenTypeDPoP), boundKey.PublicKey())
	assert.NoError(t, verifyKeyBindingIDToken(token, jose.ES256, expectedJKT))

	token = signKeyBoundIDToken(t, opKey, string(oidc.IDTokenTypeDPoP), otherKey.PublicKey())
	assert.ErrorIs(t, verifyKeyBindingIDToken(token, jose.ES256, expectedJKT), ErrKeyBindingConfirmation)
}
