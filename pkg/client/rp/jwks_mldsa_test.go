//go:build go1.27

package rp

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tu "github.com/zitadel/oidc/v3/internal/testutil"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestJsonWebKeySet_UnmarshalJSON_MLDSA(t *testing.T) {
	data, err := os.ReadFile("testdata/jwks_mldsa65.json")
	require.NoError(t, err)

	var keySet jsonWebKeySet
	require.NoError(t, json.Unmarshal(data, &keySet))
	require.Len(t, keySet.Keys, 2)

	key, err := oidc.FindMatchingKey("mldsa65-1", oidc.KeyUseSignature, string(jose.MLDSA65), keySet.Keys...)
	require.NoError(t, err)
	pub, ok := key.Key.(*mldsa.PublicKey)
	require.True(t, ok)
	assert.Equal(t, mldsa.MLDSA65(), pub.Parameters())
}

// TestVerifyTokens_MLDSA verifies an ML-DSA signed ID token and its at_hash
// against a remote JWKS that mixes RSA and AKP keys.
func TestVerifyTokens_MLDSA(t *testing.T) {
	signingKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	otherParams, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	const kid = "mldsa65"
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		tu.WebKey.Public(),
		{Key: signingKey.PublicKey(), KeyID: kid, Use: oidc.KeyUseSignature},
	}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(jwks))
	}))
	t.Cleanup(server.Close)

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA65, Key: jose.JSONWebKey{Key: signingKey, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	require.NoError(t, err)

	const accessToken = "access-token"
	atHash, err := oidc.ClaimHash(accessToken, jose.MLDSA65)
	require.NoError(t, err)
	claims := oidc.NewIDTokenClaims(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, tu.ValidAuthTime, tu.ValidNonce, tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew)
	claims.AccessTokenHash = atHash
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := signer.Sign(payload)
	require.NoError(t, err)
	idToken, err := signed.CompactSerialize()
	require.NoError(t, err)

	newVerifier := func(algs ...string) *IDTokenVerifier {
		v := NewIDTokenVerifier(tu.ValidIssuer, tu.ValidClientID, NewRemoteKeySet(server.Client(), server.URL), WithSupportedSigningAlgorithms(algs...), WithNonce(func(context.Context) string { return tu.ValidNonce }))
		v.Offset = time.Second
		return v
	}

	t.Run("valid", func(t *testing.T) {
		got, err := VerifyTokens[*oidc.IDTokenClaims](context.Background(), accessToken, idToken, newVerifier(string(jose.MLDSA65)))
		require.NoError(t, err)
		assert.Equal(t, jose.MLDSA65, got.GetSignatureAlgorithm())
		assert.Equal(t, tu.ValidSubject, got.Subject)
	})
	t.Run("ML-DSA not in supported algs", func(t *testing.T) {
		_, err := VerifyTokens[*oidc.IDTokenClaims](context.Background(), accessToken, idToken, newVerifier())
		assert.ErrorIs(t, err, oidc.ErrSignatureUnsupportedAlg)
	})
	t.Run("wrong access token", func(t *testing.T) {
		_, err := VerifyTokens[*oidc.IDTokenClaims](context.Background(), "other-token", idToken, newVerifier(string(jose.MLDSA65)))
		assert.ErrorIs(t, err, oidc.ErrAtHash)
	})
	t.Run("kid published with another parameter set", func(t *testing.T) {
		jwks.Keys[1].Key = otherParams.PublicKey()
		t.Cleanup(func() { jwks.Keys[1].Key = signingKey.PublicKey() })
		_, err := VerifyTokens[*oidc.IDTokenClaims](context.Background(), accessToken, idToken, newVerifier(string(jose.MLDSA65)))
		assert.ErrorIs(t, err, oidc.ErrSignatureInvalid)
	})
}
