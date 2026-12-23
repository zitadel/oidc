//go:build go1.27 && !fips140v1.0

package op_test

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zitadel/oidc/v3/pkg/op/mock"
)

type mldsa65SigningKey struct {
	id  string
	key *mldsa.PrivateKey
}

func (k mldsa65SigningKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.MLDSA65 }
func (k mldsa65SigningKey) Key() any                                    { return k.key }
func (k mldsa65SigningKey) ID() string                                  { return k.id }

type mldsa65PublicKey struct {
	id  string
	key *mldsa.PublicKey
}

func (k mldsa65PublicKey) ID() string                         { return k.id }
func (k mldsa65PublicKey) Algorithm() jose.SignatureAlgorithm { return jose.MLDSA65 }
func (k mldsa65PublicKey) Use() string                        { return oidc.KeyUseSignature }
func (k mldsa65PublicKey) Key() any                           { return k.key }

type idTokenRequest struct{}

func (idTokenRequest) GetAMR() []string       { return []string{"pwd"} }
func (idTokenRequest) GetAudience() []string  { return []string{"client"} }
func (idTokenRequest) GetAuthTime() time.Time { return time.Now().Add(-time.Minute) }
func (idTokenRequest) GetClientID() string    { return "client" }
func (idTokenRequest) GetScopes() []string    { return nil }
func (idTokenRequest) GetSubject() string     { return "user" }

// TestCreateIDToken_MLDSA signs an ID token with an ML-DSA-65 key, publishes
// the key on the JWKS endpoint and verifies the token, its at_hash and c_hash.
func TestCreateIDToken_MLDSA(t *testing.T) {
	const (
		issuer      = "https://op.example.com"
		kid         = "mldsa65"
		accessToken = "access-token"
		code        = "authorization-code"
	)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	storage := mock.NewMockStorage(ctrl)
	storage.EXPECT().SigningKey(gomock.Any()).Return(mldsa65SigningKey{id: kid, key: key}, nil).AnyTimes()
	storage.EXPECT().KeySet(gomock.Any()).Return([]op.Key{mldsa65PublicKey{id: kid, key: key.PublicKey()}}, nil).AnyTimes()
	client := mock.NewMockClient(ctrl)
	client.EXPECT().ClockSkew().Return(time.Duration(0)).AnyTimes()
	client.EXPECT().RestrictAdditionalIdTokenScopes().Return(func(scopes []string) []string { return scopes }).AnyTimes()
	client.EXPECT().IDTokenUserinfoClaimsAssertion().Return(false).AnyTimes()

	t.Run("JWKS", func(t *testing.T) {
		rec := httptest.NewRecorder()
		op.Keys(rec, httptest.NewRequest(http.MethodGet, "/keys", nil), storage)
		require.Equal(t, http.StatusOK, rec.Code)

		var raw struct {
			Keys []map[string]any `json:"keys"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
		require.Len(t, raw.Keys, 1)
		assert.Equal(t, "AKP", raw.Keys[0]["kty"])
		assert.Equal(t, "ML-DSA-65", raw.Keys[0]["alg"])
		assert.Equal(t, kid, raw.Keys[0]["kid"])
		assert.NotEmpty(t, raw.Keys[0]["pub"])
		assert.NotContains(t, raw.Keys[0], "priv")
	})

	idToken, err := op.CreateIDToken(context.Background(), issuer, idTokenRequest{}, time.Minute, accessToken, code, storage, client)
	require.NoError(t, err)

	jws, err := jose.ParseSignedCompact(idToken, []jose.SignatureAlgorithm{jose.MLDSA65})
	require.NoError(t, err)
	assert.Equal(t, kid, jws.Signatures[0].Header.KeyID)

	verifier := op.NewIDTokenHintVerifier(issuer, &op.OpenIDKeySet{Storage: storage}, op.WithSupportedIDTokenHintSigningAlgorithms(string(jose.MLDSA65)))
	claims, err := op.VerifyIDTokenHint[*oidc.IDTokenClaims](context.Background(), idToken, verifier)
	require.NoError(t, err)
	assert.Equal(t, jose.MLDSA65, claims.GetSignatureAlgorithm())
	assert.Equal(t, "user", claims.Subject)

	wantAtHash, err := oidc.ClaimHash(accessToken, jose.MLDSA65)
	require.NoError(t, err)
	assert.Equal(t, wantAtHash, claims.AccessTokenHash)
	wantCHash, err := oidc.ClaimHash(code, jose.MLDSA65)
	require.NoError(t, err)
	assert.Equal(t, wantCHash, claims.CodeHash)
}
