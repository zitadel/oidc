package op_test

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zitadel/oidc/v3/pkg/op/mock"
)

const (
	audienceClientID = "web-client"
	audienceAPI      = "https://api.example.com"
)

type audienceTokenRequest struct{}

func (audienceTokenRequest) GetAMR() []string        { return nil }
func (audienceTokenRequest) GetAudience() []string   { return []string{audienceAPI} }
func (audienceTokenRequest) GetAuthTime() time.Time  { return time.Time{} }
func (audienceTokenRequest) GetClientID() string     { return audienceClientID }
func (audienceTokenRequest) GetScopes() []string     { return nil }
func (audienceTokenRequest) GetSubject() string      { return "user" }

type separateAudienceRequest struct {
	audienceTokenRequest
	idAudience []string
}

func (r separateAudienceRequest) GetIDTokenAudience() []string { return r.idAudience }

type audienceSigningKey struct {
	key *rsa.PrivateKey
}

func (k audienceSigningKey) Key() any                                  { return k.key }
func (audienceSigningKey) ID() string                                  { return "test-key" }
func (audienceSigningKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }

type audienceTokenCreator struct {
	op.TokenCreator
	storage op.Storage
}

func (c audienceTokenCreator) Storage() op.Storage { return c.storage }

func TestCreateTokenResponseAudiences(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tests := []struct {
		name    string
		request op.IDTokenRequest
		want    []string
	}{
		{"legacy request", audienceTokenRequest{}, []string{audienceAPI, audienceClientID}},
		{"nil audience uses legacy behavior", separateAudienceRequest{}, []string{audienceAPI, audienceClientID}},
		{"empty audience uses the client ID", separateAudienceRequest{idAudience: []string{}}, []string{audienceClientID}},
		{"explicit audience includes the client ID", separateAudienceRequest{idAudience: []string{"second-rp"}}, []string{"second-rp", audienceClientID}},
		{"explicit audience does not duplicate the client ID", separateAudienceRequest{idAudience: []string{audienceClientID}}, []string{audienceClientID}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			storage := mock.NewMockStorage(ctrl)
			client := mock.NewMockClient(ctrl)
			restrictScopes := func(scopes []string) []string { return scopes }
			client.EXPECT().AccessTokenType().Return(op.AccessTokenTypeJWT)
			client.EXPECT().ClockSkew().Return(time.Duration(0)).AnyTimes()
			client.EXPECT().GetID().Return(audienceClientID).AnyTimes()
			client.EXPECT().IDTokenLifetime().Return(time.Hour)
			client.EXPECT().RestrictAdditionalAccessTokenScopes().Return(restrictScopes)
			client.EXPECT().RestrictAdditionalIdTokenScopes().Return(restrictScopes)
			client.EXPECT().IDTokenUserinfoClaimsAssertion().Return(false)
			storage.EXPECT().CreateAccessToken(gomock.Any(), tt.request).Return("access-token", time.Now().Add(time.Hour), nil)
			storage.EXPECT().GetPrivateClaimsFromScopes(gomock.Any(), "user", audienceClientID, gomock.Any()).Return(nil, nil)
			storage.EXPECT().SigningKey(gomock.Any()).Return(audienceSigningKey{key: key}, nil).Times(2)

			ctx := op.ContextWithIssuer(t.Context(), "https://issuer.example.com")
			response, err := op.CreateTokenResponse(ctx, tt.request, client, audienceTokenCreator{storage: storage}, true, "", "")
			require.NoError(t, err)

			assertAudience := func(raw string, want []string) {
				t.Helper()
				token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
				require.NoError(t, err)
				var claims jwt.Claims
				require.NoError(t, token.Claims(&key.PublicKey, &claims))
				require.Equal(t, jwt.Audience(want), claims.Audience)
			}
			assertAudience(response.AccessToken, []string{audienceAPI})
			assertAudience(response.IDToken, tt.want)
		})
	}
}
