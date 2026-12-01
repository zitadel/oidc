package rp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/securecookie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	tu "github.com/zitadel/oidc/v3/internal/testutil"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestDeprecatedLoggerCompatibility(t *testing.T) {
	previous := slog.Default()
	configured := slog.New(slog.NewTextHandler(new(strings.Builder), nil))

	rp := &relyingParty{}
	require.NoError(t, WithLogger(configured)(rp))
	assert.Same(t, previous, slog.Default())

	logger, ok := rp.Logger(context.Background())
	assert.Same(t, configured, logger)
	assert.True(t, ok)

	assert.NotPanics(t, func() {
		require.NoError(t, WithLogger(nil)(&relyingParty{}))
	})

	logger, ok = (&relyingParty{}).Logger(context.Background())
	assert.Same(t, previous, logger)
	assert.True(t, ok)
}

func testIDTokenVerifier() *IDTokenVerifier {
	return &IDTokenVerifier{
		Issuer:            tu.ValidIssuer,
		MaxAgeIAT:         2 * time.Minute,
		ClientID:          tu.ValidClientID,
		Offset:            time.Second,
		SupportedSignAlgs: []string{string(tu.SignatureAlgorithm)},
		KeySet:            tu.KeySet{},
		MaxAge:            2 * time.Minute,
		ACR:               tu.ACRVerify,
		AZP:               oidc.DefaultAZPVerifier(tu.ValidClientID),
		Nonce:             func(context.Context) string { return tu.ValidNonce },
	}
}

func Test_verifyTokenResponse(t *testing.T) {
	verifier := testIDTokenVerifier()
	tests := []struct {
		name       string
		oauth2Only bool
		tokens     func() (token *oauth2.Token, want *oidc.Tokens[*oidc.IDTokenClaims])
		wantErr    error
	}{
		{
			name:       "success, oauth2 only",
			oauth2Only: true,
			tokens: func() (*oauth2.Token, *oidc.Tokens[*oidc.IDTokenClaims]) {
				accessToken, _ := tu.ValidAccessToken()
				token := &oauth2.Token{
					AccessToken: accessToken,
				}
				return token, &oidc.Tokens[*oidc.IDTokenClaims]{
					Token: token,
				}
			},
		},
		{
			name:       "id_token missing error",
			oauth2Only: false,
			tokens: func() (*oauth2.Token, *oidc.Tokens[*oidc.IDTokenClaims]) {
				accessToken, _ := tu.ValidAccessToken()
				token := &oauth2.Token{
					AccessToken: accessToken,
				}
				return token, &oidc.Tokens[*oidc.IDTokenClaims]{
					Token: token,
				}
			},
			wantErr: ErrMissingIDToken,
		},
		{
			// Some providers signal "no id_token" with an empty string instead
			// of omitting the field. An empty string is never a parseable JWT,
			// so it must be treated the same as a missing id_token, not handed
			// to the verifier. RefreshTokens tolerates ErrMissingIDToken.
			name:       "id_token empty string",
			oauth2Only: false,
			tokens: func() (*oauth2.Token, *oidc.Tokens[*oidc.IDTokenClaims]) {
				accessToken, _ := tu.ValidAccessToken()
				token := &oauth2.Token{
					AccessToken: accessToken,
				}
				token = token.WithExtra(map[string]any{
					"id_token": "",
				})
				return token, &oidc.Tokens[*oidc.IDTokenClaims]{
					Token: token,
				}
			},
			wantErr: ErrMissingIDToken,
		},
		{
			name:       "verify tokens error",
			oauth2Only: false,
			tokens: func() (*oauth2.Token, *oidc.Tokens[*oidc.IDTokenClaims]) {
				accessToken, _ := tu.ValidAccessToken()
				token := &oauth2.Token{
					AccessToken: accessToken,
				}
				token = token.WithExtra(map[string]any{
					"id_token": "foobar",
				})
				return token, nil
			},
			wantErr: oidc.ErrParse,
		},
		{
			name:       "success, with id_token",
			oauth2Only: false,
			tokens: func() (*oauth2.Token, *oidc.Tokens[*oidc.IDTokenClaims]) {
				accessToken, _ := tu.ValidAccessToken()
				token := &oauth2.Token{
					AccessToken: accessToken,
				}
				idToken, claims := tu.ValidIDToken()
				token = token.WithExtra(map[string]any{
					"id_token": idToken,
				})
				return token, &oidc.Tokens[*oidc.IDTokenClaims]{
					Token:         token,
					IDTokenClaims: claims,
					IDToken:       idToken,
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rp := &relyingParty{
				oauth2Only:      tt.oauth2Only,
				idTokenVerifier: verifier,
			}
			token, want := tt.tokens()
			got, err := verifyTokenResponse[*oidc.IDTokenClaims](context.Background(), token, rp, false)
			require.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, want, got)
		})
	}
}

// An ID Token from a refresh SHOULD NOT have a nonce, and one that has a nonce
// must carry the nonce of the original authentication (OIDC Core 1.0 section 12.2).
func Test_verifyTokenResponse_refreshed(t *testing.T) {
	tests := []struct {
		name    string
		nonce   string
		wantErr error
	}{
		{name: "no nonce", nonce: ""},
		{name: "original nonce", nonce: tu.ValidNonce},
		{name: "other nonce", nonce: "other", wantErr: oidc.ErrNonceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rp := &relyingParty{idTokenVerifier: testIDTokenVerifier()}
			accessToken, _ := tu.ValidAccessToken()
			idToken, claims := tu.NewIDToken(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, tu.ValidAuthTime, tt.nonce, tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew, "")
			token := (&oauth2.Token{AccessToken: accessToken}).WithExtra(map[string]any{"id_token": idToken})

			got, err := verifyTokenResponse[*oidc.IDTokenClaims](context.Background(), token, rp, true)
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, claims, got.IDTokenClaims)
		})
	}

	t.Run("a nonce the relying party does not expect", func(t *testing.T) {
		// The default Nonce function returns "", so a refreshed ID token that
		// carries a nonce cannot match the original authentication.
		verifier := testIDTokenVerifier()
		verifier.Nonce = func(context.Context) string { return "" }
		rp := &relyingParty{idTokenVerifier: verifier}
		accessToken, _ := tu.ValidAccessToken()
		idToken, _ := tu.NewIDToken(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, tu.ValidAuthTime, tu.ValidNonce, tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew, "")
		token := (&oauth2.Token{AccessToken: accessToken}).WithExtra(map[string]any{"id_token": idToken})

		_, err := verifyTokenResponse[*oidc.IDTokenClaims](context.Background(), token, rp, true)
		require.ErrorIs(t, err, oidc.ErrNonceInvalid)
	})

	t.Run("code exchange still requires the nonce", func(t *testing.T) {
		rp := &relyingParty{idTokenVerifier: testIDTokenVerifier()}
		accessToken, _ := tu.ValidAccessToken()
		idToken, _ := tu.NewIDToken(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, tu.ValidAuthTime, "", tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew, "")
		token := (&oauth2.Token{AccessToken: accessToken}).WithExtra(map[string]any{"id_token": idToken})

		_, err := verifyTokenResponse[*oidc.IDTokenClaims](context.Background(), token, rp, false)
		require.ErrorIs(t, err, oidc.ErrNonceInvalid)
	})

	// A refreshed ID Token keeps the auth_time of the original authentication,
	// which may be older than max_age by the time the tokens are refreshed.
	oldAuthTime := time.Now().Add(-10 * time.Minute)
	t.Run("refresh accepts an auth_time older than max_age", func(t *testing.T) {
		rp := &relyingParty{idTokenVerifier: testIDTokenVerifier()}
		accessToken, _ := tu.ValidAccessToken()
		idToken, claims := tu.NewIDToken(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, oldAuthTime, "", tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew, "")
		token := (&oauth2.Token{AccessToken: accessToken}).WithExtra(map[string]any{"id_token": idToken})

		got, err := verifyTokenResponse[*oidc.IDTokenClaims](context.Background(), token, rp, true)
		require.NoError(t, err)
		assert.Equal(t, claims, got.IDTokenClaims)
	})

	t.Run("code exchange still checks max_age", func(t *testing.T) {
		rp := &relyingParty{idTokenVerifier: testIDTokenVerifier()}
		accessToken, _ := tu.ValidAccessToken()
		idToken, _ := tu.NewIDToken(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, oldAuthTime, tu.ValidNonce, tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew, "")
		token := (&oauth2.Token{AccessToken: accessToken}).WithExtra(map[string]any{"id_token": idToken})

		_, err := verifyTokenResponse[*oidc.IDTokenClaims](context.Background(), token, rp, false)
		require.ErrorIs(t, err, oidc.ErrAuthTimeToOld)
	})
}

func Test_PKCEFromDiscovery(t *testing.T) {
	tests := []struct {
		name     string
		methods  []string
		expected bool
	}{
		{name: "nil", methods: nil, expected: false},
		{name: "empty", methods: []string{}, expected: false},
		{name: "invalid", methods: []string{"invalid"}, expected: false},
		{name: "plain", methods: []string{"plain"}, expected: true},
		{name: "S256", methods: []string{"S256"}, expected: true},
		{name: "both", methods: []string{"plain", "S256"}, expected: true},
		{name: "mixed", methods: []string{"invalid", "S256"}, expected: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != oidc.DiscoveryEndpoint {
						w.WriteHeader(http.StatusNotFound)
						return
					}

					if err := json.NewEncoder(w).Encode(map[string]interface{}{
						"issuer":                           "http://" + r.Host,
						"code_challenge_methods_supported": tt.methods,
					}); err != nil {
						t.Fatalf("unexpected error encoding '%v' to JSON: %v", tt.methods, err)
					}
				}))
			defer server.Close()

			t.Log("issuer", server.URL)

			clientID := t.Name() + "-client"
			clientSecret := t.Name() + "-secret"
			targetURL := "http://local-site"
			rp, err := NewRelyingPartyOIDC(
				t.Context(),
				server.URL,
				clientID,
				clientSecret,
				targetURL,
				nil,
				WithPKCEFromDiscovery(nil),
			)

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if rp == nil {
				t.Fatalf("relying party is nil")
			}

			if rp.IsPKCE() != tt.expected {
				t.Fatalf("expected PKCE to be %v, got %v", tt.expected, rp.IsPKCE())
			}
		})
	}
}

func Test_Oauth2OnlyRPWithPKCEFromDiscovery(t *testing.T) {
	rp, err := NewRelyingPartyOAuth(&oauth2.Config{}, WithPKCEFromDiscovery(nil))

	if !errors.Is(err, ErrInvalidOption) {
		t.Fatal("Oauth2 only RP should return an invalid option error when called with 'WithPKCEFromDiscovery'")
	}

	if !strings.Contains(err.Error(), "PKCE from discovery is not supported for OAuth2 only relying parties") {
		t.Fatal("Wrong error message returned when calling 'WithPKCEFromDiscovery' on an OAuth2 only relying party")
	}

	if rp != nil {
		t.Fatal("RP should be nil when calling 'WithPKCEFromDiscovery' on an OAuth2 only relying party")
	}
}

func Test_CodeExchangeHandler_JWTProfileAudience(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	var assertion string
	var server *httptest.Server
	// The handler runs on the server's goroutine: assert, not require
	// (require calls t.FailNow, which only the test goroutine may call).
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case oidc.DiscoveryEndpoint:
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 server.URL,
				"authorization_endpoint": server.URL + "/authorize",
				"token_endpoint":         server.URL + "/token",
				"jwks_uri":               server.URL + "/keys",
			}))
		case "/token":
			assert.NoError(t, r.ParseForm())
			assertion = r.PostForm.Get("client_assertion")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "", "http://local-site/callback", nil,
		WithJWTProfile(SignerFromKeyAndKeyID(keyPEM, "key-id")))
	require.NoError(t, err)

	handler := CodeExchangeHandler(func(w http.ResponseWriter, r *http.Request, tokens *oidc.Tokens[*oidc.IDTokenClaims], state string, rp RelyingParty) {
		t.Fatal("callback must not be reached, the token endpoint refuses the code")
	}, rp)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/callback?code=abc&state=xyz", nil))

	require.NotEmpty(t, assertion, "code exchange must authenticate with a client assertion")
	var claims oidc.JWTTokenRequest
	_, err = oidc.ParseToken(assertion, &claims)
	require.NoError(t, err)
	// RFC 7523bis: the issuer identifier is the sole audience value; the
	// token endpoint must not appear. Keycloak 26 and Microsoft Entra ID
	// refuse assertions with more than one audience.
	assert.Equal(t, oidc.Audience{server.URL}, claims.Audience)
}

// newIssServer serves a discovery document that advertises RFC 9207
// support or not, and a token endpoint that refuses every code: a callback
// that passes the iss check fails with "failed to exchange token".
func newIssServer(t *testing.T, supported bool) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	// The handler runs on the server's goroutine: assert, not require.
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case oidc.DiscoveryEndpoint:
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 server.URL,
				"authorization_endpoint": server.URL + "/authorize",
				"token_endpoint":         server.URL + "/token",
				"jwks_uri":               server.URL + "/keys",
				"authorization_response_iss_parameter_supported": supported,
			}))
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func Test_CodeExchangeHandler_Iss(t *testing.T) {
	const (
		exchanged = "exchanged"
		rejected  = "rejected"
		errored   = "errored"
	)
	// "$issuer" stands for the URL of the test server.
	tests := []struct {
		name      string
		supported bool
		params    url.Values
		formPost  bool
		want      string
	}{
		{
			name:      "advertised, iss matches",
			supported: true,
			params:    url.Values{"code": {"abc"}, "iss": {"$issuer"}},
			want:      exchanged,
		},
		{
			name:      "advertised, iss missing",
			supported: true,
			params:    url.Values{"code": {"abc"}},
			want:      rejected,
		},
		{
			name:      "advertised, iss differs",
			supported: true,
			params:    url.Values{"code": {"abc"}, "iss": {"https://other.example.com"}},
			want:      rejected,
		},
		{
			name:      "advertised, iss with a trailing slash",
			supported: true,
			params:    url.Values{"code": {"abc"}, "iss": {"$issuer/"}},
			want:      rejected,
		},
		{
			name:      "advertised, second iss differs",
			supported: true,
			params:    url.Values{"code": {"abc"}, "iss": {"$issuer", "https://other.example.com"}},
			want:      rejected,
		},
		{
			name:   "not advertised, iss missing",
			params: url.Values{"code": {"abc"}},
			want:   exchanged,
		},
		{
			name:   "not advertised, iss matches",
			params: url.Values{"code": {"abc"}, "iss": {"$issuer"}},
			want:   exchanged,
		},
		{
			name:   "not advertised, iss differs",
			params: url.Values{"code": {"abc"}, "iss": {"https://other.example.com"}},
			want:   rejected,
		},
		{
			name:      "error response, iss matches",
			supported: true,
			params:    url.Values{"error": {"access_denied"}, "iss": {"$issuer"}},
			want:      errored,
		},
		{
			name:      "error response, iss missing",
			supported: true,
			params:    url.Values{"error": {"access_denied"}},
			want:      rejected,
		},
		{
			name:   "error response, iss differs",
			params: url.Values{"error": {"access_denied"}, "iss": {"https://other.example.com"}},
			want:   rejected,
		},
		{
			name:      "form_post, iss matches",
			supported: true,
			params:    url.Values{"code": {"abc"}, "iss": {"$issuer"}},
			formPost:  true,
			want:      exchanged,
		},
		{
			name:      "form_post, iss differs",
			supported: true,
			params:    url.Values{"code": {"abc"}, "iss": {"https://other.example.com"}},
			formPost:  true,
			want:      rejected,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newIssServer(t, tt.supported)
			var got, desc string
			rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "secret", "http://local-site/callback", nil,
				WithUnauthorizedHandler(func(w http.ResponseWriter, r *http.Request, d string, state string) {
					got, desc = rejected, d
					if strings.HasPrefix(d, "failed to exchange token") {
						got = exchanged
					}
				}),
				WithErrorHandler(func(w http.ResponseWriter, r *http.Request, errorType string, errorDesc string, state string) {
					got, desc = errored, errorType
				}),
			)
			require.NoError(t, err)
			require.Equal(t, tt.supported, rp.(HasAuthorizationResponseIss).AuthorizationResponseIssRequired())

			params := url.Values{"state": {"xyz"}}
			for key, values := range tt.params {
				for _, v := range values {
					params.Add(key, strings.ReplaceAll(v, "$issuer", server.URL))
				}
			}
			r := httptest.NewRequest(http.MethodGet, "/callback?"+params.Encode(), nil)
			if tt.formPost {
				r = httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(params.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			handler := CodeExchangeHandler(func(w http.ResponseWriter, r *http.Request, tokens *oidc.Tokens[*oidc.IDTokenClaims], state string, rp RelyingParty) {
				t.Fatal("callback must not be reached, the token endpoint refuses the code")
			}, rp)
			handler.ServeHTTP(httptest.NewRecorder(), r)

			assert.Equal(t, tt.want, got, desc)
			if tt.want == rejected {
				assert.Contains(t, desc, ErrAuthorizationResponseIss.Error())
			}
		})
	}
}

func TestVerifyAuthorizationResponseIss(t *testing.T) {
	const issuer = "https://op.example.com"
	tests := []struct {
		name    string
		rp      RelyingParty
		form    url.Values
		wantErr bool
	}{
		{
			name: "matches",
			rp:   &relyingParty{issuer: issuer, issRequired: true},
			form: url.Values{"iss": {issuer}},
		},
		{
			name:    "differs",
			rp:      &relyingParty{issuer: issuer},
			form:    url.Values{"iss": {"https://other.example.com"}},
			wantErr: true,
		},
		{
			name:    "missing and required",
			rp:      &relyingParty{issuer: issuer, issRequired: true},
			form:    url.Values{},
			wantErr: true,
		},
		{
			name: "missing and not required",
			rp:   &relyingParty{issuer: issuer},
			form: url.Values{},
		},
		{
			name: "OAuth2-only relying party has no issuer to compare with",
			rp:   &relyingParty{oauth2Only: true},
			form: url.Values{"iss": {"https://other.example.com"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyAuthorizationResponseIss(tt.rp, tt.form)
			if tt.wantErr {
				assert.ErrorIs(t, err, ErrAuthorizationResponseIss)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// jwtProfileServer is a discovery document plus token and revocation
// endpoints that record each request and refuse it: the tests are about how
// the client authenticates, not about the response.
type jwtProfileServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
}

func newJWTProfileServer(t *testing.T) *jwtProfileServer {
	t.Helper()
	s := &jwtProfileServer{}
	// The handler runs on the server's goroutine: assert, not require.
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case oidc.DiscoveryEndpoint:
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 s.URL,
				"authorization_endpoint": s.URL + "/authorize",
				"token_endpoint":         s.URL + "/token",
				"revocation_endpoint":    s.URL + "/revoke",
				"jwks_uri":               s.URL + "/keys",
			}))
		case "/token", "/revoke":
			assert.NoError(t, r.ParseForm())
			s.mu.Lock()
			s.requests = append(s.requests, r)
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func testSigner(t *testing.T) Option {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return WithJWTProfile(SignerFromKeyAndKeyID(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "key-id"))
}

// requireJWTProfileAssertion checks that r authenticated with a JWT profile
// assertion only, and returns the assertion's jti.
func requireJWTProfileAssertion(t *testing.T, r *http.Request, issuer string) string {
	t.Helper()
	assert.Equal(t, oidc.ClientAssertionTypeJWTAssertion, r.PostForm.Get("client_assertion_type"))
	_, hasSecret := r.PostForm["client_secret"]
	assert.False(t, hasSecret, "a client_secret parameter next to the assertion is a second authentication method")
	_, _, hasBasic := r.BasicAuth()
	assert.False(t, hasBasic)

	var claims oidc.JWTTokenRequest
	_, err := oidc.ParseToken(r.PostForm.Get("client_assertion"), &claims)
	require.NoError(t, err)
	assert.Equal(t, "client", claims.Issuer)
	assert.Equal(t, "client", claims.Subject)
	assert.Equal(t, oidc.Audience{issuer}, claims.Audience)
	require.NotEmpty(t, claims.JWTID)
	return claims.JWTID
}

func Test_RefreshTokens_JWTProfile(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "", "http://local-site/callback", nil, testSigner(t))
	require.NoError(t, err)

	for range 2 {
		_, err = RefreshTokens[*oidc.IDTokenClaims](t.Context(), rp, "refresh-token", "", "")
		require.Error(t, err)
	}

	require.Len(t, server.requests, 2)
	jtis := map[string]bool{}
	for _, r := range server.requests {
		assert.Equal(t, "refresh-token", r.PostForm.Get("refresh_token"))
		jtis[requireJWTProfileAssertion(t, r, server.URL)] = true
	}
	assert.Len(t, jtis, 2, "every refresh must sign a new assertion")
}

// An OAuth-only relying party has no issuer: its assertion names the token
// endpoint as the audience instead of an empty string.
func Test_RefreshTokens_JWTProfileOAuthOnly(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOAuth(&oauth2.Config{
		ClientID: "client",
		Endpoint: oauth2.Endpoint{AuthURL: server.URL + "/authorize", TokenURL: server.URL + "/token"},
	}, testSigner(t))
	require.NoError(t, err)

	_, err = RefreshTokens[*oidc.IDTokenClaims](t.Context(), rp, "refresh-token", "", "")
	require.Error(t, err)

	require.Len(t, server.requests, 1)
	requireJWTProfileAssertion(t, server.requests[0], server.URL+"/token")
}

func Test_RefreshTokens_CallerAssertionWins(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "", "http://local-site/callback", nil, testSigner(t))
	require.NoError(t, err)

	_, err = RefreshTokens[*oidc.IDTokenClaims](t.Context(), rp, "refresh-token", "caller-assertion", "caller-type")
	require.Error(t, err)

	require.Len(t, server.requests, 1)
	assert.Equal(t, "caller-assertion", server.requests[0].PostForm.Get("client_assertion"))
	assert.Equal(t, "caller-type", server.requests[0].PostForm.Get("client_assertion_type"))
}

func Test_RefreshTokens_ClientSecretWithoutSigner(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "secret", "http://local-site/callback", nil)
	require.NoError(t, err)

	_, err = RefreshTokens[*oidc.IDTokenClaims](t.Context(), rp, "refresh-token", "", "")
	require.Error(t, err)

	require.Len(t, server.requests, 1)
	assert.Equal(t, "secret", server.requests[0].PostForm.Get("client_secret"))
	assert.Empty(t, server.requests[0].PostForm.Get("client_assertion"))
}

func Test_RefreshTokens_JWTProfileKeepsAuthStyleInHeader(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "secret", "http://local-site/callback", nil,
		testSigner(t), WithAuthStyle(oauth2.AuthStyleInHeader))
	require.NoError(t, err)

	_, err = RefreshTokens[*oidc.IDTokenClaims](t.Context(), rp, "refresh-token", "", "")
	require.Error(t, err)

	require.Len(t, server.requests, 1)
	user, pass, ok := server.requests[0].BasicAuth()
	assert.True(t, ok)
	assert.Equal(t, "client", user)
	assert.Equal(t, "secret", pass)
	assert.Empty(t, server.requests[0].PostForm.Get("client_assertion"))
}

func Test_RevokeToken_JWTProfile(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "", "http://local-site/callback", nil, testSigner(t))
	require.NoError(t, err)

	err = RevokeToken(t.Context(), rp, "refresh-token", "refresh_token")
	require.Error(t, err)

	require.Len(t, server.requests, 1)
	assert.Equal(t, "refresh-token", server.requests[0].PostForm.Get("token"))
	assert.Equal(t, "client", server.requests[0].PostForm.Get("client_id"))
	requireJWTProfileAssertion(t, server.requests[0], server.URL)
}

func Test_RevokeToken_ClientSecretWithoutSigner(t *testing.T) {
	server := newJWTProfileServer(t)
	rp, err := NewRelyingPartyOIDC(t.Context(), server.URL, "client", "secret", "http://local-site/callback", nil)
	require.NoError(t, err)

	err = RevokeToken(t.Context(), rp, "refresh-token", "refresh_token")
	require.Error(t, err)

	require.Len(t, server.requests, 1)
	assert.Equal(t, "secret", server.requests[0].PostForm.Get("client_secret"))
	assert.Empty(t, server.requests[0].PostForm.Get("client_assertion"))
}

// The PKCE code_verifier uses the 32-random-octet construction recommended by
// RFC 7636, section 4.1, and the code_challenge is its S256 hash.
func TestGenerateAndStoreCodeChallenge(t *testing.T) {
	key := []byte("test1234test1234test1234test1234")
	tests := []struct {
		name          string
		cookieHandler *httphelper.CookieHandler
		generate      func(*http.Request, http.ResponseWriter, RelyingParty) (string, error)
	}{
		{
			name:          "GenerateAndStoreCodeChallenge",
			cookieHandler: httphelper.NewCookieHandler(key, key, httphelper.WithUnsecure()),
			generate: func(_ *http.Request, w http.ResponseWriter, rp RelyingParty) (string, error) {
				return GenerateAndStoreCodeChallenge(w, rp)
			},
		},
		{
			name: "GenerateAndStoreCodeChallengeWithRequest",
			cookieHandler: httphelper.NewRequestAwareCookieHandler(func(*http.Request) (*securecookie.SecureCookie, error) {
				return securecookie.New(key, key), nil
			}, httphelper.WithUnsecure()),
			generate: GenerateAndStoreCodeChallengeWithRequest,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rp := &relyingParty{cookieHandler: tt.cookieHandler}

			seen := make(map[string]bool)
			for range 10 {
				rec := httptest.NewRecorder()
				challenge, err := tt.generate(httptest.NewRequest(http.MethodGet, "/login", nil), rec, rp)
				require.NoError(t, err)

				req := httptest.NewRequest(http.MethodGet, "/callback", nil)
				for _, c := range rec.Result().Cookies() {
					req.AddCookie(c)
				}
				verifier, err := rp.CookieHandler().CheckCookie(req, pkceCode)
				require.NoError(t, err)

				decoded, err := base64.RawURLEncoding.DecodeString(verifier)
				require.NoError(t, err)
				assert.Len(t, decoded, 32)
				assert.Equal(t, oidc.NewSHACodeChallenge(verifier), challenge)
				assert.False(t, seen[verifier], "code_verifier repeated")
				seen[verifier] = true
			}
		})
	}
}

// RefreshTokens verifies the ID token of the refresh response as a refreshed one
// (#509): it may leave out the nonce and keeps the original auth_time.
func Test_RefreshTokens_RefreshedIDToken(t *testing.T) {
	tests := []struct {
		name     string
		nonce    string
		authTime time.Time
		wantErr  error
	}{
		{name: "no nonce", authTime: tu.ValidAuthTime},
		{name: "original nonce", nonce: tu.ValidNonce, authTime: tu.ValidAuthTime},
		{name: "other nonce", nonce: "other", authTime: tu.ValidAuthTime, wantErr: oidc.ErrNonceInvalid},
		{name: "auth_time older than max_age", authTime: time.Now().Add(-10 * time.Minute)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			accessToken, _ := tu.ValidAccessToken()
			idToken, claims := tu.NewIDToken(tu.ValidIssuer, tu.ValidSubject, tu.ValidAudience, tu.ValidExpiration, tt.authTime, tt.nonce, tu.ValidACR, tu.ValidAMR, tu.ValidClientID, tu.ValidSkew, "")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
					"access_token":  accessToken,
					"token_type":    "Bearer",
					"expires_in":    3600,
					"refresh_token": "new-refresh-token",
					"id_token":      idToken,
				}))
			}))
			t.Cleanup(server.Close)
			rp := &relyingParty{
				oauthConfig:     &oauth2.Config{ClientID: tu.ValidClientID, Endpoint: oauth2.Endpoint{TokenURL: server.URL}},
				httpClient:      server.Client(),
				idTokenVerifier: testIDTokenVerifier(),
			}

			got, err := RefreshTokens[*oidc.IDTokenClaims](t.Context(), rp, "refresh-token", "", "")
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, claims, got.IDTokenClaims)
			assert.Equal(t, idToken, got.IDToken)
		})
	}
}
