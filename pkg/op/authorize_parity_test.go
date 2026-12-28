package op_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	// A native client, so the only registered response type is `code` and the
	// loopback redirect_uri below is accepted without dev mode.
	parityClientID    = "parity"
	parityRedirectURI = "http://localhost:9999/callback"
	parityState       = "parity-state"
)

// authorizePath is one of the two /authorize implementations the library
// ships, both over the same provider.
type authorizePath struct {
	name    string
	handler http.Handler
}

func authorizePaths(provider op.OpenIDProvider) []authorizePath {
	return []authorizePath{
		{name: "Provider", handler: provider},
		{name: "op.Server", handler: op.RegisterLegacyServer(
			op.NewLegacyServer(provider, *op.DefaultEndpoints),
			op.AuthorizeCallbackHandler(provider),
		)},
	}
}

// getAuthorize sends query to the provider's authorization endpoint.
func getAuthorize(t *testing.T, provider op.OpenIDProvider, handler http.Handler, query url.Values) *httptest.ResponseRecorder {
	t.Helper()
	u, err := url.Parse(provider.AuthorizationEndpoint().Absolute(testIssuer))
	require.NoError(t, err)
	u.RawQuery = query.Encode()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u.String(), nil))
	return rec
}

// parityQuery is an /authorize request the client is entitled to make, for a
// case to break in exactly one way.
func parityQuery() url.Values {
	return url.Values{
		"client_id":     {parityClientID},
		"redirect_uri":  {parityRedirectURI},
		"response_type": {string(oidc.ResponseTypeCode)},
		"scope":         {oidc.ScopeOpenID},
		"state":         {parityState},
	}
}

// assertDelivered asserts that rec is an RFC 6749 4.1.2.1 error response
// delivered to the client's redirect_uri, and returns its parameters so the
// caller can assert what applies to its own case.
func assertDelivered(t *testing.T, rec *httptest.ResponseRecorder, wantError string) url.Values {
	t.Helper()
	return assertDeliveredTo(t, rec, parityRedirectURI, parityState, wantError)
}

// assertDeliveredTo asserts that the error was redirected to redirectURI,
// with state echoed.
func assertDeliveredTo(t *testing.T, rec *httptest.ResponseRecorder, redirectURI, state, wantError string) url.Values {
	t.Helper()
	require.Equal(t, http.StatusFound, rec.Code)

	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, redirectURI, location.Scheme+"://"+location.Host+location.Path)

	params := location.Query()
	if fragment := location.EscapedFragment(); fragment != "" {
		// A response type that is not `code` defaults to response_mode
		// fragment, which both paths honour.
		params, err = url.ParseQuery(fragment)
		require.NoError(t, err)
	}
	assert.Equal(t, wantError, params.Get("error"))
	assert.Equal(t, state, params.Get("state"),
		"state must be echoed, or the client cannot correlate the error")
	return params
}

// TestAuthorizeErrorParity holds the two dispatch paths to the same answer for
// the same malformed /authorize request. The rendered refusals differ in body
// by design, since the Provider path writes text/plain through http.Error
// while the op.Server path writes JSON, so only the status, the Location and
// the delivered parameters are compared.
func TestAuthorizeErrorParity(t *testing.T) {
	storage.RegisterClients(storage.NativeClient(parityClientID, parityRedirectURI))

	tests := []struct {
		name string
		// break mutates an otherwise valid request into the one under test.
		break_ func(url.Values)
		// wantError is the error code expected at the client's redirect_uri.
		// Empty means the refusal must be rendered at the endpoint instead.
		wantError string
	}{
		{
			// The reported symptom: a response type the client has not
			// registered is the client's error to see, not the endpoint's to
			// render.
			name:      "unregistered response_type",
			break_:    func(q url.Values) { q.Set("response_type", string(oidc.ResponseTypeIDToken)) },
			wantError: "unauthorized_client",
		},
		{
			name:      "prompt none with another value",
			break_:    func(q url.Values) { q.Set("prompt", "none consent") },
			wantError: "invalid_request",
		},
		{
			name:      "missing scope",
			break_:    func(q url.Values) { q.Del("scope") },
			wantError: "invalid_request",
		},
		{
			// RFC 7636, section 4.4.1: an unsupported transformation is an
			// invalid_request, not a challenge to be compared as plain.
			name: "unsupported code_challenge_method",
			break_: func(q url.Values) {
				q.Set("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
				q.Set("code_challenge_method", "S512")
			},
			wantError: "invalid_request",
		},
		{
			// Nothing has been validated against the client yet, so there is
			// no redirect_uri to deliver to.
			name:   "missing redirect_uri",
			break_: func(q url.Values) { q.Del("redirect_uri") },
		},
		{
			// Delivering here would make the endpoint an open redirect.
			name:   "unregistered redirect_uri",
			break_: func(q url.Values) { q.Set("redirect_uri", "http://localhost:9999/elsewhere") },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, path := range authorizePaths(testProvider) {
				t.Run(path.name, func(t *testing.T) {
					query := parityQuery()
					tt.break_(query)
					rec := getAuthorize(t, testProvider, path.handler, query)

					if tt.wantError == "" {
						assert.Equal(t, http.StatusBadRequest, rec.Code)
						assert.Empty(t, rec.Header().Get("Location"),
							"a refusal raised before the redirect_uri was validated must not be delivered")
						return
					}
					params := assertDelivered(t, rec, tt.wantError)
					assert.NotEmpty(t, params.Get("error_description"))
				})
			}
		})
	}
}

// TestAuthorizeRequestObjectNotSupportedParity covers the one refusal that
// needs a provider configured without Request Object support, which the shared
// testProvider has enabled.
func TestAuthorizeRequestObjectNotSupportedParity(t *testing.T) {
	storage.RegisterClients(storage.NativeClient(parityClientID, parityRedirectURI))

	config := *testConfig
	config.RequestObjectSupported = false
	provider := newTestProvider(&config)

	for _, path := range authorizePaths(provider) {
		t.Run(path.name, func(t *testing.T) {
			query := parityQuery()
			query.Set("request", "not.a.request.object")

			assertDelivered(t, getAuthorize(t, provider, path.handler, query), "request_not_supported")
		})
	}
}

// TestAuthorizeErrorFormPostParity holds both dispatch paths to delivering an
// error as a form post when the request asked for it, and only then.
func TestAuthorizeErrorFormPostParity(t *testing.T) {
	storage.RegisterClients(storage.WebClient("parity-web", "secret", "https://example.com/callback"))

	tests := []struct {
		name      string
		break_    func(url.Values)
		wantError string
	}{
		{
			name:      "missing response_type",
			break_:    func(q url.Values) { q.Del("response_type") },
			wantError: "invalid_request",
		},
		{
			name: "unsupported code_challenge_method",
			break_: func(q url.Values) {
				q.Set("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
				q.Set("code_challenge_method", "S512")
			},
			wantError: "invalid_request",
		},
		{
			// Refused by the storage, after validation.
			name:      "prompt none, not logged in",
			break_:    func(q url.Values) { q.Set("prompt", oidc.PromptNone) },
			wantError: "login_required",
		},
	}
	for _, tt := range tests {
		for _, path := range authorizePaths(testProvider) {
			t.Run(tt.name+"/"+path.name, func(t *testing.T) {
				query := parityQuery()
				query.Set("client_id", "parity-web")
				query.Set("redirect_uri", "https://example.com/callback")
				tt.break_(query)

				assertDeliveredTo(t, getAuthorize(t, testProvider, path.handler, query), "https://example.com/callback", parityState, tt.wantError)

				query.Set("response_mode", string(oidc.ResponseModeFormPost))
				rec := getAuthorize(t, testProvider, path.handler, query)
				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
				assert.Empty(t, rec.Header().Get("Location"))
				assert.Contains(t, rec.Body.String(), `<form method="post" action="https://example.com/callback">`)
				assert.Contains(t, rec.Body.String(), `name="error" value="`+tt.wantError+`"`)
				assert.Contains(t, rec.Body.String(), `name="state" value="`+parityState+`"`)

				// The same request sent as a POST (OIDC Core 1.0, section 3.1.2.1).
				post := httptest.NewRequest(http.MethodPost, testProvider.AuthorizationEndpoint().Absolute(testIssuer), strings.NewReader(query.Encode()))
				post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec = httptest.NewRecorder()
				path.handler.ServeHTTP(rec, post)
				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Contains(t, rec.Body.String(), `name="error" value="`+tt.wantError+`"`)

				// An unregistered redirect_uri must not be posted to either.
				query.Set("redirect_uri", "https://example.com/elsewhere")
				rec = getAuthorize(t, testProvider, path.handler, query)
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				assert.NotContains(t, rec.Body.String(), "<form")
			})
		}
	}
}

// TestAuthorizeCallbackErrorFormPostParity covers an error at the auth
// callback, where the response mode comes from the stored auth request.
func TestAuthorizeCallbackErrorFormPostParity(t *testing.T) {
	stor := testProvider.Storage().(routesTestStorage)
	ctx := op.ContextWithIssuer(context.Background(), testIssuer)

	for _, path := range authorizePaths(testProvider) {
		t.Run(path.name, func(t *testing.T) {
			// The auth request is not marked done, so the callback answers interaction_required.
			authReq, err := stor.CreateAuthRequest(ctx, &oidc.AuthRequest{
				ClientID:     "web",
				RedirectURI:  "https://example.com",
				Scopes:       oidc.SpaceDelimitedArray{oidc.ScopeOpenID},
				ResponseType: oidc.ResponseTypeCode,
				ResponseMode: oidc.ResponseModeFormPost,
				State:        "state1",
			}, "id1")
			require.NoError(t, err)

			rec := getAuthCallback(testProvider, path.handler, authReq.GetID())
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Empty(t, rec.Header().Get("Location"))
			assert.Contains(t, rec.Body.String(), `<form method="post" action="https://example.com">`)
			assert.Contains(t, rec.Body.String(), `name="error" value="interaction_required"`)
			assert.Contains(t, rec.Body.String(), `name="state" value="state1"`)
		})
	}
}
