package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestDiscover(t *testing.T) {
	type wantFields struct {
		UILocalesSupported bool
	}

	type args struct {
		issuer       string
		wellKnownUrl []string
	}
	tests := []struct {
		name       string
		args       args
		wantFields *wantFields
		wantErr    error
	}{
		{
			name: "spotify", // https://github.com/zitadel/oidc/issues/406
			args: args{
				issuer: "https://accounts.spotify.com",
			},
			wantFields: &wantFields{
				UILocalesSupported: true,
			},
			wantErr: nil,
		},
		{
			name: "discovery failed",
			args: args{
				issuer: "https://example.com",
			},
			wantErr: oidc.ErrDiscoveryFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Discover(context.Background(), tt.args.issuer, http.DefaultClient, tt.args.wellKnownUrl...)
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantFields == nil {
				return
			}
			assert.Equal(t, tt.args.issuer, got.Issuer)
			if tt.wantFields.UILocalesSupported {
				assert.NotEmpty(t, got.UILocalesSupported)
			}
		})
	}
}

type mockRevokeCaller struct {
	endpoint   string
	httpClient *http.Client
}

func (m *mockRevokeCaller) GetRevokeEndpoint() string {
	return m.endpoint
}

func (m *mockRevokeCaller) HttpClient() *http.Client {
	return m.httpClient
}

type mockEndSessionCaller struct {
	endpoint   string
	httpClient *http.Client
}

func (m *mockEndSessionCaller) GetEndSessionEndpoint() string {
	return m.endpoint
}

func (m *mockEndSessionCaller) HttpClient() *http.Client {
	return m.httpClient
}

type mockDeviceAuthorizationCaller struct {
	endpoint   string
	httpClient *http.Client
}

func (m *mockDeviceAuthorizationCaller) GetDeviceAuthorizationEndpoint() string {
	return m.endpoint
}

func (m *mockDeviceAuthorizationCaller) HttpClient() *http.Client {
	return m.httpClient
}

func TestCallDeviceAuthorizationEndpointOptions(t *testing.T) {
	tests := []struct {
		name    string
		opts    []DeviceAuthorizationOption
		wantJKT string
	}{
		{name: "without options"},
		{name: "with dpop_jkt", opts: []DeviceAuthorizationOption{WithDPoPJKT("thumbprint")}, wantJKT: "thumbprint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				form     url.Values
				parseErr error
			)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				parseErr = r.ParseForm()
				if parseErr != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				form = r.PostForm
				_, _ = w.Write([]byte("{}"))
			}))
			defer server.Close()

			caller := &mockDeviceAuthorizationCaller{endpoint: server.URL, httpClient: server.Client()}
			request := &oidc.ClientCredentialsRequest{ClientID: "client", Scope: []string{"openid"}}
			_, err := CallDeviceAuthorizationEndpoint(context.Background(), request, caller, nil, tt.opts...)
			require.NoError(t, err)
			require.NoError(t, parseErr)
			assert.Equal(t, "client", form.Get("client_id"))
			assert.Equal(t, "openid", form.Get("scope"))
			assert.Equal(t, tt.wantJKT, form.Get("dpop_jkt"))
		})
	}
}

func TestCallTokenEndpoint_PreservesExtraFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"access_token": "new-access-token",
			"token_type": "Bearer",
			"refresh_token": "new-refresh-token",
			"expires_in": 3600,
			"id_token": "new-id-token",
			"refresh_expires_in": 7200,
			"session_state": "session-1"
		}`))
	}))
	defer server.Close()

	caller := &mockTokenCaller{endpoint: server.URL, httpClient: server.Client()}
	token, err := CallTokenEndpoint(context.Background(), &oidc.RefreshTokenRequest{RefreshToken: "old-refresh-token"}, caller)
	require.NoError(t, err)

	assert.Equal(t, "new-access-token", token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.Equal(t, "new-refresh-token", token.RefreshToken)
	assert.Equal(t, "new-id-token", token.Extra("id_token"))
	assert.Equal(t, float64(7200), token.Extra("refresh_expires_in"))
	assert.Equal(t, "session-1", token.Extra("session_state"))
}

func TestCallTokenEndpoint_InvalidResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`["not", "an", "object"]`))
	}))
	defer server.Close()

	caller := &mockTokenCaller{endpoint: server.URL, httpClient: server.Client()}
	_, err := CallTokenEndpoint(context.Background(), &oidc.RefreshTokenRequest{RefreshToken: "old-refresh-token"}, caller)
	require.Error(t, err)
}

type mockTokenCaller struct {
	endpoint   string
	httpClient *http.Client
}

func (m *mockTokenCaller) TokenEndpoint() string {
	return m.endpoint
}

func (m *mockTokenCaller) HttpClient() *http.Client {
	return m.httpClient
}

func TestCallRevokeEndpoint_CheckRedirectUnchanged(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	customErr := errors.New("custom redirect error")
	customRedirect := func(_ *http.Request, _ []*http.Request) error {
		return customErr
	}

	tests := []struct {
		name          string
		initialClient *http.Client
		checkFn       func(t *testing.T, client *http.Client)
	}{
		{
			name:          "nil CheckRedirect",
			initialClient: &http.Client{CheckRedirect: nil},
			checkFn: func(t *testing.T, client *http.Client) {
				assert.Nil(t, client.CheckRedirect)
			},
		},
		{
			name:          "custom CheckRedirect",
			initialClient: &http.Client{CheckRedirect: customRedirect},
			checkFn: func(t *testing.T, client *http.Client) {
				require.NotNil(t, client.CheckRedirect)
				assert.Equal(t, reflect.ValueOf(customRedirect).Pointer(), reflect.ValueOf(client.CheckRedirect).Pointer())
				assert.ErrorIs(t, client.CheckRedirect(nil, nil), customErr)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			caller := &mockRevokeCaller{
				endpoint:   server.URL,
				httpClient: tt.initialClient,
			}
			req := &RevokeRequest{
				Token: "test-token",
			}
			err := CallRevokeEndpoint(context.Background(), req, nil, caller)
			require.NoError(t, err)
			tt.checkFn(t, tt.initialClient)
		})
	}
}

func TestCallEndSessionEndpoint_CheckRedirectUnchanged(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/callback", http.StatusFound)
	}))
	defer server.Close()

	customErr := errors.New("custom redirect error")
	customRedirect := func(_ *http.Request, _ []*http.Request) error {
		return customErr
	}

	tests := []struct {
		name          string
		initialClient *http.Client
		checkFn       func(t *testing.T, client *http.Client)
	}{
		{
			name:          "nil CheckRedirect",
			initialClient: &http.Client{CheckRedirect: nil},
			checkFn: func(t *testing.T, client *http.Client) {
				assert.Nil(t, client.CheckRedirect)
			},
		},
		{
			name:          "custom CheckRedirect",
			initialClient: &http.Client{CheckRedirect: customRedirect},
			checkFn: func(t *testing.T, client *http.Client) {
				require.NotNil(t, client.CheckRedirect)
				assert.Equal(t, reflect.ValueOf(customRedirect).Pointer(), reflect.ValueOf(client.CheckRedirect).Pointer())
				assert.ErrorIs(t, client.CheckRedirect(nil, nil), customErr)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			caller := &mockEndSessionCaller{
				endpoint:   server.URL,
				httpClient: tt.initialClient,
			}
			req := &oidc.EndSessionRequest{
				IdTokenHint: "test-id-token",
			}
			loc, err := CallEndSessionEndpoint(context.Background(), req, nil, caller)
			require.NoError(t, err)
			require.NotNil(t, loc)
			assert.Equal(t, "https://example.com/callback", loc.String())
			tt.checkFn(t, tt.initialClient)
		})
	}
}

func TestSignedJWTProfileAssertion_JWTID(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	require.NoError(t, err)

	jti := func() string {
		assertion, err := SignedJWTProfileAssertion("client", []string{"https://issuer.example"}, time.Minute, signer)
		require.NoError(t, err)
		var claims oidc.JWTTokenRequest
		_, err = oidc.ParseToken(assertion, &claims)
		require.NoError(t, err)
		return claims.JWTID
	}
	// OpenID Connect Core 1.0, section 9 (private_key_jwt): jti is required
	// and must be unique, so the authorization server can refuse a replay.
	first, second := jti(), jti()
	assert.NotEmpty(t, first)
	assert.NotEqual(t, first, second)
}

func TestSignedJWTProfileAssertion_Audience(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	require.NoError(t, err)

	for _, tt := range []struct {
		name     string
		audience []string
		want     any
	}{
		{"single audience is a string", []string{"https://issuer.example"}, "https://issuer.example"},
		{"multiple audiences are an array", []string{"one", "two"}, []any{"one", "two"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertion, err := SignedJWTProfileAssertion("client", tt.audience, time.Minute, signer)
			require.NoError(t, err)
			var payload map[string]any
			_, err = oidc.ParseToken(assertion, &payload)
			require.NoError(t, err)
			assert.Equal(t, tt.want, payload["aud"])
		})
	}
}

func pollDeviceAccessToken(ctx context.Context, interval time.Duration, srv *httptest.Server) (*oidc.AccessTokenResponse, error) {
	return PollDeviceAccessTokenEndpointWithAuthFn(ctx, interval,
		&DeviceAccessTokenRequest{DeviceAccessTokenRequest: oidc.DeviceAccessTokenRequest{
			GrantType:  oidc.GrantTypeDeviceCode,
			DeviceCode: "device-code",
		}},
		&mockTokenCaller{endpoint: srv.URL, httpClient: srv.Client()}, nil)
}

// awaitClientGiveUp blocks a test server's handler until the client gives up
// on the request, or until stop is closed. The handler reads the request body
// first: net/http notices a closed connection only once the body is read.
func awaitClientGiveUp(r *http.Request, stop <-chan struct{}) {
	_ = r.ParseForm()
	select {
	case <-r.Context().Done():
	case <-stop:
	}
}

// TestPollDeviceAccessTokenEndpointRetriesAfterTimeout checks that a token
// request that times out is retried at a lower polling frequency, as
// RFC 8628, section 3.5, requires, instead of ending the poll.
func TestPollDeviceAccessTokenEndpointRetriesAfterTimeout(t *testing.T) {
	t.Parallel()
	stop := make(chan struct{})
	const interval = 100 * time.Millisecond
	var (
		mu       sync.Mutex
		arrivals []time.Time
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		first := len(arrivals) == 1
		mu.Unlock()
		if first {
			// Answer only after the client gave up on the request.
			awaitClientGiveUp(r, stop)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"token","token_type":"Bearer"}`))
	}))
	defer srv.Close()
	defer close(stop)

	resp, err := pollDeviceAccessToken(context.Background(), interval, srv)
	require.NoError(t, err)
	assert.Equal(t, "token", resp.AccessToken)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, arrivals, 2)
	// The first request times out after one interval, and the retry waits
	// for the doubled interval, so it comes about three intervals later.
	// Without the backoff it would come after two.
	assert.GreaterOrEqual(t, arrivals[1].Sub(arrivals[0]), 5*interval/2)
}

// TestPollDeviceAccessTokenEndpointGivesUpAfterTimeouts checks that the poll
// ends with the request's error once several requests in a row time out,
// even when the caller's context has no deadline.
func TestPollDeviceAccessTokenEndpointGivesUpAfterTimeouts(t *testing.T) {
	t.Parallel()
	stop := make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		awaitClientGiveUp(r, stop)
	}))
	defer srv.Close()
	defer close(stop)

	_, err := pollDeviceAccessToken(context.Background(), 20*time.Millisecond, srv)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int32(maxDeviceTokenTimeouts), calls.Load())
}

// TestPollDeviceAccessTokenEndpointContextDeadline checks that the poll
// still ends when the caller's own context expires.
func TestPollDeviceAccessTokenEndpointContextDeadline(t *testing.T) {
	t.Parallel()
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		awaitClientGiveUp(r, stop)
	}))
	defer srv.Close()
	defer close(stop)

	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	_, err := pollDeviceAccessToken(ctx, 50*time.Millisecond, srv)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// TestPollDeviceAccessTokenEndpointNonPositiveInterval checks that an
// interval the server left out or sent as zero falls back to the default
// of 5 seconds instead of making the poll spin.
func TestPollDeviceAccessTokenEndpointNonPositiveInterval(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}))
	defer srv.Close()

	for _, interval := range []time.Duration{0, -time.Minute} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		start := time.Now()
		_, err := pollDeviceAccessToken(ctx, interval, srv)
		cancel()
		// The poll waits out the default interval, so it is the caller's
		// deadline that ends it. With the interval as given, every request
		// would fail at once and the poll would return right away.
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond, "interval %v", interval)
	}
	assert.Zero(t, calls.Load(), "token requests before the default interval elapsed")
}
