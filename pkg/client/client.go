package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/internal/otel"
	"golang.org/x/oauth2"

	"github.com/zitadel/oidc/v3/pkg/crypto"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

var (
	Encoder = httphelper.Encoder(oidc.NewEncoder())
	Tracer  = otel.Tracer("github.com/zitadel/oidc/pkg/client")
)

// Deprecated: This interface function Auth() is no longer invoked because it violates
// RFC 6749 §2.3: The client MUST NOT use more than one authentication method in each request.
//
// Configure the OAuth2 endpoint AuthStyle (e.g., oauth2.AuthStyleInHeader)
// or use the "authFn" parameter in the related functions for custom needs.
type ClientSecretBasicAuthRequest interface {
	Auth(req *http.Request)
}

// Discover calls the discovery endpoint of the provided issuer and returns its configuration
// It accepts an optional argument "wellknownUrl" which can be used to override the discovery endpoint url
func Discover(ctx context.Context, issuer string, httpClient *http.Client, wellKnownUrl ...string) (*oidc.DiscoveryConfiguration, error) {
	ctx, span := Tracer.Start(ctx, "Discover")
	defer span.End()

	wellKnown := strings.TrimSuffix(issuer, "/") + oidc.DiscoveryEndpoint
	if len(wellKnownUrl) == 1 && wellKnownUrl[0] != "" {
		wellKnown = wellKnownUrl[0]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	discoveryConfig := new(oidc.DiscoveryConfiguration)
	err = httphelper.HttpRequest(httpClient, req, &discoveryConfig)
	if err != nil {
		return nil, errors.Join(oidc.ErrDiscoveryFailed, err)
	}
	slog.DebugContext(ctx, "discover", "config", discoveryConfig)

	if discoveryConfig.Issuer != issuer {
		return nil, oidc.ErrIssuerInvalid
	}
	return discoveryConfig, nil
}

type TokenEndpointCaller interface {
	TokenEndpoint() string
	HttpClient() *http.Client
}

func CallTokenEndpoint(ctx context.Context, request any, caller TokenEndpointCaller) (newToken *oauth2.Token, err error) {
	return CallTokenEndpointWithAuthFn(ctx, request, nil, caller)
}

func CallTokenEndpointWithAuthFn(ctx context.Context, request any, authFn any, caller TokenEndpointCaller) (newToken *oauth2.Token, err error) {
	ctx, span := Tracer.Start(ctx, "callTokenEndpoint")
	defer span.End()

	req, err := httphelper.FormRequest(ctx, caller.TokenEndpoint(), request, Encoder, authFn)
	if err != nil {
		return nil, err
	}

	var body json.RawMessage
	if err := httphelper.HttpRequest(caller.HttpClient(), req, &body); err != nil {
		return nil, err
	}
	tokenRes := new(oidc.AccessTokenResponse)
	if err := json.Unmarshal(body, tokenRes); err != nil {
		return nil, fmt.Errorf("failed to unmarshal token response: %w", err)
	}
	// Keep every field of the response, not only id_token, so callers can read
	// provider specific values such as refresh_expires_in through Token.Extra,
	// the same way golang.org/x/oauth2 does for the code exchange.
	var extra map[string]any
	if err := json.Unmarshal(body, &extra); err != nil {
		return nil, fmt.Errorf("failed to unmarshal token response: %w", err)
	}
	token := &oauth2.Token{
		AccessToken:  tokenRes.AccessToken,
		TokenType:    tokenRes.TokenType,
		RefreshToken: tokenRes.RefreshToken,
		Expiry:       time.Now().UTC().Add(time.Duration(tokenRes.ExpiresIn) * time.Second),
	}
	return token.WithExtra(extra), nil
}

type EndSessionCaller interface {
	GetEndSessionEndpoint() string
	HttpClient() *http.Client
}

func CallEndSessionEndpoint(ctx context.Context, request any, authFn any, caller EndSessionCaller) (*url.URL, error) {
	ctx, span := Tracer.Start(ctx, "CallEndSessionEndpoint")
	defer span.End()

	endpoint := caller.GetEndSessionEndpoint()
	if endpoint == "" {
		return nil, fmt.Errorf("end session %w", ErrEndpointNotSet)
	}

	req, err := httphelper.FormRequest(ctx, endpoint, request, Encoder, authFn)
	if err != nil {
		return nil, err
	}
	client := caller.HttpClient()
	cl := *client
	cl.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, httphelper.MaxResponseBodySize))
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("EndSession failure, %d status code: %s", resp.StatusCode, string(body))
	}
	location, err := resp.Location()
	if err != nil {
		if errors.Is(err, http.ErrNoLocation) {
			return nil, nil
		}
		return nil, err
	}
	return location, nil
}

type RevokeCaller interface {
	GetRevokeEndpoint() string
	HttpClient() *http.Client
}

type RevokeRequest struct {
	Token               string `schema:"token"`
	TokenTypeHint       string `schema:"token_type_hint"`
	ClientID            string `schema:"client_id"`
	ClientSecret        string `schema:"client_secret,omitempty"`
	ClientAssertion     string `schema:"client_assertion,omitempty"`
	ClientAssertionType string `schema:"client_assertion_type,omitempty"`
}

// Deprecated: This function is no longer invoked because it violates
// RFC 6749 §2.3: The client MUST NOT use more than one authentication method in each request.
//
// Configure the OAuth2 endpoint AuthStyle (e.g., oauth2.AuthStyleInHeader)
// or use the "authFn" parameter in the related functions for custom needs.
func (r RevokeRequest) Auth(req *http.Request) {
	if r.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(r.ClientID), url.QueryEscape(r.ClientSecret))
	}
}

func CallRevokeEndpoint(ctx context.Context, request any, authFn any, caller RevokeCaller) error {
	ctx, span := Tracer.Start(ctx, "CallRevokeEndpoint")
	defer span.End()

	endpoint := caller.GetRevokeEndpoint()
	if endpoint == "" {
		return fmt.Errorf("revoke %w", ErrEndpointNotSet)
	}

	req, err := httphelper.FormRequest(ctx, endpoint, request, Encoder, authFn)
	if err != nil {
		return err
	}

	client := caller.HttpClient()
	cl := *client
	cl.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// According to RFC7009 in section 2.2:
	// "The content of the response body is ignored by the client as all
	// necessary information is conveyed in the response code."
	if resp.StatusCode != 200 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, httphelper.MaxResponseBodySize))
		if err == nil {
			return fmt.Errorf("revoke returned status %d and text: %s", resp.StatusCode, string(body))
		} else {
			return fmt.Errorf("revoke returned status %d", resp.StatusCode)
		}
	}
	return nil
}

func CallTokenExchangeEndpoint(ctx context.Context, request any, authFn any, caller TokenEndpointCaller) (resp *oidc.TokenExchangeResponse, err error) {
	ctx, span := Tracer.Start(ctx, "CallTokenExchangeEndpoint")
	defer span.End()

	req, err := httphelper.FormRequest(ctx, caller.TokenEndpoint(), request, Encoder, authFn)
	if err != nil {
		return nil, err
	}
	tokenRes := new(oidc.TokenExchangeResponse)
	if err := httphelper.HttpRequest(caller.HttpClient(), req, &tokenRes); err != nil {
		return nil, err
	}
	return tokenRes, nil
}

// NewSignerFromPrivateKeyByte creates a signer for JWT Profile assertions
// from a PEM encoded private key, see [crypto.BytesToPrivateKey] for the
// supported key types.
//
// ML-DSA keys (Go 1.27 or later) produce ML-DSA signed assertions. The OP in
// this module does not accept those yet: it verifies JWT Profile assertions,
// private_key_jwt client assertions and request objects with RS256, ES256 and
// PS256 only. Use ML-DSA client keys only with OPs that support them.
func NewSignerFromPrivateKeyByte(key []byte, keyID string) (jose.Signer, error) {
	privateKey, algorithm, err := crypto.BytesToPrivateKey(key)
	if err != nil {
		return nil, err
	}
	signingKey := jose.SigningKey{
		Algorithm: algorithm,
		Key:       &jose.JSONWebKey{Key: privateKey, KeyID: keyID},
	}
	return jose.NewSigner(signingKey, &jose.SignerOptions{})
}

func SignedJWTProfileAssertion(clientID string, audience []string, expiration time.Duration, signer jose.Signer) (string, error) {
	jti, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	iat := time.Now()
	exp := iat.Add(expiration)
	return crypto.Sign(&oidc.JWTTokenRequest{
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  audience,
		ExpiresAt: oidc.FromTime(exp),
		IssuedAt:  oidc.FromTime(iat),
		JWTID:     jti.String(),
	}, signer)
}

type DeviceAuthorizationCaller interface {
	GetDeviceAuthorizationEndpoint() string
	HttpClient() *http.Client
}

type deviceAuthorizationOptions struct {
	dpopJKT string
}

type deviceAuthorizationOption func(*deviceAuthorizationOptions)

func (o deviceAuthorizationOption) apply(options *deviceAuthorizationOptions) {
	o(options)
}

// DeviceAuthorizationOption configures a device authorization request.
//
// Experimental: OpenID Connect Key Binding 1.0 is a draft standard.
// This API may change or be removed without a major version bump.
type DeviceAuthorizationOption interface {
	apply(*deviceAuthorizationOptions)
}

// WithDPoPJKT adds the `dpop_jkt` parameter from OpenID Connect Key Binding
// 1.0, Section 3.1 to a device authorization request.
//
// Experimental: OpenID Connect Key Binding 1.0 is a draft standard.
// This API may change or be removed without a major version bump.
func WithDPoPJKT(thumbprint string) DeviceAuthorizationOption {
	return deviceAuthorizationOption(func(options *deviceAuthorizationOptions) {
		options.dpopJKT = thumbprint
	})
}

type deviceAuthorizationRequest struct {
	*oidc.ClientCredentialsRequest
	DPoPJKT string `schema:"dpop_jkt,omitempty"`
}

// CallDeviceAuthorizationEndpoint calls the device authorization endpoint.
func CallDeviceAuthorizationEndpoint(ctx context.Context, request *oidc.ClientCredentialsRequest, caller DeviceAuthorizationCaller, authFn any, opts ...DeviceAuthorizationOption) (*oidc.DeviceAuthorizationResponse, error) {
	ctx, span := Tracer.Start(ctx, "CallDeviceAuthorizationEndpoint")
	defer span.End()
	options := new(deviceAuthorizationOptions)
	for _, opt := range opts {
		opt.apply(options)
	}

	endpoint := caller.GetDeviceAuthorizationEndpoint()
	if endpoint == "" {
		return nil, fmt.Errorf("device authorization %w", ErrEndpointNotSet)
	}

	req, err := httphelper.FormRequest(ctx, endpoint, &deviceAuthorizationRequest{
		ClientCredentialsRequest: request,
		DPoPJKT:                  options.dpopJKT,
	}, Encoder, authFn)
	if err != nil {
		return nil, err
	}

	resp := new(oidc.DeviceAuthorizationResponse)
	if err := httphelper.HttpRequest(caller.HttpClient(), req, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

type DeviceAccessTokenRequest struct {
	*oidc.ClientCredentialsRequest
	oidc.DeviceAccessTokenRequest
}

// Deprecated: This function is no longer invoked because it violates
// RFC 6749 §2.3: The client MUST NOT use more than one authentication method in each request.
//
// Configure the OAuth2 endpoint AuthStyle (e.g., oauth2.AuthStyleInHeader)
// or use the "authFn" parameter in the related functions for custom needs.
func (r *DeviceAccessTokenRequest) Auth(req *http.Request) {
	if r.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(r.ClientID), url.QueryEscape(r.ClientSecret))
	}
}

// CallDeviceAccessTokenEndpointWithAuthFn calls the device access token endpoint, accepting an authFn for custom authentication.
func CallDeviceAccessTokenEndpointWithAuthFn(ctx context.Context, request *DeviceAccessTokenRequest, caller TokenEndpointCaller, authFn any) (*oidc.AccessTokenResponse, error) {
	ctx, span := Tracer.Start(ctx, "CallDeviceAccessTokenEndpoint")
	defer span.End()

	req, err := httphelper.FormRequest(ctx, caller.TokenEndpoint(), request, Encoder, authFn)
	if err != nil {
		return nil, err
	}

	resp := new(oidc.AccessTokenResponse)
	if err := httphelper.HttpRequest(caller.HttpClient(), req, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// Deprecated: Use CallDeviceAccessTokenEndpointWithAuthFn instead.
func CallDeviceAccessTokenEndpoint(ctx context.Context, request *DeviceAccessTokenRequest, caller TokenEndpointCaller) (*oidc.AccessTokenResponse, error) {
	return CallDeviceAccessTokenEndpointWithAuthFn(ctx, request, caller, nil)
}

// maxDeviceTokenTimeouts is how many token requests in a row may time out
// before PollDeviceAccessTokenEndpointWithAuthFn gives up.
const maxDeviceTokenTimeouts = 3

// PollDeviceAccessTokenEndpointWithAuthFn polls the device access token endpoint, accepting an authFn for custom authentication.
func PollDeviceAccessTokenEndpointWithAuthFn(ctx context.Context, interval time.Duration, request *DeviceAccessTokenRequest, caller TokenEndpointCaller, authFn any) (*oidc.AccessTokenResponse, error) {
	ctx, span := Tracer.Start(ctx, "PollDeviceAccessTokenEndpoint")
	defer span.End()

	// "If no value is provided, clients MUST use 5 as the default."
	// (RFC 8628, section 3.2) A non-positive interval would make the loop
	// below spin, each request failing at once on an expired deadline.
	if interval <= 0 {
		interval = 5 * time.Second
	}

	timeouts := 0
	for {
		timer := time.After(interval)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer:
		}

		reqCtx, cancel := context.WithTimeout(ctx, interval)
		resp, err := CallDeviceAccessTokenEndpointWithAuthFn(reqCtx, request, caller, authFn)
		cancel()
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			if ctx.Err() != nil {
				// The caller's context ended, not only this request.
				return nil, ctx.Err()
			}
			timeouts++
			if timeouts >= maxDeviceTokenTimeouts {
				return nil, err
			}
			// "On encountering a connection timeout, clients MUST unilaterally
			// reduce their polling frequency before retrying. The use of an
			// exponential backoff algorithm to achieve this, such as doubling
			// the polling interval on every such connection timeout, is
			// RECOMMENDED." (RFC 8628, section 3.5)
			interval *= 2
			continue
		}
		timeouts = 0
		var target *oidc.Error
		if !errors.As(err, &target) {
			return nil, err
		}
		switch target.ErrorType {
		case oidc.AuthorizationPending:
			continue
		case oidc.SlowDown:
			interval += 5 * time.Second
			continue
		default:
			return nil, err
		}
	}
}

// Deprecated: Use PollDeviceAccessTokenEndpointWithAuthFn instead.
func PollDeviceAccessTokenEndpoint(ctx context.Context, interval time.Duration, request *DeviceAccessTokenRequest, caller TokenEndpointCaller) (*oidc.AccessTokenResponse, error) {
	return PollDeviceAccessTokenEndpointWithAuthFn(ctx, interval, request, caller, nil)
}
