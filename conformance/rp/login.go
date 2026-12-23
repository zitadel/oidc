package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// The client matches the "client" entry of the conformance suite test
// configuration (config/oidcc-rp.json). The secret has 32 characters or more,
// because the suite also uses it as the key of ID tokens signed with HS256.
const (
	clientID     = "zitadel-oidc-rp"
	clientSecret = "conformance-suite-rp-client-secret"
	address      = "127.0.0.1:9997"
	redirectURI  = "http://" + address + "/callback"
)

// login logs in once at the provider of module, the way a web application built
// on pkg/client/rp does: the handlers of the library are served on address and
// a user agent with a cookie jar follows the redirects from /login to the
// provider and back to the callback. It returns what the user agent got to see
// in the end.
//
// Validating what the provider returns is left to the library: nothing of it
// is checked here.
func login(ctx context.Context, httpClient *http.Client, module testModule) (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	cookieHandler := httphelper.NewCookieHandler(key, key, httphelper.WithUnsecure())
	nonce := uuid.NewString()
	authStyle := oauth2.AuthStyleInHeader
	if module.ClientAuth == "client_secret_post" {
		authStyle = oauth2.AuthStyleInParams
	}

	provider, err := rp.NewRelyingPartyOIDC(ctx, module.Issuer, clientID, clientSecret, redirectURI,
		[]string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail},
		rp.WithHTTPClient(httpClient),
		rp.WithPKCE(cookieHandler),
		rp.WithAuthStyle(authStyle),
		rp.WithVerifierOpts(rp.WithNonce(func(context.Context) string { return nonce })),
	)
	if err != nil {
		return "", err
	}
	// Two modules finish before the login is complete, and a module fails when
	// it gets a request after it has finished.
	if module.Name == "oidcc-client-test-discovery-openid-config" {
		// Finishes when the provider configuration has been requested.
		return "provider configuration retrieved", nil
	}
	callback := rp.UserinfoCallback(func(w http.ResponseWriter, r *http.Request, tokens *oidc.Tokens[*oidc.IDTokenClaims], _ string, provider rp.RelyingParty, info *oidc.UserInfo) {
		if tokens.RefreshToken == "" {
			fmt.Fprintf(w, "logged in as %s", info.Subject)
			return
		}
		refreshed, err := rp.RefreshTokens[*oidc.IDTokenClaims](r.Context(), provider, tokens.RefreshToken, "", "")
		if err != nil {
			http.Error(w, "refresh failed: "+err.Error(), http.StatusUnauthorized)
			return
		}
		info, err = rp.Userinfo[*oidc.UserInfo](r.Context(), refreshed.AccessToken, refreshed.Type(), info.Subject, provider)
		if err != nil {
			http.Error(w, "userinfo failed after refresh: "+err.Error(), http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "logged in as %s and refreshed the tokens", info.Subject)
	})
	if module.Name == "oidcc-client-test-discovery-jwks-uri-keys" {
		// Finishes when the keys have been requested, which the library does to
		// verify the ID token. The userinfo request would come after that.
		callback = func(w http.ResponseWriter, _ *http.Request, tokens *oidc.Tokens[*oidc.IDTokenClaims], _ string, _ rp.RelyingParty) {
			fmt.Fprintf(w, "ID token verified for %s", tokens.IDTokenClaims.Subject)
		}
	}

	mux := http.NewServeMux()
	mux.Handle("/login", rp.AuthURLHandler(uuid.NewString, provider, rp.WithURLParam("nonce", nonce)))
	mux.Handle("/callback", rp.CodeExchangeHandler(callback, provider))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return "", err
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	defer server.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", err
	}
	userAgent := &http.Client{Jar: jar, Transport: httpClient.Transport, Timeout: httpClient.Timeout}
	logins := 1
	if module.Name == "oidcc-client-test-signing-key-rotation" {
		// Replaces its keys after the first login, and expects a second login
		// of the same relying party, which has the replaced keys in its cache.
		logins = 2
	}
	var outcome string
	for range logins {
		resp, err := userAgent.Get("http://" + address + "/login")
		if err != nil {
			return "", err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return "", err
		}
		outcome = resp.Status + ": " + strings.TrimSpace(string(body))
	}
	return outcome, nil
}
