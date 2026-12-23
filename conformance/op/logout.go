package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/crypto"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// The library validates the end_session request and redirects the user agent
// afterwards. What happens to the login session is up to the OP, so this file
// ends the session of session.go, asks the user for a confirmation when
// needed, and notifies the clients with a back-channel logout token.

const (
	confirmLogoutPath = "/logout"
	loggedOutPath     = "/logged-out"
)

const confirmLogoutPage = `<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Logout</title></head>
<body>
<form method="POST" action="` + confirmLogoutPath + `">
<p>Do you want to sign out?</p>
<button type="submit">Sign out</button>
</form>
</body>
</html>`

// The conformance suite uses a self-signed certificate.
var backChannelLogoutClient = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}

var _ op.CanTerminateSessionFromRequest = sessionStorage{}

// SupportsBackChannelLogout makes the example OP announce back-channel logout.
func (s sessionStorage) SupportsBackChannelLogout() bool {
	return true
}

// SetUserinfoFromRequest adds the sid claim to the id_token. The library has no
// other way to set it. Refreshed id_tokens have no sid, because the example
// storage does not link a refresh token to its auth request.
func (s sessionStorage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, token op.IDTokenRequest, scopes []string) error {
	if err := s.Storage.SetUserinfoFromRequest(ctx, userinfo, token, scopes); err != nil {
		return err
	}
	req, ok := token.(*storage.AuthRequest)
	if !ok {
		return nil
	}
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if sess, ok := s.sessions.byAuthRequestID[req.GetID()]; ok {
		userinfo.AppendClaims("sid", sess.sid)
	}
	return nil
}

// TerminateSessionFromRequest implements op.CanTerminateSessionFromRequest.
// RP-Initiated Logout 1.0 section 2 requires the OP to ask the user when the
// request has no id_token_hint, or one that does not belong to the session.
func (s sessionStorage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	sess := sessionFromContext(ctx)
	if sess == nil {
		return req.RedirectURI, s.TerminateSession(ctx, req.UserID, req.ClientID)
	}
	if req.IDTokenHintClaims == nil || req.IDTokenHintClaims.SessionID != sess.sid {
		s.sessions.mu.Lock()
		defer s.sessions.mu.Unlock()
		sess.logoutRedirectURI = req.RedirectURI
		return confirmLogoutPath, nil
	}
	return req.RedirectURI, s.endSession(ctx, op.IssuerFromContext(ctx), sess)
}

// confirmLogout asks the user whether to log out and ends the session after
// the confirmation.
func (s sessionStorage) confirmLogout(issuer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFromContext(r.Context())
		if sess == nil {
			http.Redirect(w, r, loggedOutPath, http.StatusFound)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(confirmLogoutPage))
			return
		}
		s.sessions.mu.Lock()
		redirectURI := sess.logoutRedirectURI
		s.sessions.mu.Unlock()
		if redirectURI == "" {
			redirectURI = loggedOutPath
		}
		if err := s.endSession(r.Context(), issuer, sess); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, redirectURI, http.StatusFound)
	}
}

// endSession removes the login session and the tokens of its clients, and
// sends a logout token to the clients that registered a back-channel logout URI.
func (s sessionStorage) endSession(ctx context.Context, issuer string, sess *session) error {
	isEnded := func(_ string, other *session) bool { return other == sess }
	s.sessions.mu.Lock()
	maps.DeleteFunc(s.sessions.byID, isEnded)
	maps.DeleteFunc(s.sessions.byAuthRequestID, isEnded)
	clientIDs := slices.Clone(sess.clientIDs)
	s.sessions.mu.Unlock()

	for _, clientID := range clientIDs {
		if err := s.TerminateSession(ctx, sess.userID, clientID); err != nil {
			return err
		}
		uri, ok := s.backChannelLogoutURIs[clientID]
		if !ok {
			continue
		}
		// The user is logged out of the OP, even if a client can't be notified.
		if err := s.sendLogoutToken(ctx, uri, issuer, clientID, sess); err != nil {
			slog.ErrorContext(ctx, "back-channel logout failed", "client_id", clientID, "error", err)
		}
	}
	return nil
}

func (s sessionStorage) sendLogoutToken(ctx context.Context, uri, issuer, clientID string, sess *session) error {
	claims := oidc.NewLogoutTokenClaims(issuer, sess.userID, oidc.Audience{clientID}, time.Now().Add(2*time.Minute), uuid.NewString(), sess.sid, 0)
	key, err := s.SigningKey(ctx)
	if err != nil {
		return err
	}
	signer, err := op.SignerFromKey(key)
	if err != nil {
		return err
	}
	logoutToken, err := crypto.Sign(claims, signer)
	if err != nil {
		return err
	}
	form := url.Values{"logout_token": {logoutToken}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := backChannelLogoutClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}
