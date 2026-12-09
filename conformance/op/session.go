package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// The example OP has no single sign-on: every authorization request shows the
// login page and prompt=none always fails. Several conformance tests
// (prompt=none, id_token_hint, max_age) need a logged-in user agent, so this
// file adds a minimal cookie based login session on top of the example.

const (
	sessionCookie = "conformance_session"
	loginPath     = "/login/username"
	callbackPath  = "/auth/callback"
)

type session struct {
	userID   string
	authTime time.Time
}

type sessionKey struct{}

func sessionFromContext(ctx context.Context) *session {
	s, _ := ctx.Value(sessionKey{}).(*session)
	return s
}

type sessions struct {
	mu   sync.Mutex
	byID map[string]*session
}

func (s *sessions) get(id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[id]
}

func (s *sessions) create(sess *session) string {
	b := make([]byte, 32)
	rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[id] = sess
	return id
}

// sessionStorage resumes the login session for prompt=none requests.
type sessionStorage struct {
	*storage.Storage
}

func (s sessionStorage) CreateAuthRequest(ctx context.Context, authReq *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	if !slices.Contains(authReq.Prompt, oidc.PromptNone) {
		return s.Storage.CreateAuthRequest(ctx, authReq, userID)
	}
	sess := sessionFromContext(ctx)
	if sess == nil || (userID != "" && userID != sess.userID) || !maxAgeSatisfied(authReq.MaxAge, sess) {
		return nil, oidc.ErrLoginRequired()
	}
	// The example storage rejects prompt=none, as it has no sessions.
	withoutPrompt := *authReq
	withoutPrompt.Prompt = nil
	req, err := s.Storage.CreateAuthRequest(ctx, &withoutPrompt, userID)
	if err != nil {
		return nil, err
	}
	if err := s.CompleteAuthRequest(req.GetID(), sess.userID, sess.authTime); err != nil {
		return nil, err
	}
	return req, nil
}

func maxAgeSatisfied(maxAge *uint, sess *session) bool {
	return maxAge == nil || time.Since(sess.authTime) <= time.Duration(*maxAge)*time.Second
}

// sessionMiddleware loads the login session into the request context, skips
// the login page when the session can be reused and starts a new session after
// a successful login.
func sessionMiddleware(stor *storage.Storage, sessions *sessions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cookie, err := r.Cookie(sessionCookie); err == nil {
				if sess := sessions.get(cookie.Value); sess != nil {
					r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess))
				}
			}
			if r.URL.Path != loginPath {
				next.ServeHTTP(w, r)
				return
			}
			switch r.Method {
			case http.MethodGet:
				if resumeSession(w, r, stor) {
					return
				}
			case http.MethodPost:
				// parse before the login handler consumes the body, so the
				// auth request id is still available after the login.
				if err := r.ParseForm(); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w = &loginResponseWriter{ResponseWriter: w, r: r, stor: stor, sessions: sessions}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func resumeSession(w http.ResponseWriter, r *http.Request, stor *storage.Storage) bool {
	sess := sessionFromContext(r.Context())
	if sess == nil {
		return false
	}
	id := r.URL.Query().Get("authRequestID")
	req, err := stor.AuthRequestByID(r.Context(), id)
	if err != nil {
		return false
	}
	authReq := req.(*storage.AuthRequest)
	if slices.Contains(authReq.Prompt, oidc.PromptLogin) {
		return false
	}
	if authReq.MaxAuthAge != nil && time.Since(sess.authTime) > *authReq.MaxAuthAge {
		return false
	}
	if authReq.UserID != "" && authReq.UserID != sess.userID {
		return false
	}
	if err := stor.CompleteAuthRequest(id, sess.userID, sess.authTime); err != nil {
		return false
	}
	http.Redirect(w, r, callbackPath+"?id="+id, http.StatusFound)
	return true
}

// loginResponseWriter sets the session cookie when the login form redirects
// back to the OP after a successful login.
type loginResponseWriter struct {
	http.ResponseWriter
	r        *http.Request
	stor     *storage.Storage
	sessions *sessions
}

func (w *loginResponseWriter) WriteHeader(status int) {
	if status == http.StatusFound {
		if req, err := w.stor.AuthRequestByID(w.r.Context(), w.r.FormValue("id")); err == nil && req.Done() {
			id := w.sessions.create(&session{userID: req.GetSubject(), authTime: req.GetAuthTime()})
			http.SetCookie(w.ResponseWriter, &http.Cookie{
				Name:     sessionCookie,
				Value:    id,
				Path:     "/",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
		}
	}
	w.ResponseWriter.WriteHeader(status)
}
