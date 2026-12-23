package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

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

	// sid identifies the session in id_tokens and logout tokens. It is not the
	// cookie value, which must stay secret.
	sid string
	// clientIDs are the clients the user logged in to during the session.
	clientIDs []string
	// logoutRedirectURI is where to go after the user confirmed the logout.
	logoutRedirectURI string
}

type sessionKey struct{}

func sessionFromContext(ctx context.Context) *session {
	s, _ := ctx.Value(sessionKey{}).(*session)
	return s
}

type sessions struct {
	mu   sync.Mutex
	byID map[string]*session

	byAuthRequestID map[string]*session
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

// addAuthRequest records that the auth request was completed with the login
// session, so the session is known when the id_token is created.
func (s *sessions) addAuthRequest(sess *session, req op.AuthRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byAuthRequestID[req.GetID()] = sess
	if !slices.Contains(sess.clientIDs, req.GetClientID()) {
		sess.clientIDs = append(sess.clientIDs, req.GetClientID())
	}
}

// sessionStorage resumes the login session for prompt=none requests, asserts
// its sid into id_tokens and ends it on logout (see logout.go).
type sessionStorage struct {
	*storage.Storage
	sessions *sessions

	backChannelLogoutURIs map[string]string // by client_id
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
	s.sessions.addAuthRequest(sess, req)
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
				if resumeSession(w, r, stor, sessions) {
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

func resumeSession(w http.ResponseWriter, r *http.Request, stor *storage.Storage, sessions *sessions) bool {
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
	sessions.addAuthRequest(sess, req)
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
			sess := &session{userID: req.GetSubject(), authTime: req.GetAuthTime(), sid: uuid.NewString()}
			id := w.sessions.create(sess)
			w.sessions.addAuthRequest(sess, req)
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
