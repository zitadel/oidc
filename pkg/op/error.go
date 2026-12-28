package op

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

type ErrAuthRequest interface {
	GetRedirectURI() string
	GetResponseType() oidc.ResponseType
	GetState() string
}

// LogAuthRequest is an optional interface,
// that allows logging AuthRequest fields.
// If the AuthRequest does not implement this interface,
// no details shall be printed to the logs.
type LogAuthRequest interface {
	ErrAuthRequest
	slog.LogValuer
}

func AuthRequestError(w http.ResponseWriter, r *http.Request, authReq ErrAuthRequest, err error, authorizer Authorizer) {
	e := oidc.DefaultToServerError(err, err.Error())
	args := []any{slog.Any("oidc_error", e)}

	if authReq == nil {
		slog.Log(r.Context(), e.LogLevel(), "auth request", args...)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if logAuthReq, ok := authReq.(LogAuthRequest); ok {
		args = append(args, slog.Any("auth_request", logAuthReq))
	}

	if authReq.GetRedirectURI() == "" || e.IsRedirectDisabled() {
		slog.Log(r.Context(), e.LogLevel(), "auth request: not redirecting", args...)
		http.Error(w, e.Description, http.StatusBadRequest)
		return
	}
	e.State = authReq.GetState()
	var sessionState string
	authRequestSessionState, ok := authReq.(AuthRequestSessionState)
	if ok {
		sessionState = authRequestSessionState.GetSessionState()
	}
	e.SessionState = sessionState
	var responseMode oidc.ResponseMode
	if rm, ok := authReq.(interface{ GetResponseMode() oidc.ResponseMode }); ok {
		responseMode = rm.GetResponseMode()
	}
	if responseMode == oidc.ResponseModeFormPost && redirectURIAcceptsFormPost(authReq.GetRedirectURI()) {
		page, err := renderFormPostPage(authReq.GetRedirectURI(), e, authorizer.Encoder(), AuthorizationResponseIss(r.Context(), authorizer))
		if err != nil {
			args = append(args, slog.Any("error", err))
			slog.ErrorContext(r.Context(), "auth response form post", args...)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slog.Log(r.Context(), e.LogLevel(), "auth request", args...)
		if err := writeFormPostPage(w, page); err != nil {
			args = append(args, slog.Any("error", err))
			slog.ErrorContext(r.Context(), "auth response form post", args...)
		}
		return
	}
	url, err := AuthResponseURLWithIssuer(authReq.GetRedirectURI(), authReq.GetResponseType(), responseMode, e, authorizer.Encoder(), AuthorizationResponseIss(r.Context(), authorizer))
	if err != nil {
		args = append(args, slog.Any("error", err))
		slog.ErrorContext(r.Context(), "auth response URL", args...)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	slog.Log(r.Context(), e.LogLevel(), "auth request", args...)
	http.Redirect(w, r, url, http.StatusFound)
}

func RequestError(w http.ResponseWriter, r *http.Request, err error, _ *slog.Logger) {
	e := oidc.DefaultToServerError(err, err.Error())
	status := http.StatusBadRequest
	if e.ErrorType == oidc.InvalidClient {
		status = http.StatusUnauthorized
	}
	if e.ErrorType == oidc.ServerError {
		status = http.StatusInternalServerError
	}
	slog.Log(r.Context(), e.LogLevel(), "request error", slog.Any("oidc_error", e))
	httphelper.MarshalJSONWithStatus(w, e, status)
}

// TryErrorRedirect tries to handle an error by delivering it to the redirect URI of the client.
// If this attempt fails, an error is returned that must be returned
// to the client instead.
// It never sets the RFC 9207 iss parameter.
//
// Deprecated: use [TryErrorRedirectWithIssuer] with [AuthorizationResponseIss], which sets iss when it is enabled.
func TryErrorRedirect(ctx context.Context, authReq ErrAuthRequest, parent error, encoder httphelper.Encoder, _ *slog.Logger) (*Redirect, error) {
	return TryErrorRedirectWithIssuer(ctx, authReq, parent, encoder, "")
}

// TryErrorRedirectWithIssuer is [TryErrorRedirect] that also sets issuer as the iss parameter (RFC 9207)
// on the response when it is not empty. See [AuthorizationResponseIss].
//
// The error is delivered in the response mode of the request. For response_mode=form_post
// the returned [Redirect] posts the error to the redirect URI when [Server.Authorize] returns it,
// as OAuth 2.0 Form Post Response Mode requires. Its URL is the equivalent redirect.
// A redirect URI that is not an http or https URI with a host can't receive a form post
// and is redirected to in every response mode.
func TryErrorRedirectWithIssuer(ctx context.Context, authReq ErrAuthRequest, parent error, encoder httphelper.Encoder, issuer string) (*Redirect, error) {
	e := oidc.DefaultToServerError(parent, parent.Error())
	args := []any{slog.Any("oidc_error", e)}

	if authReq == nil {
		slog.Log(ctx, e.LogLevel(), "auth request", args...)
		return nil, AsStatusError(e, http.StatusBadRequest)
	}

	if logAuthReq, ok := authReq.(LogAuthRequest); ok {
		args = append(args, slog.Any("auth_request", logAuthReq))
	}

	if authReq.GetRedirectURI() == "" || e.IsRedirectDisabled() {
		slog.Log(ctx, e.LogLevel(), "auth request: not redirecting", args...)
		return nil, AsStatusError(e, http.StatusBadRequest)
	}

	e.State = authReq.GetState()
	var sessionState string
	authRequestSessionState, ok := authReq.(AuthRequestSessionState)
	if ok {
		sessionState = authRequestSessionState.GetSessionState()
	}
	e.SessionState = sessionState
	var responseMode oidc.ResponseMode
	if rm, ok := authReq.(interface{ GetResponseMode() oidc.ResponseMode }); ok {
		responseMode = rm.GetResponseMode()
	}
	url, err := AuthResponseURLWithIssuer(authReq.GetRedirectURI(), authReq.GetResponseType(), responseMode, e, encoder, issuer)
	if err != nil {
		args = append(args, slog.Any("error", err))
		slog.ErrorContext(ctx, "auth response URL", args...)
		return nil, AsStatusError(err, http.StatusBadRequest)
	}
	redirect := NewRedirect(url)
	if responseMode == oidc.ResponseModeFormPost && redirectURIAcceptsFormPost(authReq.GetRedirectURI()) {
		redirect.formPostPage, err = renderFormPostPage(authReq.GetRedirectURI(), e, encoder, issuer)
		if err != nil {
			args = append(args, slog.Any("error", err))
			slog.ErrorContext(ctx, "auth response form post", args...)
			return nil, AsStatusError(err, http.StatusBadRequest)
		}
		slog.Log(ctx, e.LogLevel(), "auth request form post", args...)
		return redirect, nil
	}
	args = append(args, slog.String("url", url))
	slog.Log(ctx, e.LogLevel(), "auth request redirect", args...)
	return redirect, nil
}

// StatusError wraps an error with an HTTP status code.
// The status code is passed to the handler's writer.
type StatusError struct {
	parent     error
	statusCode int
}

// NewStatusError sets the parent and statusCode to a new StatusError.
// It is recommended for parent to be an [oidc.Error].
//
// Typically, implementations should only use this to signal something
// very specific, like an internal server error.
// If a returned error is not a StatusError, the framework
// will set a statusCode based on what the standard specifies,
// which is [http.StatusBadRequest] for most of the time.
// If the encountered error can be clearly described by an [oidc.Error],
// do not use this function, as it might break standard rules!
func NewStatusError(parent error, statusCode int) StatusError {
	return StatusError{
		parent:     parent,
		statusCode: statusCode,
	}
}

// AsStatusError unwraps a StatusError from err
// and returns it unmodified if found.
// If no StatusError was found, a new one is returned
// with statusCode set to it as a default.
func AsStatusError(err error, statusCode int) (target StatusError) {
	if errors.As(err, &target) {
		return target
	}
	return NewStatusError(err, statusCode)
}

func (e StatusError) Error() string {
	return fmt.Sprintf("%s: %s", http.StatusText(e.statusCode), e.parent.Error())
}

func (e StatusError) Unwrap() error {
	return e.parent
}

func (e StatusError) Is(err error) bool {
	var target StatusError
	if !errors.As(err, &target) {
		return false
	}
	return errors.Is(e.parent, target.parent) &&
		e.statusCode == target.statusCode
}

// WriteError asserts for a [StatusError] containing an [oidc.Error].
// If no `StatusError` is found, the status code will default to [http.StatusBadRequest].
// If no `oidc.Error` was found in the parent, the error type defaults to [oidc.ServerError].
// When there was no `StatusError` and the `oidc.Error` is of type `oidc.ServerError`,
// the status code will be set to [http.StatusInternalServerError]
func WriteError(w http.ResponseWriter, r *http.Request, err error, _ *slog.Logger) {
	var statusError StatusError
	if errors.As(err, &statusError) {
		writeError(w, r,
			oidc.DefaultToServerError(statusError.parent, statusError.parent.Error()),
			statusError.statusCode,
		)
		return
	}
	statusCode := http.StatusBadRequest
	e := oidc.DefaultToServerError(err, err.Error())
	if e.ErrorType == oidc.ServerError {
		statusCode = http.StatusInternalServerError
	}
	writeError(w, r, e, statusCode)
}

func writeError(w http.ResponseWriter, r *http.Request, err *oidc.Error, statusCode int) {
	slog.Log(r.Context(), err.LogLevel(), "request error", slog.Any("oidc_error", err), slog.Int("status_code", statusCode))
	httphelper.MarshalJSONWithStatus(w, err, statusCode)
}
