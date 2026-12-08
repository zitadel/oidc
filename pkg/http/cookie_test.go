package http

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/securecookie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testCookieName  = "testCookieName123"
	testCookieValue = "testCookieValue123"
)

// these values must be exactly 16, 24 or 32 bytes long
// because they are used as AES encryption keys
var (
	testCookieKey      = []byte("testCookieKey123")
	testOtherCookieKey = []byte("123testCookieKey")
)

// `cookieHandlerKind` allows the same tests to run with both normal & request aware cookie handler
type cookieHandlerKind struct {
	name       string
	newHandler func(opts ...CookieHandlerOpt) *CookieHandler
	setCookie  func(c *CookieHandler, r *http.Request, w http.ResponseWriter, name, value string) error
}

var cookieHandlerKinds = []cookieHandlerKind{
	{
		name: "normal",
		newHandler: func(opts ...CookieHandlerOpt) *CookieHandler {
			return NewCookieHandler(testCookieKey, testCookieKey, opts...)
		},
		setCookie: func(c *CookieHandler, _ *http.Request, w http.ResponseWriter, name, value string) error {
			return c.SetCookie(w, name, value)
		},
	},
	{
		name: "request aware",
		newHandler: func(opts ...CookieHandlerOpt) *CookieHandler {
			return NewRequestAwareCookieHandler(func(*http.Request) (*securecookie.SecureCookie, error) {
				return securecookie.New(testCookieKey, testCookieKey), nil
			}, opts...)
		},
		setCookie: func(c *CookieHandler, r *http.Request, w http.ResponseWriter, name, value string) error {
			return c.SetRequestAwareCookie(r, w, name, value)
		},
	},
}

func newCookieRequest(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://rp.example.com/callback", nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}

func issuedTestCookie(t *testing.T, kind cookieHandlerKind, c *CookieHandler, name, value string) *http.Cookie {
	t.Helper()

	w := httptest.NewRecorder()
	require.NoError(t, kind.setCookie(c, newRequest(), w, name, value))

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	return cookies[0]
}

func newRequest() *http.Request {
	return httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
}

func TestNewCookieHandler_Keys(t *testing.T) {
	hashKey, encryptKey := testCookieKey, testOtherCookieKey
	handler := NewCookieHandler(hashKey, encryptKey)

	cookie, err := handler.CreateCookie(testCookieName, testCookieValue)
	require.NoError(t, err)

	var got string
	require.NoError(t, securecookie.New(hashKey, encryptKey).Decode(testCookieName, cookie.Value, &got))
	assert.Equal(t, testCookieValue, got)
}

func TestCookieHandler_Attributes(t *testing.T) {
	tests := []struct {
		name     string
		opts     []CookieHandlerOpt
		expected http.Cookie
	}{
		{
			name: "defaults",
			expected: http.Cookie{
				Path:     "/",
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "WithUnsecure",
			opts: []CookieHandlerOpt{WithUnsecure()},
			expected: http.Cookie{
				Path:     "/",
				SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "WithSameSite",
			opts: []CookieHandlerOpt{WithSameSite(http.SameSiteStrictMode)},
			expected: http.Cookie{
				Path:     "/",
				Secure:   true,
				SameSite: http.SameSiteStrictMode,
			},
		},
		{
			name: "WithMaxAge",
			opts: []CookieHandlerOpt{WithMaxAge(60)},
			expected: http.Cookie{
				Path:     "/",
				MaxAge:   60,
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "WithDomain",
			opts: []CookieHandlerOpt{WithDomain("example.com")},
			expected: http.Cookie{
				Domain:   "example.com",
				Path:     "/",
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "WithPath",
			opts: []CookieHandlerOpt{WithPath("/auth")},
			expected: http.Cookie{
				Path:     "/auth",
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			},
		},
		{
			name: "all options",
			opts: []CookieHandlerOpt{
				WithUnsecure(),
				WithSameSite(http.SameSiteStrictMode),
				WithMaxAge(60),
				WithDomain("example.com"),
				WithPath("/auth"),
			},
			expected: http.Cookie{
				Domain:   "example.com",
				Path:     "/auth",
				MaxAge:   60,
				SameSite: http.SameSiteStrictMode,
			},
		},
	}
	for _, kind := range cookieHandlerKinds {
		t.Run(kind.name, func(t *testing.T) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					handler := kind.newHandler(test.opts...)
					cookie := issuedTestCookie(t, kind, handler, testCookieName, testCookieValue)
					assert.Equal(t, testCookieName, cookie.Name)
					assert.NotEmpty(t, cookie.Value)
					assert.Equal(t, test.expected.Domain, cookie.Domain)
					assert.Equal(t, test.expected.Path, cookie.Path)
					assert.Equal(t, test.expected.MaxAge, cookie.MaxAge)
					assert.Equal(t, test.expected.Secure, cookie.Secure)
					assert.Equal(t, test.expected.SameSite, cookie.SameSite)
					assert.True(t, cookie.HttpOnly)

					var signedOnly string
					err := securecookie.New(testCookieKey, nil).Decode(testCookieName, cookie.Value, &signedOnly)
					assert.NotErrorIs(t, err, securecookie.ErrMacInvalid)
					assert.NotEqual(t, testCookieValue, signedOnly, "value must not be stored in plain text")

					// we delete cookie in the same test for convenience and code reuse
					w := httptest.NewRecorder()
					handler.DeleteCookie(w, testCookieName)
					cookies := w.Result().Cookies()
					require.Len(t, cookies, 1)
					deleted := cookies[0]
					assert.Equal(t, testCookieName, deleted.Name)
					assert.Empty(t, deleted.Value)
					assert.Equal(t, -1, deleted.MaxAge)
					assert.Equal(t, test.expected.Domain, deleted.Domain)
					assert.Equal(t, test.expected.Path, deleted.Path)
					assert.Equal(t, test.expected.Secure, deleted.Secure)
					assert.Equal(t, test.expected.SameSite, deleted.SameSite)
					assert.True(t, deleted.HttpOnly)
				})
			}
		})
	}
}

func TestCookieHandler_CheckCookie(t *testing.T) {
	for _, kind := range cookieHandlerKinds {
		t.Run(kind.name, func(t *testing.T) {
			handler := kind.newHandler()

			r := newRequest()
			r.AddCookie(issuedTestCookie(t, kind, handler, testCookieName, testCookieValue))

			got, err := handler.CheckCookie(r, testCookieName)
			require.NoError(t, err)
			assert.Equal(t, testCookieValue, got)
		})
	}
}

func TestCookieHandler_CheckCookie_MaxAge(t *testing.T) {
	const maxAge = 60

	synctest.Test(t, func(t *testing.T) {
		handler := NewCookieHandler(testCookieKey, testCookieKey, WithMaxAge(maxAge))
		cookie, err := handler.CreateCookie(testCookieName, testCookieValue)
		require.NoError(t, err)
		r := newCookieRequest(cookie)

		got, err := handler.CheckCookie(r, testCookieName)
		require.NoError(t, err, "fresh cookie must be accepted")
		assert.Equal(t, testCookieValue, got)

		time.Sleep((maxAge + 1) * time.Second)

		got, err = handler.CheckCookie(r, testCookieName)
		require.ErrorContains(t, err, "expired timestamp")
		assert.Empty(t, got)
	})
}

func TestCookieHandler_CheckCookie_Errors(t *testing.T) {
	tests := []struct {
		name        string
		cookie      func(t *testing.T, valid *http.Cookie) *http.Cookie
		expectedErr error
	}{
		{
			name: "no cookie",
			cookie: func(*testing.T, *http.Cookie) *http.Cookie {
				return nil
			},
			expectedErr: http.ErrNoCookie,
		},
		{
			name: "tampered value",
			cookie: func(_ *testing.T, valid *http.Cookie) *http.Cookie {
				value := []byte(valid.Value)
				i := len(value) / 2
				if value[i] == 'A' {
					value[i] = 'B'
				} else {
					value[i] = 'A'
				}
				return &http.Cookie{Name: valid.Name, Value: string(value)}
			},
			expectedErr: securecookie.ErrMacInvalid,
		},
		{
			name: "signed with another key",
			cookie: func(t *testing.T, _ *http.Cookie) *http.Cookie {
				other := NewCookieHandler(testOtherCookieKey, testOtherCookieKey)
				cookie, err := other.CreateCookie(testCookieName, testCookieValue)
				require.NoError(t, err)
				return cookie
			},
			expectedErr: securecookie.ErrMacInvalid,
		},
		{
			name: "value of a cookie with another name",
			cookie: func(t *testing.T, _ *http.Cookie) *http.Cookie {
				other := NewCookieHandler(testCookieKey, testCookieKey)
				cookie, err := other.CreateCookie("other", testCookieValue)
				require.NoError(t, err)
				cookie.Name = testCookieName
				return cookie
			},
			expectedErr: securecookie.ErrMacInvalid,
		},
		{
			name: "plain text value",
			cookie: func(*testing.T, *http.Cookie) *http.Cookie {
				return &http.Cookie{Name: testCookieName, Value: testCookieValue}
			},
		},
	}
	for _, kind := range cookieHandlerKinds {
		t.Run(kind.name, func(t *testing.T) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					handler := kind.newHandler()
					validCookie := issuedTestCookie(t, kind, handler, testCookieName, testCookieValue)

					r := newRequest()
					if cookie := test.cookie(t, validCookie); cookie != nil {
						r.AddCookie(cookie)
					}

					got, err := handler.CheckCookie(r, testCookieName)
					require.Error(t, err)
					if test.expectedErr != nil {
						assert.ErrorIs(t, err, test.expectedErr)
					}
					assert.Empty(t, got)
				})
			}
		})
	}
}

func TestCookieHandler_CheckQueryCookie(t *testing.T) {
	tests := []struct {
		name       string
		newRequest func() *http.Request
	}{
		{
			name: "GET query parameter",
			newRequest: func() *http.Request {
				r := newRequest()
				r.URL.RawQuery = url.Values{testCookieName: {testCookieValue}}.Encode()
				return r
			},
		},
		{
			name: "POST form body without query string",
			newRequest: func() *http.Request {
				body := url.Values{testCookieName: {testCookieValue}}.Encode()
				r := httptest.NewRequest(http.MethodPost, "https://example.com/", strings.NewReader(body))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return r
			},
		},
	}
	for _, kind := range cookieHandlerKinds {
		t.Run(kind.name, func(t *testing.T) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					handler := kind.newHandler()

					r := test.newRequest()
					r.AddCookie(issuedTestCookie(t, kind, handler, testCookieName, testCookieValue))

					got, err := handler.CheckQueryCookie(r, testCookieName)
					require.NoError(t, err)
					assert.Equal(t, testCookieValue, got)
				})
			}
		})
	}
}

func TestCookieHandler_CheckQueryCookie_Errors(t *testing.T) {
	tests := []struct {
		name        string
		query       url.Values
		withCookie  bool
		expectedErr string
	}{
		{
			name:        "cookie differs from query parameter",
			query:       url.Values{testCookieName: {"other"}},
			withCookie:  true,
			expectedErr: testCookieName + " does not compare",
		},
		{
			name:        "no query parameter",
			withCookie:  true,
			expectedErr: testCookieName + " does not compare",
		},
		{
			name:        "no cookie",
			query:       url.Values{testCookieName: {testCookieValue}},
			expectedErr: http.ErrNoCookie.Error(),
		},
	}
	for _, kind := range cookieHandlerKinds {
		t.Run(kind.name, func(t *testing.T) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					handler := kind.newHandler()

					r := newRequest()
					r.URL.RawQuery = test.query.Encode()
					if test.withCookie {
						r.AddCookie(issuedTestCookie(t, kind, handler, testCookieName, testCookieValue))
					}

					got, err := handler.CheckQueryCookie(r, testCookieName)

					require.EqualError(t, err, test.expectedErr)
					assert.Empty(t, got)
				})
			}
		})
	}
}

func TestCookieHandler_RequestAware(t *testing.T) {
	normalCookieHandler := NewCookieHandler(testCookieKey, testCookieKey)
	assert.False(t, normalCookieHandler.IsRequestAware())

	reqAwareCookieHandler := NewRequestAwareCookieHandler(func(*http.Request) (*securecookie.SecureCookie, error) {
		return securecookie.New(testCookieKey, testCookieKey), nil
	})
	assert.True(t, reqAwareCookieHandler.IsRequestAware())
}

func TestCookieHandler_SetCookie(t *testing.T) {
	t.Run("SetCookie on a request aware handler", func(t *testing.T) {
		c := NewRequestAwareCookieHandler(func(*http.Request) (*securecookie.SecureCookie, error) {
			return securecookie.New(testCookieKey, testCookieKey), nil
		})

		w := httptest.NewRecorder()
		err := c.SetCookie(w, testCookieName, testCookieValue)
		require.EqualError(t, err, "cookie handler is request aware")
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("SetRequestAwareCookie on a normal cookie handler", func(t *testing.T) {
		c := NewCookieHandler(testCookieKey, testCookieKey)

		w := httptest.NewRecorder()
		r := newRequest()
		err := c.SetRequestAwareCookie(r, w, testCookieName, testCookieValue)
		require.EqualError(t, err, "cookie handler is not request aware")
		assert.Empty(t, w.Result().Cookies())
	})
}

// test remaining errors that are possible when invoking `CookieHandler` methods
func TestCookieHandler_SecureCookies(t *testing.T) {
	t.Run("secure cookie func error", func(t *testing.T) {
		errSecureCookie := errors.New("no key for request")
		c := NewRequestAwareCookieHandler(func(*http.Request) (*securecookie.SecureCookie, error) {
			return nil, errSecureCookie
		})

		w := httptest.NewRecorder()
		err := c.SetRequestAwareCookie(newCookieRequest(), w, testCookieName, testCookieValue)
		require.ErrorIs(t, err, errSecureCookie)
		assert.Empty(t, w.Result().Cookies())

		r := newCookieRequest(&http.Cookie{Name: testCookieName, Value: testCookieValue})
		got, err := c.CheckCookie(r, testCookieName)
		require.ErrorIs(t, err, errSecureCookie)
		assert.Empty(t, got)
	})

	t.Run("key depends on the request", func(t *testing.T) {
		const tenantHeader = "x-tenant"
		keys := map[string][]byte{
			"a": testCookieKey,
			"b": testOtherCookieKey,
		}
		handler := NewRequestAwareCookieHandler(func(r *http.Request) (*securecookie.SecureCookie, error) {
			key := keys[r.Header.Get(tenantHeader)]
			return securecookie.New(key, key), nil
		})

		setRequest := newCookieRequest()
		setRequest.Header.Set(tenantHeader, "a")
		w := httptest.NewRecorder()
		require.NoError(t, handler.SetRequestAwareCookie(setRequest, w, testCookieName, testCookieValue))
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)

		sameTenant := newCookieRequest(cookies[0])
		sameTenant.Header.Set(tenantHeader, "a")
		got, err := handler.CheckCookie(sameTenant, testCookieName)
		require.NoError(t, err)
		assert.Equal(t, testCookieValue, got)

		otherTenant := newCookieRequest(cookies[0])
		otherTenant.Header.Set(tenantHeader, "b")
		got, err = handler.CheckCookie(otherTenant, testCookieName)
		require.ErrorIs(t, err, securecookie.ErrMacInvalid)
		assert.Empty(t, got)
	})
}

func TestCookieHandler_EncodeError(t *testing.T) {
	// The maximum length of a cookie is 4096 bytes, in total.
	// For a secure cookie that means:
	// 1. Serialize with gob: adds 8 bytes, so 2256.
	// 2. Encrypt with AES-CTR: adds a 16-byte random IV in front, so 2272.
	// 3. Base64: 2272 becomes 3032.
	// 4. Add timestamp and signature: the format is timestamp|value|mac, which adds 11 bytes in front and a separator plus a 32-byte HMAC-SHA256 at the end, so 3076.
	// 5. Base64 again: 3076 becomes 4104, which is more than 4096.

	tooLong := strings.Repeat("a", 2248)

	for _, kind := range cookieHandlerKinds {
		t.Run(kind.name, func(t *testing.T) {
			c := kind.newHandler()

			w := httptest.NewRecorder()
			err := kind.setCookie(c, newCookieRequest(), w, testCookieName, tooLong)
			require.ErrorContains(t, err, "the value is too long")
			assert.Empty(t, w.Result().Cookies())
		})
	}
}
