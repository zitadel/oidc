package oidc

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/muhlemmer/gu"
	"github.com/zitadel/schema"
	"golang.org/x/text/language"
)

type Audience []string

// MarshalJSON implements json.Marshaler.
// A single audience is written as a plain string, which some servers require;
// any other number of audiences is written as an array.
// RFC 7519, section 4.1.3 allows both forms.
//
// The value receiver is needed for the method to be used on values that are
// not addressable, such as fields of a struct passed by value.
func (a Audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

func (a *Audience) UnmarshalJSON(text []byte) error {
	var i any
	err := json.Unmarshal(text, &i)
	if err != nil {
		return err
	}
	switch aud := i.(type) {
	case []any:
		audiences, err := gu.AssertInterfaces[string](aud)
		if err != nil {
			return fmt.Errorf("oidc aud: %w", err)
		}
		*a = audiences
	case string:
		*a = []string{aud}
	}
	return nil
}

// Resources holds the values of the `resource` parameter of [RFC 8707].
//
// In a form-encoded request the parameter is repeated for every value. When an
// authorization request is sent as a JWT ([RFC 9101]), a single value is
// represented as a JSON string and multiple values as an array of strings
// ([RFC 8707, section 2.1]), which is what MarshalJSON and UnmarshalJSON implement.
//
// [RFC 8707]: https://www.rfc-editor.org/rfc/rfc8707
// [RFC 9101]: https://www.rfc-editor.org/rfc/rfc9101
// [RFC 8707, section 2.1]: https://www.rfc-editor.org/rfc/rfc8707#section-2.1
type Resources []string

func (r Resources) MarshalJSON() ([]byte, error) {
	switch len(r) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(r[0])
	default:
		return json.Marshal([]string(r))
	}
}

func (r *Resources) UnmarshalJSON(data []byte) error {
	var dst any
	if err := json.Unmarshal(data, &dst); err != nil {
		return fmt.Errorf("oidc resource: %w", err)
	}

	switch v := dst.(type) {
	case nil:
		*r = nil
	case string:
		*r = Resources{v}
	case []any:
		resources, err := gu.AssertInterfaces[string](v)
		if err != nil {
			return fmt.Errorf("oidc resource: %w", err)
		}
		*r = Resources(resources)
	default:
		return fmt.Errorf("oidc resource: unable to parse type %T", v)
	}
	return nil
}

type AuthenticationMethodsReferences []string

func (a *AuthenticationMethodsReferences) UnmarshalJSON(data []byte) error {
	var dst any
	if err := json.Unmarshal(data, &dst); err != nil {
		return fmt.Errorf("oidc amr: %w", err)
	}

	switch v := dst.(type) {
	case nil:
		*a = nil
	case string:
		*a = AuthenticationMethodsReferences{v}
	case []any:
		refs, err := gu.AssertInterfaces[string](v)
		if err != nil {
			return fmt.Errorf("oidc amr: %w", err)
		}
		*a = AuthenticationMethodsReferences(refs)
	default:
		return fmt.Errorf("oidc amr: unsupported type: %T", v)
	}
	return nil
}

type Display string

func (d *Display) UnmarshalText(text []byte) error {
	display := Display(text)
	switch display {
	case DisplayPage, DisplayPopup, DisplayTouch, DisplayWAP:
		*d = display
	}
	return nil
}

type Gender string

type Locale struct {
	tag language.Tag
}

func NewLocale(tag language.Tag) *Locale {
	return &Locale{tag: tag}
}

func (l *Locale) Tag() language.Tag {
	if l == nil {
		return language.Und
	}

	return l.tag
}

func (l *Locale) String() string {
	return l.Tag().String()
}

func (l *Locale) MarshalJSON() ([]byte, error) {
	tag := l.Tag()
	if tag.IsRoot() {
		return []byte("null"), nil
	}

	return json.Marshal(tag)
}

// UnmarshalJSON implements json.Unmarshaler.
// When [language.ValueError] is encountered, the containing tag will be set
// to an empty value (language "und") and no error will be returned.
// This state can be checked with the `l.Tag().IsRoot()` method.
func (l *Locale) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "\"\"" {
		return nil
	}
	err := json.Unmarshal(data, &l.tag)
	if err == nil {
		return nil
	}

	// catch "well-formed but unknown" errors
	var target language.ValueError
	if errors.As(err, &target) {
		l.tag = language.Tag{}
		return nil
	}
	return err
}

type Locales []language.Tag

// ParseLocales parses a slice of strings into Locales.
// If an entry causes a parse error or is undefined,
// it is ignored and not set to Locales.
func ParseLocales(locales []string) Locales {
	out := make(Locales, 0, len(locales))
	for _, locale := range locales {
		tag, err := language.Parse(locale)
		if err == nil && !tag.IsRoot() {
			out = append(out, tag)
		}
	}
	return out
}

func (l Locales) String() string {
	tags := make([]string, len(l))
	for i, tag := range l {
		tags[i] = tag.String()
	}
	return strings.Join(tags, " ")
}

// UnmarshalText implements the [encoding.TextUnmarshaler] interface.
// It decodes an unquoted space separated string into Locales.
// Undefined language tags in the input are ignored and omitted from
// the resulting Locales.
func (l *Locales) UnmarshalText(text []byte) error {
	*l = ParseLocales(
		strings.Split(string(text), " "),
	)
	return nil
}

// UnmarshalJSON implements the [json.Unmarshaler] interface.
// It decodes a json array or a space separated string into Locales.
// Undefined language tags in the input are ignored and omitted from
// the resulting Locales.
func (l *Locales) UnmarshalJSON(data []byte) error {
	var dst any
	if err := json.Unmarshal(data, &dst); err != nil {
		return fmt.Errorf("oidc locales: %w", err)
	}

	// We catch the possibility of a space separated string here,
	// because UnmarshalText might have been implicitly called
	// by the json library before we added UnmarshalJSON.
	switch v := dst.(type) {
	case nil:
		*l = nil
	case string:
		*l = ParseLocales(strings.Split(v, " "))
	case []any:
		locales, err := gu.AssertInterfaces[string](v)
		if err != nil {
			return fmt.Errorf("oidc locales: %w", err)
		}
		*l = ParseLocales(locales)
	default:
		return fmt.Errorf("oidc locales: unsupported type: %T", v)
	}
	return nil
}

type MaxAge *uint

func NewMaxAge(i uint) MaxAge {
	return &i
}

type SpaceDelimitedArray []string

type Prompt SpaceDelimitedArray

type ResponseType string

type ResponseMode string

func (s SpaceDelimitedArray) String() string {
	return strings.Join(s, " ")
}

func (s *SpaceDelimitedArray) UnmarshalText(text []byte) error {
	*s = strings.Split(string(text), " ")
	return nil
}

func (s SpaceDelimitedArray) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

func (s SpaceDelimitedArray) MarshalJSON() ([]byte, error) {
	return json.Marshal((s).String())
}

func (s *SpaceDelimitedArray) UnmarshalJSON(data []byte) error {
	var dst any
	if err := json.Unmarshal(data, &dst); err != nil {
		return err
	}

	switch v := dst.(type) {
	case string:
		*s = strings.Split(v, " ")
		return nil
	case nil:
		// Same as an empty string.
		*s = SpaceDelimitedArray{""}
		return nil
	case []any:
		// Compatibility with Cloudflare Access, which sends the scope claim of
		// access tokens as an array instead of a space delimited string (RFC 9068):
		// https://github.com/zitadel/oidc/issues/991
		// Other arrays are rejected like any other type.
		if values, ok := spaceDelimitedValues(v); ok {
			*s = values
			return nil
		}
	}
	// Return the same error as decoding into a string.
	var str string
	return json.Unmarshal(data, &str)
}

// spaceDelimitedValues returns the values of an array that can be written as a
// space delimited string: at least one value, each a non-empty string without spaces.
func spaceDelimitedValues(arr []any) (SpaceDelimitedArray, bool) {
	if len(arr) == 0 {
		return nil, false
	}
	values := make(SpaceDelimitedArray, len(arr))
	for i, a := range arr {
		value, ok := a.(string)
		if !ok || value == "" || strings.Contains(value, " ") {
			return nil, false
		}
		values[i] = value
	}
	return values, true
}

func (s *SpaceDelimitedArray) Scan(src any) error {
	if src == nil {
		*s = nil
		return nil
	}
	switch v := src.(type) {
	case string:
		if len(v) == 0 {
			*s = SpaceDelimitedArray{}
			return nil
		}
		*s = strings.Split(v, " ")
	case []byte:
		if len(v) == 0 {
			*s = SpaceDelimitedArray{}
			return nil
		}
		*s = strings.Split(string(v), " ")
	default:
		return fmt.Errorf("cannot convert %T to SpaceDelimitedArray", src)
	}
	return nil
}

func (s SpaceDelimitedArray) Value() (driver.Value, error) {
	return strings.Join(s, " "), nil
}

// NewEncoder returns a schema Encoder with
// a registered encoder for SpaceDelimitedArray.
func NewEncoder() *schema.Encoder {
	e := schema.NewEncoder()
	e.RegisterEncoder(SpaceDelimitedArray{}, func(value reflect.Value) string {
		return value.Interface().(SpaceDelimitedArray).String()
	})
	e.RegisterEncoder(Locales{}, func(value reflect.Value) string {
		return value.Interface().(Locales).String()
	})
	return e
}

type Time int64

func (ts Time) AsTime() time.Time {
	if ts == 0 {
		return time.Time{}
	}
	return time.Unix(int64(ts), 0)
}

func FromTime(tt time.Time) Time {
	if tt.IsZero() {
		return 0
	}
	return Time(tt.Unix())
}

func NowTime() Time {
	return FromTime(time.Now())
}

func (ts *Time) UnmarshalJSON(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("oidc.Time: %w", err)
	}
	switch x := v.(type) {
	case float64:
		*ts = Time(x)
	case string:
		// Compatibility with Auth0:
		// https://github.com/zitadel/oidc/issues/292
		tt, err := time.Parse(time.RFC3339, x)
		if err != nil {
			return fmt.Errorf("oidc.Time: %w", err)
		}
		*ts = FromTime(tt)
	case nil:
		*ts = 0
	default:
		return fmt.Errorf("oidc.Time: unable to parse type %T with value %v", x, x)
	}
	return nil
}

type RequestObject struct {
	Issuer   string   `json:"iss"`
	Audience Audience `json:"aud"`
	AuthRequest
}

func (r *RequestObject) GetIssuer() string {
	return r.Issuer
}

func (*RequestObject) SetSignatureAlgorithm(algorithm jose.SignatureAlgorithm) {}
