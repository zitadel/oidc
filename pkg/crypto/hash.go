package crypto

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"

	jose "github.com/go-jose/go-jose/v4"
)

var ErrUnsupportedAlgorithm = errors.New("unsupported signing algorithm")

func GetHashAlgorithm(sigAlgorithm jose.SignatureAlgorithm) (hash.Hash, error) {
	switch sigAlgorithm {
	case jose.RS256, jose.ES256, jose.PS256:
		return sha256.New(), nil
	case jose.RS384, jose.ES384, jose.PS384:
		return sha512.New384(), nil
	case jose.RS512, jose.ES512, jose.PS512:
		return sha512.New(), nil

	// There is no published spec for this yet, but we have confirmation it will get published.
	// There is consensus here: https://bitbucket.org/openid/connect/issues/1125/_hash-algorithm-for-eddsa-id-tokens
	// Currently Go and go-jose only supports the ed25519 curve key for EdDSA, so we can safely assume sha512 here.
	// It is unlikely ed448 will ever be supported: https://github.com/golang/go/issues/29390
	case jose.EdDSA:
		return sha512.New(), nil

	// ML-DSA (RFC 9964) signs the message directly and has no hash function of
	// its own. The OpenID Connect Token Hash Algorithm Implementer's Guide 1.0
	// assigns SHAKE256 with 64 bytes of output to all three parameter sets:
	// https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
	case jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
		return newSHAKE256Hash(64), nil

	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, sigAlgorithm)
	}
}

func HashString(hash hash.Hash, s string, firstHalf bool) string {
	if hash == nil {
		return s
	}
	//nolint:errcheck
	hash.Write([]byte(s))
	size := hash.Size()
	if firstHalf {
		size = size / 2
	}
	sum := hash.Sum(nil)[:size]
	return base64.RawURLEncoding.EncodeToString(sum)
}

// shake256Hash adapts the SHAKE256 extendable-output function to [hash.Hash]
// with a fixed output size.
// The SHAKE is a named field, so its Read method, which would end the
// absorbing phase, is not exposed.
type shake256Hash struct {
	shake *sha3.SHAKE
	size  int
}

func newSHAKE256Hash(size int) hash.Hash {
	return &shake256Hash{shake: sha3.NewSHAKE256(), size: size}
}

func (h *shake256Hash) Write(p []byte) (int, error) { return h.shake.Write(p) }
func (h *shake256Hash) Reset()                      { h.shake.Reset() }
func (h *shake256Hash) Size() int                   { return h.size }
func (h *shake256Hash) BlockSize() int              { return h.shake.BlockSize() }

// Sum appends the digest to b without changing the underlying state, as
// required by [hash.Hash]. Reading from a SHAKE switches it to the squeezing
// phase, so the digest is read from a copy.
func (h *shake256Hash) Sum(b []byte) []byte {
	state, err := h.shake.MarshalBinary()
	if err != nil {
		panic("crypto: SHAKE256 state could not be copied: " + err.Error())
	}
	clone := sha3.NewSHAKE256()
	if err := clone.UnmarshalBinary(state); err != nil {
		panic("crypto: SHAKE256 state could not be copied: " + err.Error())
	}
	out := make([]byte, h.size)
	//nolint:errcheck // Read on a SHAKE never returns an error.
	clone.Read(out)
	return append(b, out...)
}
