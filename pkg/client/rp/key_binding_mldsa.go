//go:build go1.27

package rp

import (
	"crypto"
	"crypto/mldsa"

	"github.com/go-jose/go-jose/v4"
)

// mldsaPublicKeyAlgorithm reports whether pub is an ML-DSA public key and, if
// so, returns the JWS algorithm of its parameter set (RFC 9964). The algorithm
// is empty for a nil or zero-value key.
func mldsaPublicKeyAlgorithm(pub crypto.PublicKey) (alg jose.SignatureAlgorithm, ok bool) {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return "", false
	}
	// The zero value has no parameter set; calling Parameters on it panics.
	if key == nil || *key == (mldsa.PublicKey{}) {
		return "", true
	}
	switch key.Parameters() {
	case mldsa.MLDSA44():
		return jose.MLDSA44, true
	case mldsa.MLDSA65():
		return jose.MLDSA65, true
	case mldsa.MLDSA87():
		return jose.MLDSA87, true
	default:
		return "", true
	}
}
