//go:build go1.27

package rp

import (
	"crypto"
	"crypto/mldsa"

	"github.com/go-jose/go-jose/v4"
)

// mldsaKeyBindingAlgMatchesKey reports whether pub is an ML-DSA public key and,
// if so, whether alg names its parameter set (RFC 9964).
func mldsaKeyBindingAlgMatchesKey(alg jose.SignatureAlgorithm, pub crypto.PublicKey) (match, ok bool) {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return false, false
	}
	// The zero value has no parameter set; calling Parameters on it panics.
	if key == nil || *key == (mldsa.PublicKey{}) {
		return false, true
	}
	switch key.Parameters() {
	case mldsa.MLDSA44():
		return alg == jose.MLDSA44, true
	case mldsa.MLDSA65():
		return alg == jose.MLDSA65, true
	case mldsa.MLDSA87():
		return alg == jose.MLDSA87, true
	default:
		return false, true
	}
}
