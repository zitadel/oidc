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
	if !ok || key == nil {
		return false, false
	}
	return string(alg) == key.Parameters().String(), true
}
