//go:build go1.27

package crypto

import (
	"crypto/mldsa"

	"github.com/go-jose/go-jose/v4"
)

// mldsaPrivateKeyAlgorithm returns the JWS algorithm (RFC 9964) of an ML-DSA
// private key.
func mldsaPrivateKeyAlgorithm(key any) (jose.SignatureAlgorithm, bool) {
	privateKey, ok := key.(*mldsa.PrivateKey)
	// The zero value has no parameter set; calling PublicKey on it panics.
	if !ok || privateKey == nil || *privateKey == (mldsa.PrivateKey{}) {
		return "", false
	}
	switch privateKey.PublicKey().Parameters() {
	case mldsa.MLDSA44():
		return jose.MLDSA44, true
	case mldsa.MLDSA65():
		return jose.MLDSA65, true
	case mldsa.MLDSA87():
		return jose.MLDSA87, true
	default:
		return "", false
	}
}
