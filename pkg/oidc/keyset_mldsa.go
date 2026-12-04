//go:build go1.27

package oidc

import (
	"crypto/mldsa"

	jose "github.com/go-jose/go-jose/v4"
)

// mldsaKeyMatchesAlg reports whether key is an initialized ML-DSA public key
// of the parameter set named by alg (ML-DSA-44, ML-DSA-65 or ML-DSA-87,
// RFC 9964).
func mldsaKeyMatchesAlg(key any, alg string) bool {
	pub, ok := key.(*mldsa.PublicKey)
	// The zero value has no parameter set; calling Parameters on it panics.
	if !ok || pub == nil || *pub == (mldsa.PublicKey{}) {
		return false
	}
	switch pub.Parameters() {
	case mldsa.MLDSA44():
		return alg == string(jose.MLDSA44)
	case mldsa.MLDSA65():
		return alg == string(jose.MLDSA65)
	case mldsa.MLDSA87():
		return alg == string(jose.MLDSA87)
	default:
		return false
	}
}
