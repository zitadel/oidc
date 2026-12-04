//go:build go1.27

package oidc

import "crypto/mldsa"

// mldsaKeyMatchesAlg reports whether key is an ML-DSA public key of the
// parameter set named by alg (ML-DSA-44, ML-DSA-65 or ML-DSA-87, RFC 9964).
func mldsaKeyMatchesAlg(key any, alg string) bool {
	pub, ok := key.(*mldsa.PublicKey)
	return ok && pub != nil && pub.Parameters().String() == alg
}
