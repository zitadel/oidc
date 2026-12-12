//go:build !go1.27

package rp

import (
	"crypto"

	"github.com/go-jose/go-jose/v4"
)

// mldsaPublicKeyAlgorithm always reports that pub is not an ML-DSA key:
// crypto/mldsa requires Go 1.27 or later.
func mldsaPublicKeyAlgorithm(crypto.PublicKey) (alg jose.SignatureAlgorithm, ok bool) {
	return "", false
}
