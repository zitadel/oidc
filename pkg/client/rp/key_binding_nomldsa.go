//go:build !go1.27

package rp

import (
	"crypto"

	"github.com/go-jose/go-jose/v4"
)

// mldsaKeyBindingAlgMatchesKey always reports that pub is not an ML-DSA key:
// crypto/mldsa requires Go 1.27 or later.
func mldsaKeyBindingAlgMatchesKey(jose.SignatureAlgorithm, crypto.PublicKey) (match, ok bool) {
	return false, false
}
