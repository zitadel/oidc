//go:build !go1.27

package crypto

import "github.com/go-jose/go-jose/v4"

// mldsaPrivateKeyAlgorithm always reports false: crypto/mldsa requires Go 1.27
// or later.
func mldsaPrivateKeyAlgorithm(any) (jose.SignatureAlgorithm, bool) { return "", false }
