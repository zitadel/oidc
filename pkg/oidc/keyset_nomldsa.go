//go:build !go1.27

package oidc

// mldsaKeyMatchesAlg always reports false: crypto/mldsa, and with it ML-DSA
// support in go-jose, requires Go 1.27 or later.
func mldsaKeyMatchesAlg(any, string) bool { return false }
