//go:build !go1.27 || fips140v1.0

package rp

// mldsaAvailable reports whether go-jose can parse and verify ML-DSA (AKP)
// keys in this build: crypto/mldsa requires Go 1.27 or later, and the FIPS
// 140-3 Go Cryptographic Module v1.0.0 does not implement it.
const mldsaAvailable = false
