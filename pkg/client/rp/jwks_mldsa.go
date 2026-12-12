//go:build go1.27 && !fips140v1.0

package rp

// mldsaAvailable reports whether go-jose can parse and verify ML-DSA (AKP)
// keys in this build.
const mldsaAvailable = true
