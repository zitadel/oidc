//go:build !go1.27 || fips140v1.0

package rp

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Before Go 1.27, and with the FIPS 140-3 Go Cryptographic Module v1.0.0,
// go-jose cannot parse AKP (ML-DSA) keys. A JWKS that also publishes one must
// still be usable for its other keys.
func TestJsonWebKeySet_UnmarshalJSON_MLDSAUnsupported(t *testing.T) {
	data, err := os.ReadFile("testdata/jwks_mldsa65.json")
	require.NoError(t, err)

	var keySet jsonWebKeySet
	require.NoError(t, json.Unmarshal(data, &keySet))
	require.Len(t, keySet.Keys, 1)
	assert.Equal(t, "rsa-1", keySet.Keys[0].KeyID)
}
