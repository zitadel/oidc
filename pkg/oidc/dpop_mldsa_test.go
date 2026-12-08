//go:build go1.27 && !fips140v1.0

package oidc

import (
	"crypto/mldsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateDPoPKeyStrength_MLDSA(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		assert.NoError(t, ValidateDPoPKeyStrength(key.PublicKey()), params.String())
	}
}
