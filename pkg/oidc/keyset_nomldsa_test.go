//go:build !go1.27 || fips140v1.0

package oidc

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAlgToKeyType_MLDSAUnsupported(t *testing.T) {
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		assert.False(t, algToKeyType(struct{}{}, alg), alg)
	}
}
