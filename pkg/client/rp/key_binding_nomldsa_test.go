//go:build !go1.27

package rp

import (
	"crypto/elliptic"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
)

func TestKeyBindingAlgMatchesKey_MLDSAUnsupported(t *testing.T) {
	ecP256 := &mustECKey(t, elliptic.P256()).PublicKey
	for _, alg := range []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		assert.False(t, keyBindingAlgMatchesKey(alg, ecP256), alg)
	}
}
