//go:build go1.27 && !fips140v1.0

package crypto_test

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zcrypto "github.com/zitadel/oidc/v3/pkg/crypto"
)

func TestBytesToPrivateKey_MLDSA(t *testing.T) {
	tests := []struct {
		params mldsa.Parameters
		want   jose.SignatureAlgorithm
	}{
		{params: mldsa.MLDSA44(), want: jose.MLDSA44},
		{params: mldsa.MLDSA65(), want: jose.MLDSA65},
		{params: mldsa.MLDSA87(), want: jose.MLDSA87},
	}
	for _, tt := range tests {
		t.Run(string(tt.want), func(t *testing.T) {
			key, err := mldsa.GenerateKey(tt.params)
			require.NoError(t, err)
			der, err := x509.MarshalPKCS8PrivateKey(key)
			require.NoError(t, err)
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

			got, alg, err := zcrypto.BytesToPrivateKey(pemBytes)
			require.NoError(t, err)
			assert.Equal(t, tt.want, alg)
			assert.True(t, key.Equal(got))
		})
	}
}
