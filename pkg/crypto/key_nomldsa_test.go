//go:build !go1.27 || fips140v1.0

package crypto_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	zcrypto "github.com/zitadel/oidc/v3/pkg/crypto"
)

// An ML-DSA-65 PKCS#8 key (seed 0x00..0x1f). crypto/x509 parses it only with
// Go 1.27 or later.
const mldsa65PKCS8 = `-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----`

func TestBytesToPrivateKey_MLDSAUnsupported(t *testing.T) {
	_, _, err := zcrypto.BytesToPrivateKey([]byte(mldsa65PKCS8))
	assert.ErrorIs(t, err, zcrypto.ErrUnsupportedFormat)
}
