package crypto_test

import (
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	zcrypto "github.com/zitadel/oidc/v3/pkg/crypto"
)

// Example values from Table 2 of the OpenID Connect Token Hash Algorithm
// Implementer's Guide 1.0:
// https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
const tokenHashGuideInput = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"

func TestGetHashAlgorithm_TokenHashGuide(t *testing.T) {
	tests := []struct {
		alg  jose.SignatureAlgorithm
		want string
	}{
		{alg: jose.EdDSA, want: "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY"},
		{alg: jose.MLDSA44, want: "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I"},
		{alg: jose.MLDSA65, want: "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I"},
		{alg: jose.MLDSA87, want: "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I"},
	}
	for _, tt := range tests {
		t.Run(string(tt.alg), func(t *testing.T) {
			h, err := zcrypto.GetHashAlgorithm(tt.alg)
			require.NoError(t, err)
			assert.Equal(t, tt.want, zcrypto.HashString(h, tokenHashGuideInput, true))
		})
	}
}

func TestGetHashAlgorithm_SHAKE256Hash(t *testing.T) {
	h, err := zcrypto.GetHashAlgorithm(jose.MLDSA65)
	require.NoError(t, err)
	assert.Equal(t, 64, h.Size())
	assert.Equal(t, 136, h.BlockSize())

	h.Write([]byte("part one, "))
	first := h.Sum(nil)
	// Sum must not change the state: a second Sum gives the same digest, and
	// writing more data afterwards continues the same input.
	assert.Equal(t, first, h.Sum(nil))
	assert.Equal(t, []byte("prefix"), h.Sum([]byte("prefix"))[:6])
	h.Write([]byte("part two"))
	continued := h.Sum(nil)

	whole, err := zcrypto.GetHashAlgorithm(jose.MLDSA65)
	require.NoError(t, err)
	whole.Write([]byte("part one, part two"))
	assert.Equal(t, whole.Sum(nil), continued)

	h.Reset()
	h.Write([]byte("part one, "))
	assert.Equal(t, first, h.Sum(nil))
}

func TestGetHashAlgorithm_Unsupported(t *testing.T) {
	_, err := zcrypto.GetHashAlgorithm("ML-DSA-128")
	assert.ErrorIs(t, err, zcrypto.ErrUnsupportedAlgorithm)
}
