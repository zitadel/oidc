//go:build go1.27 && !fips140v1.0

package oidc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindMatchingKey_MLDSA(t *testing.T) {
	mustKey := func(params mldsa.Parameters) *mldsa.PublicKey {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		return key.PublicKey()
	}
	mldsa44 := jose.JSONWebKey{KeyID: "44", Use: KeyUseSignature, Key: mustKey(mldsa.MLDSA44())}
	mldsa65 := jose.JSONWebKey{KeyID: "65", Use: KeyUseSignature, Key: mustKey(mldsa.MLDSA65())}
	mldsa87 := jose.JSONWebKey{KeyID: "87", Use: KeyUseSignature, Key: mustKey(mldsa.MLDSA87())}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed := jose.JSONWebKey{KeyID: "ed", Use: KeyUseSignature, Key: edPub}

	tests := []struct {
		name    string
		keyID   string
		alg     string
		keys    []jose.JSONWebKey
		want    jose.JSONWebKey
		wantErr error
	}{
		{name: "ML-DSA-44 by kid", keyID: "44", alg: "ML-DSA-44", keys: []jose.JSONWebKey{ed, mldsa44, mldsa65, mldsa87}, want: mldsa44},
		{name: "ML-DSA-65 by kid", keyID: "65", alg: "ML-DSA-65", keys: []jose.JSONWebKey{ed, mldsa44, mldsa65, mldsa87}, want: mldsa65},
		{name: "ML-DSA-87 by kid", keyID: "87", alg: "ML-DSA-87", keys: []jose.JSONWebKey{ed, mldsa44, mldsa65, mldsa87}, want: mldsa87},
		{name: "no kid, single key of the parameter set", alg: "ML-DSA-65", keys: []jose.JSONWebKey{ed, mldsa44, mldsa65, mldsa87}, want: mldsa65},
		{name: "kid of another parameter set", keyID: "44", alg: "ML-DSA-65", keys: []jose.JSONWebKey{mldsa44}, wantErr: ErrKeyNone},
		{name: "ML-DSA alg with Ed25519 key", keyID: "ed", alg: "ML-DSA-65", keys: []jose.JSONWebKey{ed}, wantErr: ErrKeyNone},
		{name: "EdDSA alg with ML-DSA key", keyID: "65", alg: "EdDSA", keys: []jose.JSONWebKey{mldsa65}, wantErr: ErrKeyNone},
		{name: "unknown ML-DSA parameter set", keyID: "65", alg: "ML-DSA-128", keys: []jose.JSONWebKey{mldsa65}, wantErr: ErrKeyNone},
		{name: "nil ML-DSA key", alg: "ML-DSA-65", keys: []jose.JSONWebKey{{Use: KeyUseSignature, Key: (*mldsa.PublicKey)(nil)}}, wantErr: ErrKeyNone},
		{name: "zero value ML-DSA key", alg: "ML-DSA-65", keys: []jose.JSONWebKey{{Use: KeyUseSignature, Key: &mldsa.PublicKey{}}}, wantErr: ErrKeyNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FindMatchingKey(tt.keyID, KeyUseSignature, tt.alg, tt.keys...)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
