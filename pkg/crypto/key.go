package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

var (
	ErrPEMDecode             = errors.New("PEM decode failed")
	ErrUnsupportedFormat     = errors.New("key is neither in PKCS#1 nor PKCS#8 format")
	ErrUnsupportedPrivateKey = errors.New("unsupported key type, must be RSA, ECDSA, ED25519 or ML-DSA (Go 1.27 or later) private key")
)

// BytesToPrivateKey parses a PEM encoded PKCS#1 RSA key or PKCS#8 RSA, ECDSA,
// Ed25519 or ML-DSA key and returns it with the JWS algorithm to sign with.
//
// ML-DSA keys require Go 1.27 or later and must be seed-only PKCS#8 keys:
// crypto/x509 rejects keys that also carry the expanded private key, which is
// OpenSSL's default output. Convert those with
// "openssl pkey -provparam ml-dsa.output_formats=seed-only".
func BytesToPrivateKey(b []byte) (crypto.PublicKey, jose.SignatureAlgorithm, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, "", ErrPEMDecode
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err == nil {
		return privateKey, jose.RS256, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrUnsupportedFormat, err)
	}
	switch privateKey := key.(type) {
	case *rsa.PrivateKey:
		return privateKey, jose.RS256, nil
	case ed25519.PrivateKey:
		return privateKey, jose.EdDSA, nil
	case *ecdsa.PrivateKey:
		return privateKey, jose.ES256, nil
	default:
		// ML-DSA private keys (Go 1.27 or later) carry their parameter set,
		// which fully determines the algorithm.
		if alg, ok := mldsaPrivateKeyAlgorithm(key); ok {
			return key, alg, nil
		}
		return nil, "", ErrUnsupportedPrivateKey
	}
}
