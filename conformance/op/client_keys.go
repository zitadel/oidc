package main

import (
	"context"
	_ "embed"
	"encoding/json"

	jose "github.com/go-jose/go-jose/v4"
)

// clientJWKS holds the public keys of the private_key_jwt clients by client ID.
// The private keys are in ../config/oidcc-private-key-jwt.json.
//
//go:embed client_jwks.json
var clientJWKS []byte

// clientKeyStorage adds the public keys of the private_key_jwt clients to the
// example storage, which only knows the key of its service user.
type clientKeyStorage struct {
	sessionStorage
	keySets map[string]jose.JSONWebKeySet
}

func newClientKeyStorage(stor sessionStorage) (*clientKeyStorage, error) {
	s := &clientKeyStorage{sessionStorage: stor}
	if err := json.Unmarshal(clientJWKS, &s.keySets); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *clientKeyStorage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	keySet := s.keySets[clientID]
	if keys := keySet.Key(keyID); len(keys) > 0 {
		return &keys[0], nil
	}
	return s.sessionStorage.GetKeyByIDAndClientID(ctx, keyID, clientID)
}
