package vault

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

type tokenRotation struct {
	Name  string
	Prior [32]byte
	Next  string
}

func credentialDigest(c Credentials) [32]byte {
	raw, _ := json.Marshal(c)
	defer clear(raw)
	return sha256.Sum256(raw)
}

// The unlock process performs the same conditional write for passphrase vaults.
func RotateRefreshToken(ctx context.Context, name string, prior Credentials, next string) error {
	s, err := Open()
	if err != nil {
		return err
	}
	defer s.Close()
	key, err := s.automaticKey(ctx)
	if err != nil {
		return err
	}
	rotation := tokenRotation{name, credentialDigest(prior), next}
	if key != nil {
		return rotateToken(ctx, s.Path, key, rotation)
	}
	raw, err := json.Marshal(rotation)
	if err != nil {
		return err
	}
	defer clear(raw)
	_, err = sessionRequest(ctx, s.Path, "/rotate", raw)
	return err
}

func rotateToken(ctx context.Context, path string, key cipher.AEAD, r tokenRotation) error {
	if !validName(r.Name) || r.Next == "" {
		return fmt.Errorf("invalid rotation")
	}
	s, err := open(path, "rw")
	if err != nil {
		return err
	}
	defer s.Close()
	revision, meta, sealed, err := s.ciphertext(ctx, OAuth2, r.Name)
	if err != nil {
		return err
	}
	raw, err := key.Open(nil, nil, sealed, aad(OAuth2, r.Name, revision, meta))
	if err != nil {
		return err
	}
	defer clear(raw)
	c, err := Decode(OAuth2, raw)
	if err != nil || c.Auth != "refresh_token" || credentialDigest(c) != r.Prior {
		return fmt.Errorf("OAuth profile changed during rotation")
	}
	c.RefreshToken = r.Next
	payload, err := json.Marshal(c)
	if err != nil {
		return err
	}
	defer clear(payload)
	if len(payload) > maxPayload {
		return fmt.Errorf("rotated credentials too large")
	}
	_, err = s.update(ctx, key, Profile{Kind: OAuth2, Name: r.Name}, revision, payload, "put")
	return err
}
