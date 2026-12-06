// Package auth issues, parses and verifies API keys, and provides the HTTP
// middleware that authenticates requests with them.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
)

const (
	keyPrefix   = "az"
	idBytes     = 12 // 96 bits, only needs to be unique
	secretBytes = 32 // 256 bits of entropy

	// Maximum accepted length of a presented key; guards against hashing huge input.
	maxKeyLen = 128
)

// base32 lowercase without padding: alphabet is a-z2-7, so it can never
// contain the "_" separator.
var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

var ErrMalformedKey = errors.New("malformed api key")

// NewKey is a freshly generated API key. Full is shown to the user exactly
// once; only ID and SecretHash are stored.
type NewKey struct {
	ID         string
	Full       string
	SecretHash []byte
}

// GenerateKey creates a new random key of the form az_<id>_<secret>.
func GenerateKey() (NewKey, error) {
	id, err := randomString(idBytes)
	if err != nil {
		return NewKey{}, err
	}
	secret, err := randomString(secretBytes)
	if err != nil {
		return NewKey{}, err
	}
	return NewKey{
		ID:         id,
		Full:       keyPrefix + "_" + id + "_" + secret,
		SecretHash: HashSecret(secret),
	}, nil
}

// ParseKey splits a presented key into its ID and secret.
func ParseKey(s string) (id, secret string, err error) {
	if len(s) == 0 || len(s) > maxKeyLen {
		return "", "", ErrMalformedKey
	}
	parts := strings.Split(s, "_")
	if len(parts) != 3 || parts[0] != keyPrefix || parts[1] == "" || parts[2] == "" {
		return "", "", ErrMalformedKey
	}
	return parts[1], parts[2], nil
}

// HashSecret hashes a key secret for storage. SHA-256 is appropriate because
// secrets are 256-bit random values, not human-chosen passwords, so a slow
// hash adds no protection and would slow every request.
func HashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// SecretMatches compares a presented secret to a stored hash in constant time.
func SecretMatches(secret string, storedHash []byte) bool {
	return subtle.ConstantTimeCompare(HashSecret(secret), storedHash) == 1
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(enc.EncodeToString(b)), nil
}
