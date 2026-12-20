// Package secrets encrypts values stored at rest, such as TOTP seeds and,
// later, target credentials (SEC-40). The key comes from
// SECRETS_ENCRYPTION_KEY and is never stored in the database.
//
// Ciphertext format: version byte (0x01) || 12-byte nonce || AES-256-GCM
// sealed data. The additional data binds a ciphertext to its purpose and
// row (for example "totp:<user id>"), so it cannot be moved to another row.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

// KeySize is the AES-256 key length in bytes.
const KeySize = 32

const version1 byte = 0x01

var (
	// ErrInvalidKey means the key is not 32 bytes of base64.
	ErrInvalidKey = errors.New("encryption key must be 32 random bytes, base64-encoded")
	// ErrDecrypt hides why decryption failed (wrong key, tampering, wrong
	// additional data): callers only need to know it did.
	ErrDecrypt = errors.New("cannot decrypt secret")
)

// Box encrypts and decrypts with one key.
type Box struct {
	aead cipher.AEAD
}

// ParseKey decodes a base64 (standard or URL, padded or not) 32-byte key.
func ParseKey(encoded string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := enc.DecodeString(encoded); err == nil && len(key) == KeySize {
			return key, nil
		}
	}
	return nil, ErrInvalidKey
}

// GenerateKey returns a new random key, base64-encoded.
func GenerateKey() string {
	key := make([]byte, KeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never fails (Go 1.24+)
	return base64.StdEncoding.EncodeToString(key)
}

// New returns a Box for a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext bound to additionalData.
func (b *Box) Seal(plaintext, additionalData []byte) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	_, _ = rand.Read(nonce)
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+b.aead.Overhead())
	out = append(out, version1)
	out = append(out, nonce...)
	return b.aead.Seal(out, nonce, plaintext, additionalData)
}

// Open decrypts a value produced by Seal with the same additionalData.
func (b *Box) Open(ciphertext, additionalData []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(ciphertext) < 1+n+b.aead.Overhead() || ciphertext[0] != version1 {
		return nil, ErrDecrypt
	}
	plaintext, err := b.aead.Open(nil, ciphertext[1:1+n], ciphertext[1+n:], additionalData)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}
