package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	encPrefix   = "enc:v1:"
	plainPrefix = "plain:"
)

// SecretBox encrypts reversible credentials when an external MASTER_KEY is provided.
// When no external MASTER_KEY is configured, it transparently stores values with a
// "plain:" prefix and reports HasMasterKey() == false so the UI and docs can honestly
// communicate the storage boundary (zero fake self-contained encryption).
type SecretBox struct {
	aead cipher.AEAD
}

// NewSecretBox initializes a SecretBox from an optional external master key.
// If masterKey is empty, encryption is disabled honestly.
// If masterKey is 64-char hex or base64 decoding to 32 bytes, it is used directly;
// otherwise SHA-256(masterKey) is derived as the 256-bit AES key.
func NewSecretBox(masterKey string) (*SecretBox, error) {
	masterKey = strings.TrimSpace(masterKey)
	if masterKey == "" {
		return &SecretBox{}, nil
	}

	var key []byte
	if len(masterKey) == 64 {
		if decoded, err := hex.DecodeString(masterKey); err == nil && len(decoded) == 32 {
			key = decoded
		}
	}
	if key == nil {
		if decoded, err := base64.StdEncoding.DecodeString(masterKey); err == nil && len(decoded) == 32 {
			key = decoded
		}
	}
	if key == nil {
		sum := sha256.Sum256([]byte(masterKey))
		key = sum[:]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	return &SecretBox{aead: aead}, nil
}

// HasMasterKey reports whether an external AES-256-GCM master key is active.
func (s *SecretBox) HasMasterKey() bool {
	return s != nil && s.aead != nil
}

// Seal encrypts plaintext with AAD binding if a master key is configured.
func (s *SecretBox) Seal(aad, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if !s.HasMasterKey() {
		return plainPrefix + plaintext, nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	ct := s.aead.Seal(nil, nonce, []byte(plaintext), []byte(aad))
	return encPrefix + base64.RawStdEncoding.EncodeToString(nonce) + ":" + base64.RawStdEncoding.EncodeToString(ct), nil
}

// Open decrypts a stored secret with AAD verification.
func (s *SecretBox) Open(aad, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if strings.HasPrefix(stored, plainPrefix) {
		return strings.TrimPrefix(stored, plainPrefix), nil
	}
	if !strings.HasPrefix(stored, encPrefix) {
		// Backward-compatible fallback for unprefixed plaintext values
		return stored, nil
	}
	if !s.HasMasterKey() {
		return "", errors.New("stored credential is encrypted but SIYUAN_CAPTURE_MASTER_KEY is not configured")
	}
	rest := strings.TrimPrefix(stored, encPrefix)
	parts := strings.Split(rest, ":")
	if len(parts) != 2 {
		return "", errors.New("malformed encrypted credential")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(parts[0])
	if err != nil {
		return "", fmt.Errorf("decode nonce: %w", err)
	}
	if len(nonce) != s.aead.NonceSize() {
		return "", errors.New("malformed encrypted credential nonce length")
	}
	ct, err := base64.RawStdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	pt, err := s.aead.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return "", errors.New("failed to decrypt credential (wrong MASTER_KEY or AAD mismatch)")
	}
	return string(pt), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ShortHash returns the first 12 hex characters of SHA-256(s) for anonymized audit logs.
func ShortHash(s string) string {
	if s == "" {
		return "anonymous"
	}
	return SHA256Hex(s)[:12]
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NewRandomHex generates n random bytes encoded as lowercase hex.
func NewRandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewUUID generates a random RFC 4122 v4 UUID using crypto/rand.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// MaskSecret displays only the last 4 characters for UI confirmation without echoing secrets.
func MaskSecret(secret string) string {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ""
	}
	if len(secret) <= 4 {
		return "****"
	}
	return "****" + secret[len(secret)-4:]
}
