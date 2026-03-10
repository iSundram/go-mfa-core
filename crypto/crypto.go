// Package crypto provides cryptographic utilities for the MFA library.
package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

// RandomBytes generates cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	if err != nil {
		return nil, fmt.Errorf("crypto/rand: %w", err)
	}
	return b, nil
}

// RandomBase32 generates a random base32-encoded string of the given byte length.
func RandomBase32(byteLength int) (string, error) {
	b, err := RandomBytes(byteLength)
	if err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// RandomNumeric generates a random numeric string of the given length.
func RandomNumeric(length int) (string, error) {
	result := make([]byte, length)
	for i := range result {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", fmt.Errorf("crypto/rand: %w", err)
		}
		result[i] = byte('0') + byte(n.Int64())
	}
	return string(result), nil
}

// RandomAlphanumeric generates a random alphanumeric string of the given length.
func RandomAlphanumeric(length int) (string, error) {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, length)
	for i := range result {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", fmt.Errorf("crypto/rand: %w", err)
		}
		result[i] = charset[n.Int64()]
	}
	return string(result), nil
}

// ConstantTimeEqual performs a constant-time comparison of two strings.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ConstantTimeEqualBytes performs a constant-time comparison of two byte slices.
func ConstantTimeEqualBytes(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// Algorithm represents a hash algorithm for TOTP.
type Algorithm string

const (
	AlgorithmSHA1   Algorithm = "SHA1"
	AlgorithmSHA256 Algorithm = "SHA256"
	AlgorithmSHA512 Algorithm = "SHA512"
)

// HashFunc returns the hash.Hash constructor for the algorithm.
func (a Algorithm) HashFunc() func() hash.Hash {
	switch a {
	case AlgorithmSHA256:
		return sha256.New
	case AlgorithmSHA512:
		return sha512.New
	default:
		return sha1.New
	}
}

// String returns the string representation.
func (a Algorithm) String() string {
	return string(a)
}

// HOTP generates an HMAC-based One-Time Password.
func HOTP(secret []byte, counter uint64, digits int, algorithm Algorithm) string {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)

	mac := hmac.New(algorithm.HashFunc(), secret)
	mac.Write(buf)
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	code = code % mod

	format := fmt.Sprintf("%%0%dd", digits)
	return fmt.Sprintf(format, code)
}

// TOTP generates a Time-based One-Time Password.
func TOTP(secret []byte, timeCounter uint64, digits int, algorithm Algorithm) string {
	return HOTP(secret, timeCounter, digits, algorithm)
}

// DecodeBase32Secret decodes a base32-encoded TOTP secret.
func DecodeBase32Secret(secret string) ([]byte, error) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	// Try without padding first
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		// Try with padding
		b, err = base32.StdEncoding.DecodeString(secret)
		if err != nil {
			return nil, fmt.Errorf("invalid base32 secret: %w", err)
		}
	}
	return b, nil
}

// HashSHA256 computes a SHA-256 hash of the input.
func HashSHA256(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
