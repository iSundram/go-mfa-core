package crypto

import (
	"encoding/base32"
	"strings"
	"testing"
)

func TestRandomBytes(t *testing.T) {
	b, err := RandomBytes(32)
	if err != nil {
		t.Fatalf("RandomBytes(32) error: %v", err)
	}
	if len(b) != 32 {
		t.Errorf("RandomBytes(32) length = %d, want 32", len(b))
	}

	// Should produce different results
	b2, _ := RandomBytes(32)
	if string(b) == string(b2) {
		t.Error("RandomBytes should produce different values")
	}
}

func TestRandomBase32(t *testing.T) {
	s, err := RandomBase32(20)
	if err != nil {
		t.Fatalf("RandomBase32(20) error: %v", err)
	}
	if len(s) == 0 {
		t.Error("RandomBase32 should return non-empty string")
	}

	// Verify it's valid base32
	_, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		t.Errorf("RandomBase32 output is not valid base32: %v", err)
	}
}

func TestRandomNumeric(t *testing.T) {
	s, err := RandomNumeric(6)
	if err != nil {
		t.Fatalf("RandomNumeric(6) error: %v", err)
	}
	if len(s) != 6 {
		t.Errorf("RandomNumeric(6) length = %d, want 6", len(s))
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Errorf("RandomNumeric contains non-numeric character: %c", c)
		}
	}
}

func TestRandomAlphanumeric(t *testing.T) {
	s, err := RandomAlphanumeric(10)
	if err != nil {
		t.Fatalf("RandomAlphanumeric(10) error: %v", err)
	}
	if len(s) != 10 {
		t.Errorf("RandomAlphanumeric(10) length = %d, want 10", len(s))
	}
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			t.Errorf("RandomAlphanumeric contains invalid character: %c", c)
		}
	}
}

func TestConstantTimeEqual(t *testing.T) {
	if !ConstantTimeEqual("hello", "hello") {
		t.Error("ConstantTimeEqual should return true for equal strings")
	}
	if ConstantTimeEqual("hello", "world") {
		t.Error("ConstantTimeEqual should return false for different strings")
	}
	if ConstantTimeEqual("hello", "hell") {
		t.Error("ConstantTimeEqual should return false for different length strings")
	}
}

func TestConstantTimeEqualBytes(t *testing.T) {
	a := []byte("hello")
	b := []byte("hello")
	if !ConstantTimeEqualBytes(a, b) {
		t.Error("ConstantTimeEqualBytes should return true for equal slices")
	}
	if ConstantTimeEqualBytes(a, []byte("world")) {
		t.Error("ConstantTimeEqualBytes should return false for different slices")
	}
}

func TestAlgorithmHashFunc(t *testing.T) {
	tests := []struct {
		alg  Algorithm
		name string
	}{
		{AlgorithmSHA1, "SHA1"},
		{AlgorithmSHA256, "SHA256"},
		{AlgorithmSHA512, "SHA512"},
	}
	for _, tt := range tests {
		h := tt.alg.HashFunc()
		if h == nil {
			t.Errorf("HashFunc for %s returned nil", tt.name)
		}
	}
}

func TestHOTP(t *testing.T) {
	// Test with known RFC 4226 test vector
	// Secret: "12345678901234567890" (ASCII)
	secret := []byte("12345678901234567890")
	expected := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}

	for i, exp := range expected {
		code := HOTP(secret, uint64(i), 6, AlgorithmSHA1)
		if code != exp {
			t.Errorf("HOTP(counter=%d) = %s, want %s", i, code, exp)
		}
	}
}

func TestTOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	// Just verify it produces a 6-digit code
	code := TOTP(secret, 1, 6, AlgorithmSHA1)
	if len(code) != 6 {
		t.Errorf("TOTP code length = %d, want 6", len(code))
	}
}

func TestDecodeBase32Secret(t *testing.T) {
	// Encode a known secret
	original := "12345678901234567890"
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(original))

	decoded, err := DecodeBase32Secret(encoded)
	if err != nil {
		t.Fatalf("DecodeBase32Secret error: %v", err)
	}
	if string(decoded) != original {
		t.Errorf("DecodeBase32Secret = %s, want %s", string(decoded), original)
	}

	// Test with lowercase (should normalize)
	decoded, err = DecodeBase32Secret(strings.ToLower(encoded))
	if err != nil {
		t.Fatalf("DecodeBase32Secret lowercase error: %v", err)
	}
	if string(decoded) != original {
		t.Errorf("DecodeBase32Secret lowercase = %s, want %s", string(decoded), original)
	}

	// Test invalid base32
	_, err = DecodeBase32Secret("!invalid!")
	if err == nil {
		t.Error("DecodeBase32Secret should return error for invalid input")
	}
}

func TestHashSHA256(t *testing.T) {
	h := HashSHA256([]byte("hello"))
	if len(h) != 32 {
		t.Errorf("HashSHA256 length = %d, want 32", len(h))
	}

	// Same input should produce same hash
	h2 := HashSHA256([]byte("hello"))
	if !ConstantTimeEqualBytes(h, h2) {
		t.Error("HashSHA256 should produce consistent results")
	}

	// Different input should produce different hash
	h3 := HashSHA256([]byte("world"))
	if ConstantTimeEqualBytes(h, h3) {
		t.Error("HashSHA256 should produce different results for different inputs")
	}
}
