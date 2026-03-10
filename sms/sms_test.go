package sms

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage/memory"
)

func TestNewManager(t *testing.T) {
	m := NewManager(
		WithCodeLength(8),
		WithCodeFormat(FormatAlphanumeric),
		WithExpiry(5*time.Minute),
		WithMaxAttempts(5),
		WithMessageTemplate("Code: {{code}}"),
	)

	if m.codeLength != 8 {
		t.Errorf("codeLength = %d, want 8", m.codeLength)
	}
	if m.maxAttempts != 5 {
		t.Errorf("maxAttempts = %d, want 5", m.maxAttempts)
	}
}

func TestSendAndVerify(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	provider := &MockProvider{}
	m := NewManager(
		WithStorage(store),
		WithProvider(provider),
		WithCodeLength(6),
		WithExpiry(10*time.Minute),
		WithMaxAttempts(3),
	)

	ctx := context.Background()

	// Send OTP
	result, err := m.Send(ctx, "user1", "+12345678901", SendOptions{
		Purpose: PurposeLogin,
	})
	if err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	if !result.Sent {
		t.Error("Sent should be true")
	}
	if result.MessageID == "" {
		t.Error("MessageID should not be empty")
	}

	// Verify with wrong code
	_, err = m.Verify(ctx, "user1", "+12345678901", "000000", VerifyOptions{
		Purpose:    PurposeLogin,
		MarkAsUsed: true,
	})
	if err == nil {
		t.Error("Verify should fail with wrong code")
	}
}

func TestSendInvalidPhone(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithProvider(&MockProvider{}),
	)

	ctx := context.Background()

	_, err := m.Send(ctx, "user1", "not-a-phone", SendOptions{
		Purpose: PurposeLogin,
	})
	if err == nil {
		t.Error("Send should fail with invalid phone number")
	}
}

func TestNoProvider(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, err := m.Send(ctx, "user1", "+12345678901", SendOptions{})
	if err == nil {
		t.Error("Send should fail without provider")
	}
}

func TestMockProvider(t *testing.T) {
	provider := &MockProvider{}
	_, err := provider.Send(context.Background(), "+12345678901", "Test message")
	if err != nil {
		t.Fatalf("MockProvider.Send() error = %v", err)
	}

	if len(provider.SentMessages) != 1 {
		t.Fatalf("SentMessages count = %d, want 1", len(provider.SentMessages))
	}
	if provider.SentMessages[0].PhoneNumber != "+12345678901" {
		t.Errorf("PhoneNumber = %q, want %q", provider.SentMessages[0].PhoneNumber, "+12345678901")
	}
}

func TestPhoneValidation(t *testing.T) {
	tests := []struct {
		phone string
		valid bool
	}{
		{"+12345678901", true},
		{"+442071234567", true},
		{"12345678901", true},
		{"123", false},
		{"not-a-phone", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := isValidPhoneNumber(tt.phone); got != tt.valid {
			t.Errorf("isValidPhoneNumber(%q) = %v, want %v", tt.phone, got, tt.valid)
		}
	}
}
