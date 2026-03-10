package email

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
		WithExpiry(20*time.Minute),
		WithMaxAttempts(10),
		WithFromAddress("test@example.com"),
		WithFromName("Test"),
	)

	if m.codeLength != 8 {
		t.Errorf("codeLength = %d, want 8", m.codeLength)
	}
	if m.fromAddress != "test@example.com" {
		t.Errorf("fromAddress = %q, want %q", m.fromAddress, "test@example.com")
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
		WithExpiry(15*time.Minute),
		WithMaxAttempts(5),
	)

	ctx := context.Background()

	// Send OTP
	result, err := m.Send(ctx, "user1", "user@example.com", SendOptions{
		Purpose: PurposeLogin,
	})
	if err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	if !result.Sent {
		t.Error("Sent should be true")
	}
	if result.RemainingAttempts != 5 {
		t.Errorf("RemainingAttempts = %d, want 5", result.RemainingAttempts)
	}

	// Check provider received the email
	if len(provider.SentEmails) != 1 {
		t.Fatalf("SentEmails count = %d, want 1", len(provider.SentEmails))
	}
	if provider.SentEmails[0].To != "user@example.com" {
		t.Errorf("To = %q, want %q", provider.SentEmails[0].To, "user@example.com")
	}

	// Verify with wrong code
	_, err = m.Verify(ctx, "user1", "user@example.com", "000000", VerifyOptions{
		Purpose:    PurposeLogin,
		MarkAsUsed: true,
	})
	if err == nil {
		t.Error("Verify should fail with wrong code")
	}
}

func TestSendInvalidEmail(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithProvider(&MockProvider{}),
	)

	ctx := context.Background()

	_, err := m.Send(ctx, "user1", "not-an-email", SendOptions{
		Purpose: PurposeLogin,
	})
	if err == nil {
		t.Error("Send should fail with invalid email")
	}
}

func TestNoProvider(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, err := m.Send(ctx, "user1", "user@example.com", SendOptions{})
	if err == nil {
		t.Error("Send should fail without provider")
	}
}

func TestMockProvider(t *testing.T) {
	provider := &MockProvider{}
	err := provider.Send(context.Background(), "test@example.com", "Subject", "Body")
	if err != nil {
		t.Fatalf("MockProvider.Send() error = %v", err)
	}

	if len(provider.SentEmails) != 1 {
		t.Fatalf("SentEmails count = %d, want 1", len(provider.SentEmails))
	}
	if provider.SentEmails[0].Subject != "Subject" {
		t.Errorf("Subject = %q, want %q", provider.SentEmails[0].Subject, "Subject")
	}
}

func TestEmailValidation(t *testing.T) {
	tests := []struct {
		email string
		valid bool
	}{
		{"user@example.com", true},
		{"user+tag@example.com", true},
		{"user@sub.example.com", true},
		{"not-an-email", false},
		{"@example.com", false},
		{"user@", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := isValidEmail(tt.email); got != tt.valid {
			t.Errorf("isValidEmail(%q) = %v, want %v", tt.email, got, tt.valid)
		}
	}
}

func TestTemplates(t *testing.T) {
	m := NewManager(
		WithTemplates(Templates{
			OTP: Template{
				Subject: "Custom Subject",
				Text:    "Code: {{code}} expires in {{expiry}} min",
			},
		}),
	)

	msg := m.buildMessage("123456")
	if msg != "Code: 123456 expires in 15 min" {
		t.Errorf("buildMessage() = %q", msg)
	}
}
