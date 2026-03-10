package session

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage/memory"
)

func TestNewManager(t *testing.T) {
	m := NewManager(
		WithMFATimeout(10*time.Minute),
		WithMFARememberDuration(7*24*time.Hour),
		WithSessionBinding(BindingStrict),
		WithIPValidation(IPValidationExact),
		WithStepUpTimeout(3*time.Minute),
		WithMaxConcurrentSessions(10),
	)

	if m.mfaTimeout != 10*time.Minute {
		t.Errorf("mfaTimeout = %v, want %v", m.mfaTimeout, 10*time.Minute)
	}
	if m.maxConcurrent != 10 {
		t.Errorf("maxConcurrent = %d, want %d", m.maxConcurrent, 10)
	}
}

func TestCreateAndValidateSession(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithSessionBinding(BindingStrict),
	)

	ctx := context.Background()

	// Create session
	sess, err := m.CreateMFASession(ctx, "user1", CreateOptions{
		Method:    "totp",
		IPAddress: "192.168.1.1",
		UserAgent: "TestBrowser/1.0",
	})
	if err != nil {
		t.Fatalf("CreateMFASession() error = %v", err)
	}
	if sess.ID == "" {
		t.Error("Session ID should not be empty")
	}
	if sess.UserID != "user1" {
		t.Errorf("UserID = %q, want %q", sess.UserID, "user1")
	}

	// Validate - same IP
	valid, err := m.ValidateSession(ctx, sess.ID, ValidateOptions{
		IPAddress: "192.168.1.1",
		UserAgent: "TestBrowser/1.0",
	})
	if err != nil {
		t.Fatalf("ValidateSession() error = %v", err)
	}
	if !valid {
		t.Error("Session should be valid with matching IP")
	}

	// Validate - different IP (strict binding)
	_, err = m.ValidateSession(ctx, sess.ID, ValidateOptions{
		IPAddress: "10.0.0.1",
		UserAgent: "TestBrowser/1.0",
	})
	if err == nil {
		t.Error("ValidateSession should fail with mismatched IP in strict mode")
	}
}

func TestSessionExpiry(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithMFATimeout(1*time.Millisecond),
		WithSessionBinding(BindingNone),
	)

	ctx := context.Background()

	sess, _ := m.CreateMFASession(ctx, "user1", CreateOptions{
		Method: "totp",
	})

	time.Sleep(10 * time.Millisecond)

	_, err := m.ValidateSession(ctx, sess.ID, ValidateOptions{})
	if err == nil {
		t.Error("ValidateSession should fail for expired session")
	}
}

func TestSessionNotFound(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, err := m.ValidateSession(ctx, "nonexistent", ValidateOptions{})
	if err == nil {
		t.Error("ValidateSession should fail for nonexistent session")
	}
}

func TestStepUpAuthentication(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithStepUpTimeout(5*time.Minute),
		WithSessionBinding(BindingNone),
	)

	ctx := context.Background()

	sess, _ := m.CreateMFASession(ctx, "user1", CreateOptions{
		Method: "totp",
	})

	// Initially not elevated
	elevated, _, err := m.IsElevated(ctx, sess.ID)
	if err != nil {
		t.Fatalf("IsElevated() error = %v", err)
	}
	if elevated {
		t.Error("Session should not be elevated initially")
	}

	// Require step-up
	result, err := m.RequireStepUp(ctx, sess.ID, StepUpOptions{
		Reason: "change_password",
	})
	if err != nil {
		t.Fatalf("RequireStepUp() error = %v", err)
	}
	if !result.Required {
		t.Error("Step-up should be required")
	}

	// Complete step-up
	err = m.CompleteStepUp(ctx, sess.ID)
	if err != nil {
		t.Fatalf("CompleteStepUp() error = %v", err)
	}

	// Now elevated
	elevated, until, err := m.IsElevated(ctx, sess.ID)
	if err != nil {
		t.Fatalf("IsElevated() error = %v", err)
	}
	if !elevated {
		t.Error("Session should be elevated after CompleteStepUp")
	}
	if until.IsZero() {
		t.Error("ElevatedUntil should not be zero")
	}

	// Step-up should no longer be required
	result, err = m.RequireStepUp(ctx, sess.ID, StepUpOptions{})
	if err != nil {
		t.Fatalf("RequireStepUp() error = %v", err)
	}
	if result.Required {
		t.Error("Step-up should not be required when already elevated")
	}
}

func TestInvalidateSession(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithSessionBinding(BindingNone),
	)

	ctx := context.Background()

	sess, _ := m.CreateMFASession(ctx, "user1", CreateOptions{Method: "totp"})

	err := m.InvalidateSession(ctx, sess.ID, InvalidateOptions{Reason: "logout"})
	if err != nil {
		t.Fatalf("InvalidateSession() error = %v", err)
	}

	_, err = m.ValidateSession(ctx, sess.ID, ValidateOptions{})
	if err == nil {
		t.Error("ValidateSession should fail after invalidation")
	}
}

func TestInvalidateAllSessions(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithSessionBinding(BindingNone),
	)

	ctx := context.Background()

	sess1, _ := m.CreateMFASession(ctx, "user1", CreateOptions{Method: "totp"})
	sess2, _ := m.CreateMFASession(ctx, "user1", CreateOptions{Method: "webauthn"})

	// Invalidate all except current
	err := m.InvalidateAllSessions(ctx, "user1", InvalidateOptions{
		ExceptCurrent: true,
		CurrentID:     sess1.ID,
		Reason:        "security",
	})
	if err != nil {
		t.Fatalf("InvalidateAllSessions() error = %v", err)
	}

	// sess1 should still be valid
	valid, err := m.ValidateSession(ctx, sess1.ID, ValidateOptions{})
	if err != nil {
		t.Fatalf("ValidateSession(sess1) error = %v", err)
	}
	if !valid {
		t.Error("sess1 should still be valid")
	}

	// sess2 should be invalidated
	_, err = m.ValidateSession(ctx, sess2.ID, ValidateOptions{})
	if err == nil {
		t.Error("sess2 should be invalidated")
	}
}

func TestExtendSession(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithSessionBinding(BindingNone),
	)

	ctx := context.Background()

	sess, _ := m.CreateMFASession(ctx, "user1", CreateOptions{Method: "totp"})

	err := m.ExtendSession(ctx, sess.ID, 24*time.Hour)
	if err != nil {
		t.Fatalf("ExtendSession() error = %v", err)
	}

	info, err := m.GetSessionInfo(ctx, sess.ID)
	if err != nil {
		t.Fatalf("GetSessionInfo() error = %v", err)
	}
	if info.ExpiresAt.Before(time.Now().Add(23 * time.Hour)) {
		t.Error("Session should be extended")
	}
}
