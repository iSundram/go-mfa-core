package memory

import (
	"context"
	"testing"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

func newTestStorage() *Storage {
	return NewStorage(Options{CleanupInterval: time.Hour})
}

func TestTOTPSecretCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"

	// Get non-existent
	_, err := s.GetTOTPSecret(ctx, userID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetTOTPSecret should return ErrNotFound, got: %v", err)
	}

	// Store
	secret := &storage.TOTPSecret{
		Secret:    "JBSWY3DPEHPK3PXP",
		Algorithm: "SHA1",
		Digits:    6,
		Period:    30,
		Enabled:   true,
		Verified:  true,
		CreatedAt: time.Now(),
	}
	if err := s.StoreTOTPSecret(ctx, userID, secret); err != nil {
		t.Fatalf("StoreTOTPSecret error: %v", err)
	}

	// Get
	got, err := s.GetTOTPSecret(ctx, userID)
	if err != nil {
		t.Fatalf("GetTOTPSecret error: %v", err)
	}
	if got.Secret != secret.Secret {
		t.Errorf("Secret = %s, want %s", got.Secret, secret.Secret)
	}
	if got.UserID != userID {
		t.Errorf("UserID = %s, want %s", got.UserID, userID)
	}

	// Delete
	if err := s.DeleteTOTPSecret(ctx, userID); err != nil {
		t.Fatalf("DeleteTOTPSecret error: %v", err)
	}
	_, err = s.GetTOTPSecret(ctx, userID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("after delete, GetTOTPSecret should return ErrNotFound, got: %v", err)
	}
}

func TestBackupCodesCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"

	// Get non-existent
	_, err := s.GetBackupCodes(ctx, userID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetBackupCodes should return ErrNotFound, got: %v", err)
	}

	// Store
	codes := []storage.BackupCode{
		{Hash: "hash1", Used: false, CreatedAt: time.Now()},
		{Hash: "hash2", Used: false, CreatedAt: time.Now()},
	}
	if err := s.StoreBackupCodes(ctx, userID, codes); err != nil {
		t.Fatalf("StoreBackupCodes error: %v", err)
	}

	// Get
	got, err := s.GetBackupCodes(ctx, userID)
	if err != nil {
		t.Fatalf("GetBackupCodes error: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("GetBackupCodes length = %d, want 2", len(got))
	}

	// Mark used
	if err := s.MarkBackupCodeUsed(ctx, userID, "hash1"); err != nil {
		t.Fatalf("MarkBackupCodeUsed error: %v", err)
	}

	// Mark same again - should fail
	err = s.MarkBackupCodeUsed(ctx, userID, "hash1")
	if err != mfaerrors.ErrBackupCodeUsed {
		t.Errorf("second MarkBackupCodeUsed should return ErrBackupCodeUsed, got: %v", err)
	}

	// Mark invalid hash
	err = s.MarkBackupCodeUsed(ctx, userID, "nonexistent")
	if err != mfaerrors.ErrInvalidBackupCode {
		t.Errorf("MarkBackupCodeUsed invalid should return ErrInvalidBackupCode, got: %v", err)
	}

	// Delete
	if err := s.DeleteBackupCodes(ctx, userID); err != nil {
		t.Fatalf("DeleteBackupCodes error: %v", err)
	}
	_, err = s.GetBackupCodes(ctx, userID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("after delete, GetBackupCodes should return ErrNotFound, got: %v", err)
	}
}

func TestReplayProtection(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"

	// Not used yet
	used, err := s.IsCodeUsed(ctx, userID, "123456", 100)
	if err != nil {
		t.Fatalf("IsCodeUsed error: %v", err)
	}
	if used {
		t.Error("code should not be used")
	}

	// Mark used
	if err := s.MarkCodeUsed(ctx, userID, "123456", 100, time.Minute); err != nil {
		t.Fatalf("MarkCodeUsed error: %v", err)
	}

	// Now should be used
	used, err = s.IsCodeUsed(ctx, userID, "123456", 100)
	if err != nil {
		t.Fatalf("IsCodeUsed error: %v", err)
	}
	if !used {
		t.Error("code should be used")
	}

	// Mark same code again - should fail
	err = s.MarkCodeUsed(ctx, userID, "123456", 100, time.Minute)
	if err != mfaerrors.ErrTOTPCodeReused {
		t.Errorf("second MarkCodeUsed should return ErrTOTPCodeReused, got: %v", err)
	}

	// Different window should work
	if err := s.MarkCodeUsed(ctx, userID, "123456", 101, time.Minute); err != nil {
		t.Fatalf("MarkCodeUsed different window error: %v", err)
	}
}

func TestRateLimitCounters(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	key := "test:counter"

	// Initial count should be 0
	count, err := s.GetCounter(ctx, key)
	if err != nil {
		t.Fatalf("GetCounter error: %v", err)
	}
	if count != 0 {
		t.Errorf("initial count = %d, want 0", count)
	}

	// Increment
	newCount, err := s.IncrementCounter(ctx, key, time.Minute)
	if err != nil {
		t.Fatalf("IncrementCounter error: %v", err)
	}
	if newCount != 1 {
		t.Errorf("after increment, count = %d, want 1", newCount)
	}

	// Increment again
	newCount, err = s.IncrementCounter(ctx, key, time.Minute)
	if err != nil {
		t.Fatalf("IncrementCounter error: %v", err)
	}
	if newCount != 2 {
		t.Errorf("after second increment, count = %d, want 2", newCount)
	}

	// Get
	count, err = s.GetCounter(ctx, key)
	if err != nil {
		t.Fatalf("GetCounter error: %v", err)
	}
	if count != 2 {
		t.Errorf("GetCounter = %d, want 2", count)
	}

	// Reset
	if err := s.ResetCounter(ctx, key); err != nil {
		t.Fatalf("ResetCounter error: %v", err)
	}
	count, err = s.GetCounter(ctx, key)
	if err != nil {
		t.Fatalf("GetCounter after reset error: %v", err)
	}
	if count != 0 {
		t.Errorf("after reset, count = %d, want 0", count)
	}
}

func TestMFAStateCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"

	// Get non-existent
	_, err := s.GetMFAState(ctx, userID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetMFAState should return ErrNotFound, got: %v", err)
	}

	// Set
	state := &storage.MFAState{
		State:           "enabled",
		Methods:         []string{"totp"},
		LastStateChange: time.Now(),
	}
	if err := s.SetMFAState(ctx, userID, state); err != nil {
		t.Fatalf("SetMFAState error: %v", err)
	}

	// Get
	got, err := s.GetMFAState(ctx, userID)
	if err != nil {
		t.Fatalf("GetMFAState error: %v", err)
	}
	if got.State != "enabled" {
		t.Errorf("State = %s, want enabled", got.State)
	}
	if got.UserID != userID {
		t.Errorf("UserID = %s, want %s", got.UserID, userID)
	}
}

func TestAuditEvents(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"

	// Log event
	event := &storage.AuditEvent{
		ID:     "evt1",
		UserID: userID,
		Action: "totp_verify",
		Method: "totp",
		Success: true,
	}
	if err := s.LogEvent(ctx, event); err != nil {
		t.Fatalf("LogEvent error: %v", err)
	}

	// Get events
	events, err := s.GetEvents(ctx, userID, nil)
	if err != nil {
		t.Fatalf("GetEvents error: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("GetEvents length = %d, want 1", len(events))
	}
	if events[0].Action != "totp_verify" {
		t.Errorf("event Action = %s, want totp_verify", events[0].Action)
	}

	// Get events with filter
	events, err = s.GetEvents(ctx, userID, &storage.EventQueryOptions{
		Action: "nonexistent",
	})
	if err != nil {
		t.Fatalf("GetEvents with filter error: %v", err)
	}
	if len(events) != 0 {
		t.Errorf("GetEvents filtered length = %d, want 0", len(events))
	}
}

func TestPing(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	if err := s.Ping(context.Background()); err != nil {
		t.Errorf("Ping error: %v", err)
	}
}
