// Package mfatesting provides mock implementations and test fixtures for the MFA library.
// This file contains mock storage, fixtures, and test helper functions.
package mfatesting

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage"
	"github.com/iSundram/go-mfa-core/storage/memory"
)

// TestFixture contains pre-configured components for testing MFA functionality.
type TestFixture struct {
	Storage *memory.Storage
	Clock   *MockClock
}

// NewTestFixture creates a new test fixture with default configuration.
func NewTestFixture() *TestFixture {
	return &TestFixture{
		Storage: memory.NewStorage(memory.Options{CleanupInterval: time.Hour}),
		Clock:   NewMockClock(time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)),
	}
}

// Cleanup releases resources.
func (f *TestFixture) Cleanup() {
	if f.Storage != nil {
		f.Storage.Close()
	}
}

// SeedTOTPSecret creates a TOTP secret for testing.
func (f *TestFixture) SeedTOTPSecret(t *testing.T, userID string, secret string) {
	t.Helper()
	err := f.Storage.StoreTOTPSecret(context.Background(), userID, &storage.TOTPSecret{
		UserID:    userID,
		Secret:    secret,
		Algorithm: "SHA1",
		Digits:    6,
		Period:    30,
		Issuer:    "TestApp",
		Account:   userID + "@test.com",
		Enabled:   true,
		Verified:  true,
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("SeedTOTPSecret: %v", err)
	}
}

// SeedBackupCodes creates backup codes for testing.
func (f *TestFixture) SeedBackupCodes(t *testing.T, userID string, codeHashes []string) {
	t.Helper()
	codes := make([]storage.BackupCode, len(codeHashes))
	for i, hash := range codeHashes {
		codes[i] = storage.BackupCode{
			Hash:      hash,
			Used:      false,
			CreatedAt: time.Now(),
		}
	}
	err := f.Storage.StoreBackupCodes(context.Background(), userID, codes)
	if err != nil {
		t.Fatalf("SeedBackupCodes: %v", err)
	}
}

// SeedMFAState creates an MFA state for testing.
func (f *TestFixture) SeedMFAState(t *testing.T, userID string, state string, methods []string) {
	t.Helper()
	err := f.Storage.SetMFAState(context.Background(), userID, &storage.MFAState{
		UserID:          userID,
		State:           state,
		Methods:         methods,
		LastStateChange: time.Now(),
	})
	if err != nil {
		t.Fatalf("SeedMFAState: %v", err)
	}
}

// SeedSession creates an MFA session for testing.
func (f *TestFixture) SeedSession(t *testing.T, sessionID string, userID string, method string, duration time.Duration) {
	t.Helper()
	now := time.Now()
	err := f.Storage.StoreSession(context.Background(), &storage.MFASession{
		ID:        sessionID,
		UserID:    userID,
		Method:    method,
		CreatedAt: now,
		ExpiresAt: now.Add(duration),
	})
	if err != nil {
		t.Fatalf("SeedSession: %v", err)
	}
}

// SeedWebAuthnCredential creates a WebAuthn credential for testing.
func (f *TestFixture) SeedWebAuthnCredential(t *testing.T, userID string, credID []byte, nickname string) {
	t.Helper()
	err := f.Storage.StoreCredential(context.Background(), userID, &storage.WebAuthnCredential{
		ID:        credID,
		UserID:    userID,
		PublicKey: []byte("test-public-key"),
		SignCount: 0,
		Nickname:  nickname,
		Enabled:   true,
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("SeedWebAuthnCredential: %v", err)
	}
}

// AssertNoError fails the test if err is not nil.
func AssertNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// AssertError fails the test if err is nil.
func AssertError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

// AssertEqual fails the test if got != want.
func AssertEqual[T comparable](t *testing.T, got, want T, msg string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %v, want %v", msg, got, want)
	}
}

// AssertTrue fails the test if condition is false.
func AssertTrue(t *testing.T, condition bool, msg string) {
	t.Helper()
	if !condition {
		t.Errorf("expected true: %s", msg)
	}
}

// AssertFalse fails the test if condition is true.
func AssertFalse(t *testing.T, condition bool, msg string) {
	t.Helper()
	if condition {
		t.Errorf("expected false: %s", msg)
	}
}
