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

func TestWebAuthnCredentialsCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"
	credID := []byte{0x01, 0x02, 0x03}

	// Get non-existent
	_, err := s.GetCredential(ctx, userID, credID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetCredential should return ErrNotFound, got: %v", err)
	}

	// GetCredentials for user with none
	creds, err := s.GetCredentials(ctx, userID)
	if err != nil {
		t.Fatalf("GetCredentials error: %v", err)
	}
	if len(creds) != 0 {
		t.Errorf("GetCredentials length = %d, want 0", len(creds))
	}

	// Store
	cred := &storage.WebAuthnCredential{
		ID:              credID,
		PublicKey:       []byte{0xAA, 0xBB},
		AttestationType: "none",
		SignCount:       0,
		Transports:      []string{"usb"},
		Discoverable:    true,
		Nickname:        "my-key",
		Enabled:         true,
		Metadata:        map[string]string{"vendor": "test"},
		CreatedAt:       time.Now(),
	}
	if err := s.StoreCredential(ctx, userID, cred); err != nil {
		t.Fatalf("StoreCredential error: %v", err)
	}

	// Get
	got, err := s.GetCredential(ctx, userID, credID)
	if err != nil {
		t.Fatalf("GetCredential error: %v", err)
	}
	if got.Nickname != "my-key" {
		t.Errorf("Nickname = %s, want my-key", got.Nickname)
	}
	if got.UserID != userID {
		t.Errorf("UserID = %s, want %s", got.UserID, userID)
	}

	// GetCredentials
	creds, err = s.GetCredentials(ctx, userID)
	if err != nil {
		t.Fatalf("GetCredentials error: %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("GetCredentials length = %d, want 1", len(creds))
	}

	// Update
	got.SignCount = 5
	got.Nickname = "updated-key"
	if err := s.UpdateCredential(ctx, userID, got); err != nil {
		t.Fatalf("UpdateCredential error: %v", err)
	}
	updated, err := s.GetCredential(ctx, userID, credID)
	if err != nil {
		t.Fatalf("GetCredential after update error: %v", err)
	}
	if updated.SignCount != 5 {
		t.Errorf("SignCount = %d, want 5", updated.SignCount)
	}
	if updated.Nickname != "updated-key" {
		t.Errorf("Nickname = %s, want updated-key", updated.Nickname)
	}

	// Update non-existent
	nonExist := &storage.WebAuthnCredential{ID: []byte{0xFF}}
	if err := s.UpdateCredential(ctx, userID, nonExist); err != mfaerrors.ErrNotFound {
		t.Errorf("UpdateCredential non-existent should return ErrNotFound, got: %v", err)
	}

	// Delete
	if err := s.DeleteCredential(ctx, userID, credID); err != nil {
		t.Fatalf("DeleteCredential error: %v", err)
	}
	_, err = s.GetCredential(ctx, userID, credID)
	if err != mfaerrors.ErrNotFound {
		t.Errorf("after delete, GetCredential should return ErrNotFound, got: %v", err)
	}

	// Delete non-existent
	if err := s.DeleteCredential(ctx, userID, credID); err != mfaerrors.ErrNotFound {
		t.Errorf("DeleteCredential non-existent should return ErrNotFound, got: %v", err)
	}
}

func TestWebAuthnChallengesCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()

	// Get non-existent
	_, err := s.GetChallenge(ctx, "ch1")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetChallenge should return ErrNotFound, got: %v", err)
	}

	// Store
	ch := &storage.Challenge{
		ID:        "ch1",
		UserID:    "user1",
		Challenge: []byte{0x01, 0x02, 0x03},
		Type:      "registration",
		ExpiresAt: time.Now().Add(5 * time.Minute),
		CreatedAt: time.Now(),
	}
	if err := s.StoreChallenge(ctx, ch); err != nil {
		t.Fatalf("StoreChallenge error: %v", err)
	}

	// Get
	got, err := s.GetChallenge(ctx, "ch1")
	if err != nil {
		t.Fatalf("GetChallenge error: %v", err)
	}
	if got.Type != "registration" {
		t.Errorf("Type = %s, want registration", got.Type)
	}
	if got.UserID != "user1" {
		t.Errorf("UserID = %s, want user1", got.UserID)
	}

	// Delete
	if err := s.DeleteChallenge(ctx, "ch1"); err != nil {
		t.Fatalf("DeleteChallenge error: %v", err)
	}
	_, err = s.GetChallenge(ctx, "ch1")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("after delete, GetChallenge should return ErrNotFound, got: %v", err)
	}
}

func TestOTPCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()

	// Get non-existent
	_, err := s.GetOTP(ctx, "user1", "phone", "login")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetOTP should return ErrNotFound, got: %v", err)
	}

	// Store
	otp := &storage.OTPRecord{
		ID:          "otp1",
		UserID:      "user1",
		Destination: "+1234567890",
		Code:        "hashed-code",
		Purpose:     "login",
		Attempts:    0,
		MaxAttempts: 3,
		Used:        false,
		ExpiresAt:   time.Now().Add(5 * time.Minute),
		CreatedAt:   time.Now(),
	}
	if err := s.StoreOTP(ctx, otp); err != nil {
		t.Fatalf("StoreOTP error: %v", err)
	}

	// Get
	got, err := s.GetOTP(ctx, "user1", "+1234567890", "login")
	if err != nil {
		t.Fatalf("GetOTP error: %v", err)
	}
	if got.ID != "otp1" {
		t.Errorf("ID = %s, want otp1", got.ID)
	}
	if got.Attempts != 0 {
		t.Errorf("Attempts = %d, want 0", got.Attempts)
	}

	// Increment attempts
	if err := s.IncrementOTPAttempts(ctx, "otp1"); err != nil {
		t.Fatalf("IncrementOTPAttempts error: %v", err)
	}
	got, _ = s.GetOTP(ctx, "user1", "+1234567890", "login")
	if got.Attempts != 1 {
		t.Errorf("Attempts after increment = %d, want 1", got.Attempts)
	}

	// Increment non-existent
	if err := s.IncrementOTPAttempts(ctx, "nonexistent"); err != mfaerrors.ErrNotFound {
		t.Errorf("IncrementOTPAttempts non-existent should return ErrNotFound, got: %v", err)
	}

	// Mark used
	if err := s.MarkOTPUsed(ctx, "otp1"); err != nil {
		t.Fatalf("MarkOTPUsed error: %v", err)
	}
	got, _ = s.GetOTP(ctx, "user1", "+1234567890", "login")
	if !got.Used {
		t.Error("OTP should be marked as used")
	}

	// Mark non-existent used
	if err := s.MarkOTPUsed(ctx, "nonexistent"); err != mfaerrors.ErrNotFound {
		t.Errorf("MarkOTPUsed non-existent should return ErrNotFound, got: %v", err)
	}

	// Delete
	if err := s.DeleteOTP(ctx, "otp1"); err != nil {
		t.Fatalf("DeleteOTP error: %v", err)
	}
	_, err = s.GetOTP(ctx, "user1", "+1234567890", "login")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("after delete, GetOTP should return ErrNotFound, got: %v", err)
	}
}

func TestPushChallengeCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()

	// Get non-existent
	_, err := s.GetPushChallenge(ctx, "push1")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetPushChallenge should return ErrNotFound, got: %v", err)
	}

	// Store
	ch := &storage.PushChallenge{
		ID:        "push1",
		UserID:    "user1",
		Status:    "pending",
		ExpiresAt: time.Now().Add(5 * time.Minute),
		CreatedAt: time.Now(),
	}
	if err := s.StorePushChallenge(ctx, ch); err != nil {
		t.Fatalf("StorePushChallenge error: %v", err)
	}

	// Get
	got, err := s.GetPushChallenge(ctx, "push1")
	if err != nil {
		t.Fatalf("GetPushChallenge error: %v", err)
	}
	if got.Status != "pending" {
		t.Errorf("Status = %s, want pending", got.Status)
	}

	// Update status
	if err := s.UpdatePushChallengeStatus(ctx, "push1", "approved"); err != nil {
		t.Fatalf("UpdatePushChallengeStatus error: %v", err)
	}
	got, _ = s.GetPushChallenge(ctx, "push1")
	if got.Status != "approved" {
		t.Errorf("Status after update = %s, want approved", got.Status)
	}
	if got.RespondedAt.IsZero() {
		t.Error("RespondedAt should be set after status update")
	}

	// Update non-existent
	if err := s.UpdatePushChallengeStatus(ctx, "nonexistent", "denied"); err != mfaerrors.ErrNotFound {
		t.Errorf("UpdatePushChallengeStatus non-existent should return ErrNotFound, got: %v", err)
	}
}

func TestRecoveryFlowCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()

	// Get non-existent
	_, err := s.GetRecoveryFlow(ctx, "flow1")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetRecoveryFlow should return ErrNotFound, got: %v", err)
	}

	// Store
	flow := &storage.RecoveryFlow{
		ID:               "flow1",
		UserID:           "user1",
		Status:           "pending",
		Reason:           "lost device",
		CompletedMethods: []string{"email"},
		ExpiresAt:        time.Now().Add(time.Hour),
		CreatedAt:        time.Now(),
	}
	if err := s.StoreRecoveryFlow(ctx, flow); err != nil {
		t.Fatalf("StoreRecoveryFlow error: %v", err)
	}

	// Get
	got, err := s.GetRecoveryFlow(ctx, "flow1")
	if err != nil {
		t.Fatalf("GetRecoveryFlow error: %v", err)
	}
	if got.Status != "pending" {
		t.Errorf("Status = %s, want pending", got.Status)
	}
	if len(got.CompletedMethods) != 1 || got.CompletedMethods[0] != "email" {
		t.Errorf("CompletedMethods = %v, want [email]", got.CompletedMethods)
	}

	// Update
	got.Status = "completed"
	got.CompletedMethods = append(got.CompletedMethods, "sms")
	if err := s.UpdateRecoveryFlow(ctx, got); err != nil {
		t.Fatalf("UpdateRecoveryFlow error: %v", err)
	}
	updated, err := s.GetRecoveryFlow(ctx, "flow1")
	if err != nil {
		t.Fatalf("GetRecoveryFlow after update error: %v", err)
	}
	if updated.Status != "completed" {
		t.Errorf("Status after update = %s, want completed", updated.Status)
	}
	if len(updated.CompletedMethods) != 2 {
		t.Errorf("CompletedMethods length = %d, want 2", len(updated.CompletedMethods))
	}

	// Update non-existent
	nonExist := &storage.RecoveryFlow{ID: "nonexistent", Status: "pending"}
	if err := s.UpdateRecoveryFlow(ctx, nonExist); err != mfaerrors.ErrNotFound {
		t.Errorf("UpdateRecoveryFlow non-existent should return ErrNotFound, got: %v", err)
	}
}

func TestSessionCRUD(t *testing.T) {
	s := newTestStorage()
	defer s.Close()

	ctx := context.Background()
	userID := "user1"

	// Get non-existent
	_, err := s.GetSession(ctx, "sess1")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("GetSession should return ErrNotFound, got: %v", err)
	}

	// GetUserSessions with none
	sessions, err := s.GetUserSessions(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserSessions error: %v", err)
	}
	if len(sessions) != 0 {
		t.Errorf("GetUserSessions length = %d, want 0", len(sessions))
	}

	// Store
	sess1 := &storage.MFASession{
		ID:        "sess1",
		UserID:    userID,
		Method:    "totp",
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	sess2 := &storage.MFASession{
		ID:        "sess2",
		UserID:    userID,
		Method:    "webauthn",
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := s.StoreSession(ctx, sess1); err != nil {
		t.Fatalf("StoreSession error: %v", err)
	}
	if err := s.StoreSession(ctx, sess2); err != nil {
		t.Fatalf("StoreSession error: %v", err)
	}

	// Get
	got, err := s.GetSession(ctx, "sess1")
	if err != nil {
		t.Fatalf("GetSession error: %v", err)
	}
	if got.Method != "totp" {
		t.Errorf("Method = %s, want totp", got.Method)
	}
	if got.UserID != userID {
		t.Errorf("UserID = %s, want %s", got.UserID, userID)
	}

	// GetUserSessions
	sessions, err = s.GetUserSessions(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserSessions error: %v", err)
	}
	if len(sessions) != 2 {
		t.Errorf("GetUserSessions length = %d, want 2", len(sessions))
	}

	// Delete one session
	if err := s.DeleteSession(ctx, "sess1"); err != nil {
		t.Fatalf("DeleteSession error: %v", err)
	}
	_, err = s.GetSession(ctx, "sess1")
	if err != mfaerrors.ErrNotFound {
		t.Errorf("after delete, GetSession should return ErrNotFound, got: %v", err)
	}

	// Other session still exists
	sessions, err = s.GetUserSessions(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserSessions error: %v", err)
	}
	if len(sessions) != 1 {
		t.Errorf("GetUserSessions after single delete length = %d, want 1", len(sessions))
	}

	// Store another for user and delete all
	if err := s.StoreSession(ctx, sess1); err != nil {
		t.Fatalf("StoreSession error: %v", err)
	}
	if err := s.DeleteUserSessions(ctx, userID); err != nil {
		t.Fatalf("DeleteUserSessions error: %v", err)
	}
	sessions, err = s.GetUserSessions(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserSessions error: %v", err)
	}
	if len(sessions) != 0 {
		t.Errorf("after DeleteUserSessions, length = %d, want 0", len(sessions))
	}
}
