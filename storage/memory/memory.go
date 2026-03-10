// Package memory provides an in-memory storage backend for the MFA library.
// It is intended primarily for testing and development purposes.
package memory

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Storage is an in-memory implementation of the storage.Storage interface.
type Storage struct {
	mu sync.RWMutex

	totpSecrets    map[string]*storage.TOTPSecret
	backupCodes    map[string][]storage.BackupCode
	usedCodes      map[string]time.Time // key: "userID:code:window"
	mfaStates      map[string]*storage.MFAState
	counters       map[string]*counterEntry
	events         map[string][]*storage.AuditEvent
	credentials    map[string]*storage.WebAuthnCredential // key: "userID:hex(credID)"
	challenges     map[string]*storage.Challenge
	otpRecords     map[string]*storage.OTPRecord
	pushChallenges map[string]*storage.PushChallenge
	recoveryFlows  map[string]*storage.RecoveryFlow
	sessions       map[string]*storage.MFASession

	cleanupInterval time.Duration
	stopCleanup     chan struct{}
}

type counterEntry struct {
	count     int64
	expiresAt time.Time
}

// Options configures the in-memory storage.
type Options struct {
	CleanupInterval time.Duration
}

// NewStorage creates a new in-memory storage instance.
func NewStorage(opts Options) *Storage {
	if opts.CleanupInterval == 0 {
		opts.CleanupInterval = 5 * time.Minute
	}

	s := &Storage{
		totpSecrets:     make(map[string]*storage.TOTPSecret),
		backupCodes:     make(map[string][]storage.BackupCode),
		usedCodes:       make(map[string]time.Time),
		mfaStates:       make(map[string]*storage.MFAState),
		counters:        make(map[string]*counterEntry),
		events:          make(map[string][]*storage.AuditEvent),
		credentials:     make(map[string]*storage.WebAuthnCredential),
		challenges:      make(map[string]*storage.Challenge),
		otpRecords:      make(map[string]*storage.OTPRecord),
		pushChallenges:  make(map[string]*storage.PushChallenge),
		recoveryFlows:   make(map[string]*storage.RecoveryFlow),
		sessions:        make(map[string]*storage.MFASession),
		cleanupInterval: opts.CleanupInterval,
		stopCleanup:     make(chan struct{}),
	}

	go s.cleanupLoop()
	return s
}

func (s *Storage) cleanupLoop() {
	ticker := time.NewTicker(s.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.cleanup()
		case <-s.stopCleanup:
			return
		}
	}
}

func (s *Storage) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	// Clean up expired used codes
	for key, expiresAt := range s.usedCodes {
		if now.After(expiresAt) {
			delete(s.usedCodes, key)
		}
	}

	// Clean up expired counters
	for key, entry := range s.counters {
		if now.After(entry.expiresAt) {
			delete(s.counters, key)
		}
	}
}

// StoreTOTPSecret stores a TOTP secret for a user.
func (s *Storage) StoreTOTPSecret(_ context.Context, userID string, secret *storage.TOTPSecret) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	secret.UserID = userID
	cp := *secret
	s.totpSecrets[userID] = &cp
	return nil
}

// GetTOTPSecret retrieves the TOTP secret for a user.
func (s *Storage) GetTOTPSecret(_ context.Context, userID string) (*storage.TOTPSecret, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	secret, ok := s.totpSecrets[userID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := *secret
	return &cp, nil
}

// DeleteTOTPSecret deletes the TOTP secret for a user.
func (s *Storage) DeleteTOTPSecret(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.totpSecrets, userID)
	return nil
}

// StoreBackupCodes stores backup codes for a user.
func (s *Storage) StoreBackupCodes(_ context.Context, userID string, codes []storage.BackupCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := make([]storage.BackupCode, len(codes))
	copy(cp, codes)
	s.backupCodes[userID] = cp
	return nil
}

// GetBackupCodes retrieves backup codes for a user.
func (s *Storage) GetBackupCodes(_ context.Context, userID string) ([]storage.BackupCode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	codes, ok := s.backupCodes[userID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := make([]storage.BackupCode, len(codes))
	copy(cp, codes)
	return cp, nil
}

// MarkBackupCodeUsed marks a backup code as used.
func (s *Storage) MarkBackupCodeUsed(_ context.Context, userID string, codeHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	codes, ok := s.backupCodes[userID]
	if !ok {
		return mfaerrors.ErrNotFound
	}

	for i := range codes {
		if codes[i].Hash == codeHash {
			if codes[i].Used {
				return mfaerrors.ErrBackupCodeUsed
			}
			codes[i].Used = true
			codes[i].UsedAt = time.Now()
			return nil
		}
	}
	return mfaerrors.ErrInvalidBackupCode
}

// DeleteBackupCodes deletes all backup codes for a user.
func (s *Storage) DeleteBackupCodes(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.backupCodes, userID)
	return nil
}

// MarkCodeUsed marks a TOTP code as used for replay protection.
func (s *Storage) MarkCodeUsed(_ context.Context, userID string, code string, window int64, expiry time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s:%s:%d", userID, code, window)
	if _, exists := s.usedCodes[key]; exists {
		return mfaerrors.ErrTOTPCodeReused
	}
	s.usedCodes[key] = time.Now().Add(expiry)
	return nil
}

// IsCodeUsed checks if a TOTP code has been used.
func (s *Storage) IsCodeUsed(_ context.Context, userID string, code string, window int64) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s:%s:%d", userID, code, window)
	expiresAt, exists := s.usedCodes[key]
	if !exists {
		return false, nil
	}
	if time.Now().After(expiresAt) {
		return false, nil
	}
	return true, nil
}

// GetMFAState retrieves the MFA state for a user.
func (s *Storage) GetMFAState(_ context.Context, userID string) (*storage.MFAState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	state, ok := s.mfaStates[userID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := *state
	return &cp, nil
}

// SetMFAState sets the MFA state for a user.
func (s *Storage) SetMFAState(_ context.Context, userID string, state *storage.MFAState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	state.UserID = userID
	cp := *state
	s.mfaStates[userID] = &cp
	return nil
}

// IncrementCounter increments a rate limiting counter.
func (s *Storage) IncrementCounter(_ context.Context, key string, window time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	entry, ok := s.counters[key]
	if !ok || now.After(entry.expiresAt) {
		s.counters[key] = &counterEntry{
			count:     1,
			expiresAt: now.Add(window),
		}
		return 1, nil
	}
	entry.count++
	return entry.count, nil
}

// GetCounter retrieves the current value of a rate limiting counter.
func (s *Storage) GetCounter(_ context.Context, key string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.counters[key]
	if !ok || time.Now().After(entry.expiresAt) {
		return 0, nil
	}
	return entry.count, nil
}

// ResetCounter resets a rate limiting counter.
func (s *Storage) ResetCounter(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.counters, key)
	return nil
}

// LogEvent logs an audit event.
func (s *Storage) LogEvent(_ context.Context, event *storage.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now()
	}
	s.events[event.UserID] = append(s.events[event.UserID], event)
	return nil
}

// GetEvents retrieves audit events for a user.
func (s *Storage) GetEvents(_ context.Context, userID string, opts *storage.EventQueryOptions) ([]*storage.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	events, ok := s.events[userID]
	if !ok {
		return nil, nil
	}

	var result []*storage.AuditEvent
	for _, e := range events {
		if opts != nil {
			if !opts.Since.IsZero() && e.CreatedAt.Before(opts.Since) {
				continue
			}
			if opts.Action != "" && e.Action != opts.Action {
				continue
			}
		}
		result = append(result, e)
	}

	if opts != nil && opts.Limit > 0 && len(result) > opts.Limit {
		result = result[len(result)-opts.Limit:]
	}

	return result, nil
}

// Ping checks if the storage is available.
func (s *Storage) Ping(_ context.Context) error {
	return nil
}

// Close stops the cleanup goroutine and releases resources.
func (s *Storage) Close() error {
	close(s.stopCleanup)
	return nil
}

// credentialKey returns the map key for a WebAuthn credential.
func credentialKey(userID string, credID []byte) string {
	return userID + ":" + hex.EncodeToString(credID)
}

// copyCredential returns a deep copy of a WebAuthnCredential.
func copyCredential(c *storage.WebAuthnCredential) *storage.WebAuthnCredential {
	cp := *c
	cp.ID = make([]byte, len(c.ID))
	copy(cp.ID, c.ID)
	cp.PublicKey = make([]byte, len(c.PublicKey))
	copy(cp.PublicKey, c.PublicKey)
	if c.Transports != nil {
		cp.Transports = make([]string, len(c.Transports))
		copy(cp.Transports, c.Transports)
	}
	if c.Metadata != nil {
		cp.Metadata = make(map[string]string, len(c.Metadata))
		for k, v := range c.Metadata {
			cp.Metadata[k] = v
		}
	}
	return &cp
}

// StoreCredential stores a WebAuthn credential for a user.
func (s *Storage) StoreCredential(_ context.Context, userID string, cred *storage.WebAuthnCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cred.UserID = userID
	cp := copyCredential(cred)
	s.credentials[credentialKey(userID, cred.ID)] = cp
	return nil
}

// GetCredential retrieves a specific WebAuthn credential by user and credential ID.
func (s *Storage) GetCredential(_ context.Context, userID string, credID []byte) (*storage.WebAuthnCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cred, ok := s.credentials[credentialKey(userID, credID)]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	return copyCredential(cred), nil
}

// GetCredentials retrieves all WebAuthn credentials for a user.
func (s *Storage) GetCredentials(_ context.Context, userID string) ([]*storage.WebAuthnCredential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []*storage.WebAuthnCredential
	for _, cred := range s.credentials {
		if cred.UserID == userID {
			result = append(result, copyCredential(cred))
		}
	}
	return result, nil
}

// UpdateCredential updates an existing WebAuthn credential.
func (s *Storage) UpdateCredential(_ context.Context, userID string, cred *storage.WebAuthnCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := credentialKey(userID, cred.ID)
	if _, ok := s.credentials[key]; !ok {
		return mfaerrors.ErrNotFound
	}
	cred.UserID = userID
	s.credentials[key] = copyCredential(cred)
	return nil
}

// DeleteCredential deletes a WebAuthn credential.
func (s *Storage) DeleteCredential(_ context.Context, userID string, credID []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := credentialKey(userID, credID)
	if _, ok := s.credentials[key]; !ok {
		return mfaerrors.ErrNotFound
	}
	delete(s.credentials, key)
	return nil
}

// StoreChallenge stores a WebAuthn challenge.
func (s *Storage) StoreChallenge(_ context.Context, challenge *storage.Challenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := *challenge
	cp.Challenge = make([]byte, len(challenge.Challenge))
	copy(cp.Challenge, challenge.Challenge)
	s.challenges[challenge.ID] = &cp
	return nil
}

// GetChallenge retrieves a WebAuthn challenge by ID.
func (s *Storage) GetChallenge(_ context.Context, challengeID string) (*storage.Challenge, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ch, ok := s.challenges[challengeID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := *ch
	cp.Challenge = make([]byte, len(ch.Challenge))
	copy(cp.Challenge, ch.Challenge)
	return &cp, nil
}

// DeleteChallenge deletes a WebAuthn challenge by ID.
func (s *Storage) DeleteChallenge(_ context.Context, challengeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.challenges, challengeID)
	return nil
}

// StoreOTP stores an OTP record.
func (s *Storage) StoreOTP(_ context.Context, otp *storage.OTPRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := *otp
	s.otpRecords[otp.ID] = &cp
	return nil
}

// GetOTP retrieves an OTP record by user, destination, and purpose.
func (s *Storage) GetOTP(_ context.Context, userID string, destination string, purpose string) (*storage.OTPRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, otp := range s.otpRecords {
		if otp.UserID == userID && otp.Destination == destination && otp.Purpose == purpose {
			cp := *otp
			return &cp, nil
		}
	}
	return nil, mfaerrors.ErrNotFound
}

// IncrementOTPAttempts increments the attempt counter for an OTP record.
func (s *Storage) IncrementOTPAttempts(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	otp, ok := s.otpRecords[id]
	if !ok {
		return mfaerrors.ErrNotFound
	}
	otp.Attempts++
	return nil
}

// MarkOTPUsed marks an OTP record as used.
func (s *Storage) MarkOTPUsed(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	otp, ok := s.otpRecords[id]
	if !ok {
		return mfaerrors.ErrNotFound
	}
	otp.Used = true
	return nil
}

// DeleteOTP deletes an OTP record by ID.
func (s *Storage) DeleteOTP(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.otpRecords, id)
	return nil
}

// StorePushChallenge stores a push notification challenge.
func (s *Storage) StorePushChallenge(_ context.Context, challenge *storage.PushChallenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := *challenge
	s.pushChallenges[challenge.ID] = &cp
	return nil
}

// GetPushChallenge retrieves a push challenge by ID.
func (s *Storage) GetPushChallenge(_ context.Context, challengeID string) (*storage.PushChallenge, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ch, ok := s.pushChallenges[challengeID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := *ch
	return &cp, nil
}

// UpdatePushChallengeStatus updates the status of a push challenge.
func (s *Storage) UpdatePushChallengeStatus(_ context.Context, challengeID string, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ch, ok := s.pushChallenges[challengeID]
	if !ok {
		return mfaerrors.ErrNotFound
	}
	ch.Status = status
	ch.RespondedAt = time.Now()
	return nil
}

// StoreRecoveryFlow stores a recovery flow.
func (s *Storage) StoreRecoveryFlow(_ context.Context, flow *storage.RecoveryFlow) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := *flow
	if flow.CompletedMethods != nil {
		cp.CompletedMethods = make([]string, len(flow.CompletedMethods))
		copy(cp.CompletedMethods, flow.CompletedMethods)
	}
	s.recoveryFlows[flow.ID] = &cp
	return nil
}

// GetRecoveryFlow retrieves a recovery flow by ID.
func (s *Storage) GetRecoveryFlow(_ context.Context, flowID string) (*storage.RecoveryFlow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	flow, ok := s.recoveryFlows[flowID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := *flow
	if flow.CompletedMethods != nil {
		cp.CompletedMethods = make([]string, len(flow.CompletedMethods))
		copy(cp.CompletedMethods, flow.CompletedMethods)
	}
	return &cp, nil
}

// UpdateRecoveryFlow updates an existing recovery flow.
func (s *Storage) UpdateRecoveryFlow(_ context.Context, flow *storage.RecoveryFlow) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.recoveryFlows[flow.ID]; !ok {
		return mfaerrors.ErrNotFound
	}
	cp := *flow
	if flow.CompletedMethods != nil {
		cp.CompletedMethods = make([]string, len(flow.CompletedMethods))
		copy(cp.CompletedMethods, flow.CompletedMethods)
	}
	s.recoveryFlows[flow.ID] = &cp
	return nil
}

// StoreSession stores an MFA session.
func (s *Storage) StoreSession(_ context.Context, session *storage.MFASession) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp := *session
	s.sessions[session.ID] = &cp
	return nil
}

// GetSession retrieves an MFA session by ID.
func (s *Storage) GetSession(_ context.Context, sessionID string) (*storage.MFASession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, mfaerrors.ErrNotFound
	}
	cp := *sess
	return &cp, nil
}

// DeleteSession deletes an MFA session by ID.
func (s *Storage) DeleteSession(_ context.Context, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.sessions, sessionID)
	return nil
}

// GetUserSessions retrieves all MFA sessions for a user.
func (s *Storage) GetUserSessions(_ context.Context, userID string) ([]*storage.MFASession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []*storage.MFASession
	for _, sess := range s.sessions {
		if sess.UserID == userID {
			cp := *sess
			result = append(result, &cp)
		}
	}
	return result, nil
}

// DeleteUserSessions deletes all MFA sessions for a user.
func (s *Storage) DeleteUserSessions(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, id)
		}
	}
	return nil
}

// Ensure Storage implements the storage.Storage interface.
var _ storage.Storage = (*Storage)(nil)
