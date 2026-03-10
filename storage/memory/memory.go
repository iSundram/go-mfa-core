// Package memory provides an in-memory storage backend for the MFA library.
// It is intended primarily for testing and development purposes.
package memory

import (
	"context"
	"fmt"
	"sync"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Storage is an in-memory implementation of the storage.Storage interface.
type Storage struct {
	mu sync.RWMutex

	totpSecrets map[string]*storage.TOTPSecret
	backupCodes map[string][]storage.BackupCode
	usedCodes   map[string]time.Time // key: "userID:code:window"
	mfaStates   map[string]*storage.MFAState
	counters    map[string]*counterEntry
	events      map[string][]*storage.AuditEvent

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
