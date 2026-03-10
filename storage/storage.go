// Package storage defines the storage interfaces for the MFA library.
package storage

import (
	"context"
	"time"
)

// TOTPSecret represents a stored TOTP secret.
type TOTPSecret struct {
	UserID    string    `json:"user_id"`
	Secret    string    `json:"secret"`     // base32-encoded
	Algorithm string    `json:"algorithm"`  // SHA1, SHA256, SHA512
	Digits    int       `json:"digits"`     // 6 or 8
	Period    int       `json:"period"`     // seconds
	Issuer    string    `json:"issuer"`
	Account   string    `json:"account"`
	Enabled   bool      `json:"enabled"`
	Verified  bool      `json:"verified"`   // enrollment completed
	CreatedAt time.Time `json:"created_at"`
	LastUsed  time.Time `json:"last_used,omitempty"`
}

// BackupCode represents a stored backup code.
type BackupCode struct {
	Hash      string    `json:"hash"`
	Used      bool      `json:"used"`
	UsedAt    time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// BackupCodeSet represents a set of backup codes for a user.
type BackupCodeSet struct {
	UserID    string       `json:"user_id"`
	Codes     []BackupCode `json:"codes"`
	CreatedAt time.Time    `json:"created_at"`
}

// MFAState represents the MFA state for a user.
type MFAState struct {
	UserID          string    `json:"user_id"`
	State           string    `json:"state"`
	Methods         []string  `json:"methods"`
	LastStateChange time.Time `json:"last_state_change"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// AuditEvent represents an audit log event.
type AuditEvent struct {
	ID        string            `json:"id"`
	UserID    string            `json:"user_id"`
	Action    string            `json:"action"`
	Method    string            `json:"method"`
	Success   bool              `json:"success"`
	IPAddress string            `json:"ip_address,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// Storage is the main interface that all backends must implement.
type Storage interface {
	// TOTP
	StoreTOTPSecret(ctx context.Context, userID string, secret *TOTPSecret) error
	GetTOTPSecret(ctx context.Context, userID string) (*TOTPSecret, error)
	DeleteTOTPSecret(ctx context.Context, userID string) error

	// Backup Codes
	StoreBackupCodes(ctx context.Context, userID string, codes []BackupCode) error
	GetBackupCodes(ctx context.Context, userID string) ([]BackupCode, error)
	MarkBackupCodeUsed(ctx context.Context, userID string, codeHash string) error
	DeleteBackupCodes(ctx context.Context, userID string) error

	// Replay Protection
	MarkCodeUsed(ctx context.Context, userID string, code string, window int64, expiry time.Duration) error
	IsCodeUsed(ctx context.Context, userID string, code string, window int64) (bool, error)

	// MFA State
	GetMFAState(ctx context.Context, userID string) (*MFAState, error)
	SetMFAState(ctx context.Context, userID string, state *MFAState) error

	// Rate Limiting
	IncrementCounter(ctx context.Context, key string, window time.Duration) (int64, error)
	GetCounter(ctx context.Context, key string) (int64, error)
	ResetCounter(ctx context.Context, key string) error

	// Audit Logging
	LogEvent(ctx context.Context, event *AuditEvent) error
	GetEvents(ctx context.Context, userID string, opts *EventQueryOptions) ([]*AuditEvent, error)

	// Health
	Ping(ctx context.Context) error
	Close() error
}

// EventQueryOptions represents options for querying audit events.
type EventQueryOptions struct {
	Limit  int       `json:"limit"`
	Since  time.Time `json:"since,omitempty"`
	Action string    `json:"action,omitempty"`
}
