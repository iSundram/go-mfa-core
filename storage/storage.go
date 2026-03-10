// Package storage defines the storage interfaces for the MFA library.
package storage

import (
"context"
"time"
)

// TOTPSecret represents a stored TOTP secret.
type TOTPSecret struct {
UserID    string    `json:"user_id"`
Secret    string    `json:"secret"`    // base32-encoded
Algorithm string    `json:"algorithm"` // SHA1, SHA256, SHA512
Digits    int       `json:"digits"`    // 6 or 8
Period    int       `json:"period"`    // seconds
Issuer    string    `json:"issuer"`
Account   string    `json:"account"`
Enabled   bool      `json:"enabled"`
Verified  bool      `json:"verified"` // enrollment completed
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

// WebAuthnCredential represents a stored WebAuthn credential.
type WebAuthnCredential struct {
ID              []byte            `json:"id"`
UserID          string            `json:"user_id"`
PublicKey       []byte            `json:"public_key"`
AttestationType string            `json:"attestation_type"`
SignCount       uint32            `json:"sign_count"`
Transports      []string          `json:"transports,omitempty"`
Discoverable    bool              `json:"discoverable"`
Nickname        string            `json:"nickname"`
Enabled         bool              `json:"enabled"`
Metadata        map[string]string `json:"metadata,omitempty"`
CreatedAt       time.Time         `json:"created_at"`
LastUsed        time.Time         `json:"last_used,omitempty"`
}

// Challenge represents a stored WebAuthn challenge.
type Challenge struct {
ID        string    `json:"id"`
UserID    string    `json:"user_id"`
Challenge []byte    `json:"challenge"`
Type      string    `json:"type"` // "registration" or "authentication"
ExpiresAt time.Time `json:"expires_at"`
CreatedAt time.Time `json:"created_at"`
}

// MFASession represents an MFA session.
type MFASession struct {
ID                string    `json:"id"`
UserID            string    `json:"user_id"`
Method            string    `json:"method"`
CreatedAt         time.Time `json:"created_at"`
ExpiresAt         time.Time `json:"expires_at"`
DeviceFingerprint string    `json:"device_fingerprint,omitempty"`
IPAddress         string    `json:"ip_address,omitempty"`
UserAgent         string    `json:"user_agent,omitempty"`
Elevated          bool      `json:"elevated"`
ElevatedUntil     time.Time `json:"elevated_until,omitempty"`
}

// OTPRecord represents a stored OTP for SMS/Email verification.
type OTPRecord struct {
ID          string    `json:"id"`
UserID      string    `json:"user_id"`
Destination string    `json:"destination"` // phone or email
Code        string    `json:"code"`        // hashed
Purpose     string    `json:"purpose"`
Attempts    int       `json:"attempts"`
MaxAttempts int       `json:"max_attempts"`
Used        bool      `json:"used"`
ExpiresAt   time.Time `json:"expires_at"`
CreatedAt   time.Time `json:"created_at"`
}

// PushChallenge represents a stored push notification challenge.
type PushChallenge struct {
ID          string    `json:"id"`
UserID      string    `json:"user_id"`
Status      string    `json:"status"` // pending, approved, denied, expired
DeviceInfo  string    `json:"device_info,omitempty"`
IPAddress   string    `json:"ip_address,omitempty"`
Reason      string    `json:"reason,omitempty"`
RespondedAt time.Time `json:"responded_at,omitempty"`
ExpiresAt   time.Time `json:"expires_at"`
CreatedAt   time.Time `json:"created_at"`
}

// RecoveryFlow represents a stored account recovery flow.
type RecoveryFlow struct {
ID               string    `json:"id"`
UserID           string    `json:"user_id"`
Status           string    `json:"status"` // pending, in_progress, completed, failed
Reason           string    `json:"reason"`
CompletedMethods []string  `json:"completed_methods,omitempty"`
ExpiresAt        time.Time `json:"expires_at"`
CreatedAt        time.Time `json:"created_at"`
}

// MFAState represents the MFA state for a user.
type MFAState struct {
UserID          string            `json:"user_id"`
State           string            `json:"state"`
Methods         []string          `json:"methods"`
LastStateChange time.Time         `json:"last_state_change"`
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

// WebAuthn Credentials
StoreCredential(ctx context.Context, userID string, cred *WebAuthnCredential) error
GetCredential(ctx context.Context, userID string, credID []byte) (*WebAuthnCredential, error)
GetCredentials(ctx context.Context, userID string) ([]*WebAuthnCredential, error)
UpdateCredential(ctx context.Context, userID string, cred *WebAuthnCredential) error
DeleteCredential(ctx context.Context, userID string, credID []byte) error

// WebAuthn Challenges
StoreChallenge(ctx context.Context, challenge *Challenge) error
GetChallenge(ctx context.Context, challengeID string) (*Challenge, error)
DeleteChallenge(ctx context.Context, challengeID string) error

// Backup Codes
StoreBackupCodes(ctx context.Context, userID string, codes []BackupCode) error
GetBackupCodes(ctx context.Context, userID string) ([]BackupCode, error)
MarkBackupCodeUsed(ctx context.Context, userID string, codeHash string) error
DeleteBackupCodes(ctx context.Context, userID string) error

// OTP (SMS/Email)
StoreOTP(ctx context.Context, otp *OTPRecord) error
GetOTP(ctx context.Context, userID string, destination string, purpose string) (*OTPRecord, error)
IncrementOTPAttempts(ctx context.Context, id string) error
MarkOTPUsed(ctx context.Context, id string) error
DeleteOTP(ctx context.Context, id string) error

// Push Challenges
StorePushChallenge(ctx context.Context, challenge *PushChallenge) error
GetPushChallenge(ctx context.Context, challengeID string) (*PushChallenge, error)
UpdatePushChallengeStatus(ctx context.Context, challengeID string, status string) error

// Recovery
StoreRecoveryFlow(ctx context.Context, flow *RecoveryFlow) error
GetRecoveryFlow(ctx context.Context, flowID string) (*RecoveryFlow, error)
UpdateRecoveryFlow(ctx context.Context, flow *RecoveryFlow) error

// Sessions
StoreSession(ctx context.Context, session *MFASession) error
GetSession(ctx context.Context, sessionID string) (*MFASession, error)
DeleteSession(ctx context.Context, sessionID string) error
GetUserSessions(ctx context.Context, userID string) ([]*MFASession, error)
DeleteUserSessions(ctx context.Context, userID string) error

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
