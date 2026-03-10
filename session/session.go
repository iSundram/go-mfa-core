// Package session provides MFA session management including session creation,
// validation, device remembering, and step-up authentication.
package session

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// BindingMode represents the session binding strictness.
type BindingMode string

const (
	BindingNone   BindingMode = "none"
	BindingLoose  BindingMode = "loose"
	BindingStrict BindingMode = "strict"
)

// IPValidation represents the IP validation mode.
type IPValidation string

const (
	IPValidationNone   IPValidation = "none"
	IPValidationExact  IPValidation = "exact"
	IPValidationSubnet IPValidation = "subnet"
)

// Manager handles MFA session lifecycle management.
type Manager struct {
	storage            storage.Storage
	mfaTimeout         time.Duration
	rememberDuration   time.Duration
	binding            BindingMode
	ipValidation       IPValidation
	stepUpTimeout      time.Duration
	maxConcurrent      int
	logger             *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithMFATimeout sets the MFA timeout duration.
func WithMFATimeout(d time.Duration) Option {
	return func(m *Manager) { m.mfaTimeout = d }
}

// WithMFARememberDuration sets the remember device duration.
func WithMFARememberDuration(d time.Duration) Option {
	return func(m *Manager) { m.rememberDuration = d }
}

// WithSessionBinding sets the session binding mode.
func WithSessionBinding(mode BindingMode) Option {
	return func(m *Manager) { m.binding = mode }
}

// WithIPValidation sets the IP validation mode.
func WithIPValidation(mode IPValidation) Option {
	return func(m *Manager) { m.ipValidation = mode }
}

// WithStepUpTimeout sets the step-up authentication timeout.
func WithStepUpTimeout(d time.Duration) Option {
	return func(m *Manager) { m.stepUpTimeout = d }
}

// WithMaxConcurrentSessions sets the max concurrent sessions.
func WithMaxConcurrentSessions(n int) Option {
	return func(m *Manager) { m.maxConcurrent = n }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new session manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		mfaTimeout:       15 * time.Minute,
		rememberDuration: 30 * 24 * time.Hour,
		binding:          BindingStrict,
		ipValidation:     IPValidationSubnet,
		stepUpTimeout:    5 * time.Minute,
		maxConcurrent:    5,
		logger:           slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// CreateOptions configures session creation.
type CreateOptions struct {
	Method            string `json:"method"`
	DeviceFingerprint string `json:"device_fingerprint,omitempty"`
	IPAddress         string `json:"ip_address,omitempty"`
	UserAgent         string `json:"user_agent,omitempty"`
	RememberDevice    bool   `json:"remember_device"`
}

// Session represents an MFA session with full details.
type Session struct {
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

// CreateMFASession creates a new MFA session after successful verification.
func (m *Manager) CreateMFASession(ctx context.Context, userID string, opts CreateOptions) (*Session, error) {
	sessionID, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, fmt.Errorf("generating session ID: %w", err)
	}

	now := time.Now()
	duration := m.rememberDuration
	if !opts.RememberDevice {
		duration = m.mfaTimeout
	}

	sess := &storage.MFASession{
		ID:                sessionID,
		UserID:            userID,
		Method:            opts.Method,
		CreatedAt:         now,
		ExpiresAt:         now.Add(duration),
		DeviceFingerprint: opts.DeviceFingerprint,
		IPAddress:         opts.IPAddress,
		UserAgent:         opts.UserAgent,
	}

	if err := m.storage.StoreSession(ctx, sess); err != nil {
		return nil, fmt.Errorf("storing session: %w", err)
	}

	m.logger.Info("MFA session created",
		"user_id", userID,
		"session_id", sessionID,
		"method", opts.Method,
	)

	return &Session{
		ID:                sessionID,
		UserID:            userID,
		Method:            opts.Method,
		CreatedAt:         now,
		ExpiresAt:         sess.ExpiresAt,
		DeviceFingerprint: opts.DeviceFingerprint,
		IPAddress:         opts.IPAddress,
		UserAgent:         opts.UserAgent,
	}, nil
}

// ValidateOptions configures session validation.
type ValidateOptions struct {
	IPAddress    string `json:"ip_address,omitempty"`
	UserAgent    string `json:"user_agent,omitempty"`
	StrictIP     bool   `json:"strict_ip"`
	StrictDevice bool   `json:"strict_device"`
}

// ValidateSession validates an MFA session.
func (m *Manager) ValidateSession(ctx context.Context, sessionID string, opts ValidateOptions) (bool, error) {
	sess, err := m.storage.GetSession(ctx, sessionID)
	if err != nil {
		return false, mfaerrors.ErrSessionNotFound
	}

	if time.Now().After(sess.ExpiresAt) {
		_ = m.storage.DeleteSession(ctx, sessionID)
		return false, mfaerrors.ErrSessionExpired
	}

	if m.binding == BindingStrict || opts.StrictIP {
		if opts.IPAddress != "" && sess.IPAddress != "" && opts.IPAddress != sess.IPAddress {
			m.logger.Warn("IP mismatch in session validation",
				"session_id", sessionID,
				"expected_ip", sess.IPAddress,
				"actual_ip", opts.IPAddress,
			)
			return false, mfaerrors.ErrIPMismatch
		}
	}

	if m.binding == BindingStrict || opts.StrictDevice {
		if opts.UserAgent != "" && sess.UserAgent != "" && opts.UserAgent != sess.UserAgent {
			m.logger.Warn("device mismatch in session validation",
				"session_id", sessionID,
			)
			return false, mfaerrors.ErrDeviceMismatch
		}
	}

	return true, nil
}

// StepUpOptions configures step-up authentication.
type StepUpOptions struct {
	Reason          string   `json:"reason"`
	RequiredMethods []string `json:"required_methods,omitempty"`
	Timeout         time.Duration `json:"timeout,omitempty"`
}

// StepUpResult contains the result of a step-up check.
type StepUpResult struct {
	Required       bool     `json:"required"`
	AllowedMethods []string `json:"allowed_methods,omitempty"`
}

// RequireStepUp checks if step-up authentication is needed.
func (m *Manager) RequireStepUp(ctx context.Context, sessionID string, opts StepUpOptions) (*StepUpResult, error) {
	sess, err := m.storage.GetSession(ctx, sessionID)
	if err != nil {
		return nil, mfaerrors.ErrSessionNotFound
	}

	if time.Now().After(sess.ExpiresAt) {
		return nil, mfaerrors.ErrSessionExpired
	}

	// If already elevated and not expired, no step-up needed
	if sess.Elevated && !sess.ElevatedUntil.IsZero() && time.Now().Before(sess.ElevatedUntil) {
		return &StepUpResult{Required: false}, nil
	}

	return &StepUpResult{
		Required:       true,
		AllowedMethods: opts.RequiredMethods,
	}, nil
}

// CompleteStepUp marks the session as elevated after step-up verification.
func (m *Manager) CompleteStepUp(ctx context.Context, sessionID string) error {
	sess, err := m.storage.GetSession(ctx, sessionID)
	if err != nil {
		return mfaerrors.ErrSessionNotFound
	}

	timeout := m.stepUpTimeout

	sess.Elevated = true
	sess.ElevatedUntil = time.Now().Add(timeout)

	// Re-store the updated session
	if err := m.storage.StoreSession(ctx, sess); err != nil {
		return fmt.Errorf("updating session: %w", err)
	}

	m.logger.Info("step-up authentication completed",
		"session_id", sessionID,
		"elevated_until", sess.ElevatedUntil,
	)

	return nil
}

// IsElevated checks if a session is currently elevated.
func (m *Manager) IsElevated(ctx context.Context, sessionID string) (bool, time.Time, error) {
	sess, err := m.storage.GetSession(ctx, sessionID)
	if err != nil {
		return false, time.Time{}, mfaerrors.ErrSessionNotFound
	}

	if !sess.Elevated || sess.ElevatedUntil.IsZero() || time.Now().After(sess.ElevatedUntil) {
		return false, time.Time{}, nil
	}

	return true, sess.ElevatedUntil, nil
}

// ExtendSession extends the expiry of a session.
func (m *Manager) ExtendSession(ctx context.Context, sessionID string, duration time.Duration) error {
	sess, err := m.storage.GetSession(ctx, sessionID)
	if err != nil {
		return mfaerrors.ErrSessionNotFound
	}

	sess.ExpiresAt = time.Now().Add(duration)
	return m.storage.StoreSession(ctx, sess)
}

// InvalidateOptions configures session invalidation.
type InvalidateOptions struct {
	Reason        string `json:"reason"`
	ExceptCurrent bool   `json:"except_current,omitempty"`
	CurrentID     string `json:"current_id,omitempty"`
}

// InvalidateSession invalidates a specific session.
func (m *Manager) InvalidateSession(ctx context.Context, sessionID string, opts InvalidateOptions) error {
	m.logger.Info("session invalidated",
		"session_id", sessionID,
		"reason", opts.Reason,
	)
	return m.storage.DeleteSession(ctx, sessionID)
}

// InvalidateAllSessions invalidates all sessions for a user.
func (m *Manager) InvalidateAllSessions(ctx context.Context, userID string, opts InvalidateOptions) error {
	if opts.ExceptCurrent && opts.CurrentID != "" {
		sessions, err := m.storage.GetUserSessions(ctx, userID)
		if err != nil {
			return err
		}
		for _, s := range sessions {
			if s.ID != opts.CurrentID {
				_ = m.storage.DeleteSession(ctx, s.ID)
			}
		}
		return nil
	}

	m.logger.Info("all sessions invalidated",
		"user_id", userID,
		"reason", opts.Reason,
	)
	return m.storage.DeleteUserSessions(ctx, userID)
}

// GetSessionInfo returns information about a session.
func (m *Manager) GetSessionInfo(ctx context.Context, sessionID string) (*Session, error) {
	sess, err := m.storage.GetSession(ctx, sessionID)
	if err != nil {
		return nil, mfaerrors.ErrSessionNotFound
	}

	return &Session{
		ID:                sess.ID,
		UserID:            sess.UserID,
		Method:            sess.Method,
		CreatedAt:         sess.CreatedAt,
		ExpiresAt:         sess.ExpiresAt,
		DeviceFingerprint: sess.DeviceFingerprint,
		IPAddress:         sess.IPAddress,
		UserAgent:         sess.UserAgent,
		Elevated:          sess.Elevated,
		ElevatedUntil:     sess.ElevatedUntil,
	}, nil
}
