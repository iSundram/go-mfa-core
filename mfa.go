// Package mfa provides a unified MFA orchestration manager that ties together
// TOTP, backup codes, rate limiting, and storage into a single, cohesive API.
package mfa

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/iSundram/go-mfa-core/backup"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/ratelimit"
	"github.com/iSundram/go-mfa-core/storage"
	"github.com/iSundram/go-mfa-core/totp"
)

// Method represents an MFA method.
type Method string

// Supported MFA methods.
const (
	MethodTOTP       Method = "totp"
	MethodBackupCode Method = "backup_code"
)

// Manager is the unified MFA orchestrator.
type Manager struct {
	storage        storage.Storage
	totpManager    *totp.Manager
	backupManager  *backup.Manager
	rateLimiter    *ratelimit.Limiter
	defaultMethod  Method
	allowedMethods []Method
	requireBackup  bool
	maxMethods     int
	logger         *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithTOTP sets the TOTP manager.
func WithTOTP(t *totp.Manager) Option {
	return func(m *Manager) { m.totpManager = t }
}

// WithBackupCodes sets the backup code manager.
func WithBackupCodes(b *backup.Manager) Option {
	return func(m *Manager) { m.backupManager = b }
}

// WithRateLimiter sets the rate limiter.
func WithRateLimiter(r *ratelimit.Limiter) Option {
	return func(m *Manager) { m.rateLimiter = r }
}

// WithDefaultMethod sets the default MFA method.
func WithDefaultMethod(method Method) Option {
	return func(m *Manager) { m.defaultMethod = method }
}

// WithAllowedMethods sets the allowed MFA methods.
func WithAllowedMethods(methods []Method) Option {
	return func(m *Manager) { m.allowedMethods = methods }
}

// WithRequireBackupCodes sets whether backup codes are required when enrolling.
func WithRequireBackupCodes(require bool) Option {
	return func(m *Manager) { m.requireBackup = require }
}

// WithMaxMethods sets the maximum number of MFA methods a user can have.
func WithMaxMethods(max int) Option {
	return func(m *Manager) { m.maxMethods = max }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new unified MFA manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		defaultMethod: MethodTOTP,
		allowedMethods: []Method{
			MethodTOTP,
			MethodBackupCode,
		},
		requireBackup: true,
		maxMethods:    3,
		logger:        slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// HasMFA checks if MFA is set up for a user and returns the enabled methods.
func (m *Manager) HasMFA(ctx context.Context, userID string) (bool, []Method, error) {
	var methods []Method

	if m.totpManager != nil {
		status, err := m.totpManager.Status(ctx, userID)
		if err == nil && status.Enrolled && status.Enabled {
			methods = append(methods, MethodTOTP)
		}
	}

	if m.backupManager != nil {
		has, err := m.backupManager.HasCodes(ctx, userID)
		if err == nil && has {
			remaining, _ := m.backupManager.RemainingCount(ctx, userID)
			if remaining > 0 {
				methods = append(methods, MethodBackupCode)
			}
		}
	}

	return len(methods) > 0, methods, nil
}

// GetAvailableMethods returns the MFA methods available for a user.
func (m *Manager) GetAvailableMethods(ctx context.Context, userID string) ([]Method, error) {
	_, methods, err := m.HasMFA(ctx, userID)
	return methods, err
}

// EnrollmentOptions configures an MFA enrollment.
type EnrollmentOptions struct {
	Method              Method
	AccountName         string
	GenerateBackupCodes bool
}

// EnrollmentResult contains the result of beginning an MFA enrollment.
type EnrollmentResult struct {
	Method          Method                `json:"method"`
	TOTPEnrollment  *totp.Enrollment      `json:"totp_enrollment,omitempty"`
	BackupCodes     *backup.GenerateResult `json:"backup_codes,omitempty"`
}

// BeginEnrollment starts an MFA enrollment for a method.
func (m *Manager) BeginEnrollment(ctx context.Context, userID string, opts EnrollmentOptions) (*EnrollmentResult, error) {
	if !m.isMethodAllowed(opts.Method) {
		return nil, &mfaerrors.MFAError{
			Code:       mfaerrors.CodeInvalidInput,
			Message:    fmt.Sprintf("method %s is not allowed", opts.Method),
			Cause:      mfaerrors.ErrInvalidInput,
			HTTPStatus: 400,
		}
	}

	result := &EnrollmentResult{Method: opts.Method}

	switch opts.Method {
	case MethodTOTP:
		if m.totpManager == nil {
			return nil, &mfaerrors.MFAError{
				Code:       mfaerrors.CodeInvalidInput,
				Message:    "TOTP manager not configured",
				Cause:      mfaerrors.ErrInvalidInput,
				HTTPStatus: 400,
			}
		}

		enrollment, err := m.totpManager.BeginEnrollment(ctx, userID, totp.EnrollmentOptions{
			AccountName: opts.AccountName,
		})
		if err != nil {
			return nil, err
		}
		result.TOTPEnrollment = enrollment

	default:
		return nil, &mfaerrors.MFAError{
			Code:       mfaerrors.CodeInvalidInput,
			Message:    fmt.Sprintf("unsupported method: %s", opts.Method),
			Cause:      mfaerrors.ErrInvalidInput,
			HTTPStatus: 400,
		}
	}

	// Generate backup codes if requested
	if opts.GenerateBackupCodes && m.backupManager != nil {
		codes, err := m.backupManager.Generate(ctx, userID, backup.GenerateOptions{
			InvalidateExisting: true,
			Reason:             "mfa_enrollment",
		})
		if err != nil {
			m.logger.Warn("failed to generate backup codes during enrollment",
				"user_id", userID,
				"error", err,
			)
		} else {
			result.BackupCodes = codes
		}
	}

	return result, nil
}

// CompleteEnrollmentOptions configures completing an MFA enrollment.
type CompleteEnrollmentOptions struct {
	VerificationCode string
}

// CompleteEnrollment completes an MFA enrollment.
func (m *Manager) CompleteEnrollment(ctx context.Context, userID string, enrollmentToken string, opts CompleteEnrollmentOptions) error {
	if m.totpManager == nil {
		return mfaerrors.ErrTOTPNotEnrolled
	}

	err := m.totpManager.CompleteEnrollment(ctx, userID, enrollmentToken, opts.VerificationCode)
	if err != nil {
		return err
	}

	// Generate backup codes if required and not yet generated
	if m.requireBackup && m.backupManager != nil {
		has, _ := m.backupManager.HasCodes(ctx, userID)
		if !has {
			_, err := m.backupManager.Generate(ctx, userID, backup.GenerateOptions{
				Reason: "auto_generated_on_enrollment",
			})
			if err != nil {
				m.logger.Warn("failed to auto-generate backup codes",
					"user_id", userID,
					"error", err,
				)
			}
		}
	}

	m.logger.Info("MFA enrollment completed",
		"user_id", userID,
		"method", MethodTOTP,
	)

	return nil
}

// VerifyOptions configures an MFA verification.
type VerifyOptions struct {
	AllowedMethods []Method
}

// VerifyResult contains the result of an MFA verification.
type VerifyResult struct {
	Verified bool   `json:"verified"`
	Method   Method `json:"method"`
}

// Verify verifies an MFA code, trying allowed methods.
func (m *Manager) Verify(ctx context.Context, userID string, code string, opts VerifyOptions) (*VerifyResult, error) {
	// Check rate limit
	if m.rateLimiter != nil {
		result, err := m.rateLimiter.Check(ctx, ratelimit.CheckOptions{
			Key:       fmt.Sprintf("verify:%s", userID),
			Limit:     5,
			Window:    time.Minute,
			Increment: true,
		})
		if err != nil {
			return nil, err
		}
		if !result.Allowed {
			return nil, mfaerrors.ErrRateLimited
		}
	}

	allowedMethods := opts.AllowedMethods
	if len(allowedMethods) == 0 {
		allowedMethods = m.allowedMethods
	}

	// Try TOTP first
	for _, method := range allowedMethods {
		switch method {
		case MethodTOTP:
			if m.totpManager != nil {
				result, err := m.totpManager.Verify(ctx, userID, code, totp.VerifyOptions{
					TrackUsage: true,
				})
				if err == nil && result.Valid {
					m.logger.Info("MFA verification successful",
						"user_id", userID,
						"method", MethodTOTP,
					)
					return &VerifyResult{
						Verified: true,
						Method:   MethodTOTP,
					}, nil
				}
			}

		case MethodBackupCode:
			if m.backupManager != nil {
				result, err := m.backupManager.Verify(ctx, userID, code, backup.VerifyOptions{
					MarkAsUsed:          true,
					NormalizeSeparators: true,
				})
				if err == nil && result.Valid {
					m.logger.Info("MFA verification successful via backup code",
						"user_id", userID,
						"remaining_codes", result.RemainingCodes,
					)
					return &VerifyResult{
						Verified: true,
						Method:   MethodBackupCode,
					}, nil
				}
			}
		}
	}

	m.logger.Warn("MFA verification failed", "user_id", userID)
	return &VerifyResult{Verified: false}, mfaerrors.ErrInvalidTOTPCode
}

// DisableMethod disables a specific MFA method for a user.
func (m *Manager) DisableMethod(ctx context.Context, userID string, method Method) error {
	switch method {
	case MethodTOTP:
		if m.totpManager != nil {
			return m.totpManager.Disable(ctx, userID)
		}
	case MethodBackupCode:
		if m.backupManager != nil {
			return m.backupManager.InvalidateAll(ctx, userID)
		}
	}
	return nil
}

// DisableAllMFA disables all MFA methods for a user.
func (m *Manager) DisableAllMFA(ctx context.Context, userID string) error {
	if m.totpManager != nil {
		_ = m.totpManager.Disable(ctx, userID)
	}
	if m.backupManager != nil {
		_ = m.backupManager.InvalidateAll(ctx, userID)
	}

	if m.storage != nil {
		_ = m.storage.SetMFAState(ctx, userID, &storage.MFAState{
			UserID:          userID,
			State:           "disabled",
			LastStateChange: time.Now(),
		})
	}

	m.logger.Info("all MFA methods disabled", "user_id", userID)
	return nil
}

func (m *Manager) isMethodAllowed(method Method) bool {
	for _, allowed := range m.allowedMethods {
		if allowed == method {
			return true
		}
	}
	return false
}
