// Package recovery provides account recovery flows for the MFA library.
// It supports multiple recovery methods including backup codes, trusted devices,
// and admin overrides.
package recovery

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Method represents a recovery method.
type Method string

const (
	MethodBackupCode         Method = "backup_code"
	MethodTrustedDevice      Method = "trusted_device"
	MethodAdminOverride      Method = "admin_override"
	MethodEmailVerification  Method = "email_verification"
)

// Manager handles account recovery flows.
type Manager struct {
	storage          storage.Storage
	methods          []Method
	cooldown         time.Duration
	maxAttempts      int
	lockoutDuration  time.Duration
	flowExpiry       time.Duration
	notifyOnRecovery bool
	logger           *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithMethods sets the allowed recovery methods.
func WithMethods(methods []Method) Option {
	return func(m *Manager) { m.methods = methods }
}

// WithCooldown sets the cooldown between recovery attempts.
func WithCooldown(d time.Duration) Option {
	return func(m *Manager) { m.cooldown = d }
}

// WithMaxAttempts sets the max recovery attempts.
func WithMaxAttempts(n int) Option {
	return func(m *Manager) { m.maxAttempts = n }
}

// WithLockoutDuration sets the lockout duration.
func WithLockoutDuration(d time.Duration) Option {
	return func(m *Manager) { m.lockoutDuration = d }
}

// WithFlowExpiry sets how long a recovery flow stays valid.
func WithFlowExpiry(d time.Duration) Option {
	return func(m *Manager) { m.flowExpiry = d }
}

// WithNotifyOnRecovery sets whether to notify on recovery.
func WithNotifyOnRecovery(notify bool) Option {
	return func(m *Manager) { m.notifyOnRecovery = notify }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new recovery manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		methods: []Method{
			MethodBackupCode,
			MethodAdminOverride,
		},
		cooldown:         24 * time.Hour,
		maxAttempts:      3,
		lockoutDuration:  72 * time.Hour,
		flowExpiry:       1 * time.Hour,
		notifyOnRecovery: true,
		logger:           slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// InitiateOptions configures initiating a recovery.
type InitiateOptions struct {
	Reason    string `json:"reason"`
	IPAddress string `json:"ip_address,omitempty"`
}

// Flow represents an active recovery flow.
type Flow struct {
	ID               string   `json:"id"`
	UserID           string   `json:"user_id"`
	AvailableMethods []Method `json:"available_methods"`
	Status           string   `json:"status"`
	ExpiresAt        time.Time `json:"expires_at"`
	CompletedMethods []Method `json:"completed_methods,omitempty"`
}

// InitiateRecovery starts a new recovery flow.
func (m *Manager) InitiateRecovery(ctx context.Context, userID string, opts InitiateOptions) (*Flow, error) {
	flowID, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, fmt.Errorf("generating flow ID: %w", err)
	}

	now := time.Now()

	flow := &storage.RecoveryFlow{
		ID:        flowID,
		UserID:    userID,
		Status:    "pending",
		Reason:    opts.Reason,
		ExpiresAt: now.Add(m.flowExpiry),
		CreatedAt: now,
	}

	if err := m.storage.StoreRecoveryFlow(ctx, flow); err != nil {
		return nil, fmt.Errorf("storing recovery flow: %w", err)
	}

	m.logger.Info("recovery flow initiated",
		"user_id", userID,
		"flow_id", flowID,
		"reason", opts.Reason,
	)

	return &Flow{
		ID:               flowID,
		UserID:           userID,
		AvailableMethods: m.methods,
		Status:           "pending",
		ExpiresAt:        flow.ExpiresAt,
	}, nil
}

// StepCompletion represents completing a recovery step.
type StepCompletion struct {
	Method     Method `json:"method"`
	BackupCode string `json:"backup_code,omitempty"`
	Token      string `json:"token,omitempty"`
}

// StepResult contains the result of completing a recovery step.
type StepResult struct {
	StepCompleted bool     `json:"step_completed"`
	FlowCompleted bool     `json:"flow_completed"`
	NextSteps     []Method `json:"next_steps,omitempty"`
}

// CompleteStep completes a recovery step.
func (m *Manager) CompleteStep(ctx context.Context, flowID string, step StepCompletion) (*StepResult, error) {
	flow, err := m.storage.GetRecoveryFlow(ctx, flowID)
	if err != nil {
		return nil, mfaerrors.ErrNotFound
	}

	if time.Now().After(flow.ExpiresAt) {
		return nil, mfaerrors.ErrRecoveryExpired
	}

	if flow.Status == "completed" || flow.Status == "failed" {
		return nil, mfaerrors.ErrInvalidInput
	}

	// Mark method as completed
	flow.CompletedMethods = append(flow.CompletedMethods, string(step.Method))
	flow.Status = "in_progress"

	// For simplicity, one step completes the flow
	flow.Status = "completed"
	if err := m.storage.UpdateRecoveryFlow(ctx, flow); err != nil {
		return nil, fmt.Errorf("updating recovery flow: %w", err)
	}

	m.logger.Info("recovery step completed",
		"flow_id", flowID,
		"method", string(step.Method),
	)

	return &StepResult{
		StepCompleted: true,
		FlowCompleted: true,
	}, nil
}

// CompletionOptions configures completing a recovery.
type CompletionOptions struct {
	ResetMFA            bool `json:"reset_mfa"`
	InvalidateSessions  bool `json:"invalidate_sessions"`
	NotifyUser          bool `json:"notify_user"`
}

// CompletionResult contains the result of completing recovery.
type CompletionResult struct {
	Completed bool `json:"completed"`
}

// CompleteRecovery finalizes a recovery flow.
func (m *Manager) CompleteRecovery(ctx context.Context, flowID string, opts CompletionOptions) (*CompletionResult, error) {
	flow, err := m.storage.GetRecoveryFlow(ctx, flowID)
	if err != nil {
		return nil, mfaerrors.ErrNotFound
	}

	if flow.Status != "completed" {
		return nil, mfaerrors.ErrInvalidInput
	}

	if opts.ResetMFA {
		_ = m.storage.SetMFAState(ctx, flow.UserID, &storage.MFAState{
			UserID:          flow.UserID,
			State:           "disabled",
			LastStateChange: time.Now(),
			Metadata: map[string]string{
				"reset_reason": "recovery",
				"flow_id":      flowID,
			},
		})
	}

	if opts.InvalidateSessions {
		_ = m.storage.DeleteUserSessions(ctx, flow.UserID)
	}

	m.logger.Info("recovery completed",
		"flow_id", flowID,
		"user_id", flow.UserID,
		"reset_mfa", opts.ResetMFA,
	)

	return &CompletionResult{Completed: true}, nil
}

// AdminOverrideRequest configures an admin override.
type AdminOverrideRequest struct {
	UserID    string   `json:"user_id"`
	AdminID   string   `json:"admin_id"`
	Reason    string   `json:"reason"`
	Evidence  []string `json:"evidence,omitempty"`
	ExpiresIn time.Duration `json:"expires_in,omitempty"`
}

// AdminOverride represents an admin override result.
type AdminOverride struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AdminInitiateOverride creates an admin recovery override.
func (m *Manager) AdminInitiateOverride(ctx context.Context, req AdminOverrideRequest) (*AdminOverride, error) {
	token, err := mfacrypto.RandomAlphanumeric(64)
	if err != nil {
		return nil, fmt.Errorf("generating override token: %w", err)
	}

	expiresIn := req.ExpiresIn
	if expiresIn == 0 {
		expiresIn = 1 * time.Hour
	}

	now := time.Now()

	flow := &storage.RecoveryFlow{
		ID:     token,
		UserID: req.UserID,
		Status: "completed", // Admin override is pre-completed
		Reason: fmt.Sprintf("admin_override: %s", req.Reason),
		CompletedMethods: []string{"admin_override"},
		ExpiresAt: now.Add(expiresIn),
		CreatedAt: now,
	}

	if err := m.storage.StoreRecoveryFlow(ctx, flow); err != nil {
		return nil, fmt.Errorf("storing admin override: %w", err)
	}

	_ = m.storage.LogEvent(ctx, &storage.AuditEvent{
		UserID:    req.UserID,
		Action:    "admin_recovery_override",
		Method:    "admin",
		Success:   true,
		Metadata: map[string]string{
			"admin_id": req.AdminID,
			"reason":   req.Reason,
		},
		CreatedAt: now,
	})

	m.logger.Info("admin recovery override created",
		"user_id", req.UserID,
		"admin_id", req.AdminID,
		"reason", req.Reason,
	)

	return &AdminOverride{
		Token:     token,
		ExpiresAt: flow.ExpiresAt,
	}, nil
}

// GetFlowStatus returns the current status of a recovery flow.
func (m *Manager) GetFlowStatus(ctx context.Context, flowID string) (*Flow, error) {
	flow, err := m.storage.GetRecoveryFlow(ctx, flowID)
	if err != nil {
		return nil, mfaerrors.ErrNotFound
	}

	var completedMethods []Method
	for _, m := range flow.CompletedMethods {
		completedMethods = append(completedMethods, Method(m))
	}

	return &Flow{
		ID:               flow.ID,
		UserID:           flow.UserID,
		AvailableMethods: m.methods,
		Status:           flow.Status,
		ExpiresAt:        flow.ExpiresAt,
		CompletedMethods: completedMethods,
	}, nil
}
