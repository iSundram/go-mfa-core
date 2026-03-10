// Package state provides an MFA state machine that manages lifecycle transitions
// for user MFA enrollment, verification, and recovery.
package state

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// State represents an MFA state.
type State string

// MFA states.
const (
	MFADisabled            State = "disabled"
	MFAEnrollmentPending   State = "enrollment_pending"
	MFAEnabled             State = "enabled"
	MFAVerificationPending State = "verification_pending"
	MFAVerified            State = "verified"
	MFARecoveryMode        State = "recovery_mode"
	MFAGracePeriod         State = "grace_period"
	MFASuspended           State = "suspended"
)

// Policy represents the enforcement policy.
type Policy string

const (
	PolicyNone     Policy = "none"
	PolicyFlexible Policy = "flexible"
	PolicyStrict   Policy = "strict"
)

// RiskLevel represents a risk assessment level.
type RiskLevel string

const (
	RiskLevelLow    RiskLevel = "low"
	RiskLevelMedium RiskLevel = "medium"
	RiskLevelHigh   RiskLevel = "high"
)

// Hooks contains lifecycle callback functions.
type Hooks struct {
	OnEnrollmentStarted   func(ctx context.Context, userID string)
	OnEnrollmentCompleted func(ctx context.Context, userID string, method string)
	OnVerificationSuccess func(ctx context.Context, userID string, method string)
	OnVerificationFailure func(ctx context.Context, userID string, method string)
	OnMFADisabled         func(ctx context.Context, userID string)
	OnRecoveryInitiated   func(ctx context.Context, userID string)
}

// transition defines a valid state transition.
type transition struct {
	from State
	to   State
}

// Machine manages MFA state transitions.
type Machine struct {
	storage           storage.Storage
	initialState      State
	transitions       map[transition]bool
	hooks             Hooks
	requireBackup     bool
	gracePeriod       time.Duration
	enforcementPolicy Policy
	logger            *slog.Logger
}

// Option configures a Machine.
type Option func(*Machine)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Machine) { m.storage = s }
}

// WithInitialState sets the initial state.
func WithInitialState(s State) Option {
	return func(m *Machine) { m.initialState = s }
}

// WithHooks sets lifecycle hooks.
func WithHooks(h Hooks) Option {
	return func(m *Machine) { m.hooks = h }
}

// WithRequireBackupCodes sets whether backup codes are required.
func WithRequireBackupCodes(require bool) Option {
	return func(m *Machine) { m.requireBackup = require }
}

// WithGracePeriod sets the grace period duration.
func WithGracePeriod(d time.Duration) Option {
	return func(m *Machine) { m.gracePeriod = d }
}

// WithEnforcementPolicy sets the enforcement policy.
func WithEnforcementPolicy(p Policy) Option {
	return func(m *Machine) { m.enforcementPolicy = p }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Machine) { m.logger = l }
}

// DefaultTransitions returns the default set of valid state transitions.
func DefaultTransitions() map[transition]bool {
	return map[transition]bool{
		{MFADisabled, MFAEnrollmentPending}:            true,
		{MFAEnrollmentPending, MFAEnabled}:             true,
		{MFAEnrollmentPending, MFADisabled}:            true,
		{MFAEnabled, MFAVerificationPending}:           true,
		{MFAVerificationPending, MFAVerified}:          true,
		{MFAVerificationPending, MFAEnabled}:           true,
		{MFAVerified, MFAEnabled}:                      true,
		{MFAEnabled, MFARecoveryMode}:                  true,
		{MFARecoveryMode, MFAEnabled}:                  true,
		{MFARecoveryMode, MFADisabled}:                 true,
		{MFAEnabled, MFASuspended}:                     true,
		{MFASuspended, MFAEnabled}:                     true,
		{MFADisabled, MFAGracePeriod}:                  true,
		{MFAGracePeriod, MFAEnrollmentPending}:         true,
		{MFAGracePeriod, MFAEnabled}:                   true,
		{MFAEnabled, MFADisabled}:                      true,
	}
}

// NewMachine creates a new state machine.
func NewMachine(opts ...Option) *Machine {
	m := &Machine{
		initialState:      MFADisabled,
		transitions:       DefaultTransitions(),
		gracePeriod:       7 * 24 * time.Hour,
		enforcementPolicy: PolicyStrict,
		logger:            slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// GetState returns the current MFA state for a user.
func (m *Machine) GetState(ctx context.Context, userID string) (State, error) {
	st, err := m.storage.GetMFAState(ctx, userID)
	if err != nil {
		return m.initialState, nil
	}
	return State(st.State), nil
}

// TransitionRequest represents a state transition request.
type TransitionRequest struct {
	ToState  State             `json:"to_state"`
	Reason   string            `json:"reason"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Transition performs a state transition.
func (m *Machine) Transition(ctx context.Context, userID string, req TransitionRequest) (State, error) {
	current, err := m.GetState(ctx, userID)
	if err != nil {
		return current, err
	}

	t := transition{from: current, to: req.ToState}
	if !m.transitions[t] {
		m.logger.Warn("invalid state transition",
			"user_id", userID,
			"from", string(current),
			"to", string(req.ToState),
		)
		return current, mfaerrors.ErrInvalidTransition
	}

	now := time.Now()
	metadata := req.Metadata
	if metadata == nil {
		metadata = make(map[string]string)
	}
	metadata["reason"] = req.Reason
	metadata["previous_state"] = string(current)

	st := &storage.MFAState{
		UserID:          userID,
		State:           string(req.ToState),
		LastStateChange: now,
		Metadata:        metadata,
	}

	if err := m.storage.SetMFAState(ctx, userID, st); err != nil {
		return current, fmt.Errorf("setting state: %w", err)
	}

	// Fire hooks
	m.fireHooks(ctx, userID, current, req.ToState, metadata)

	m.logger.Info("state transition",
		"user_id", userID,
		"from", string(current),
		"to", string(req.ToState),
		"reason", req.Reason,
	)

	return req.ToState, nil
}

// CanTransition checks if a transition is allowed.
func (m *Machine) CanTransition(ctx context.Context, userID string, toState State) (bool, error) {
	current, err := m.GetState(ctx, userID)
	if err != nil {
		return false, err
	}
	return m.transitions[transition{from: current, to: toState}], nil
}

// ForceOptions configures a forced state change.
type ForceOptions struct {
	AdminID  string `json:"admin_id"`
	Reason   string `json:"reason"`
	AuditLog bool   `json:"audit_log"`
}

// ForceState forces a state change (admin override).
func (m *Machine) ForceState(ctx context.Context, userID string, toState State, opts ForceOptions) error {
	now := time.Now()
	metadata := map[string]string{
		"forced":   "true",
		"admin_id": opts.AdminID,
		"reason":   opts.Reason,
	}

	st := &storage.MFAState{
		UserID:          userID,
		State:           string(toState),
		LastStateChange: now,
		Metadata:        metadata,
	}

	if err := m.storage.SetMFAState(ctx, userID, st); err != nil {
		return fmt.Errorf("forcing state: %w", err)
	}

	if opts.AuditLog {
		_ = m.storage.LogEvent(ctx, &storage.AuditEvent{
			UserID:    userID,
			Action:    "state_forced",
			Method:    "admin",
			Success:   true,
			Metadata:  metadata,
			CreatedAt: now,
		})
	}

	m.logger.Info("state forced",
		"user_id", userID,
		"to", string(toState),
		"admin_id", opts.AdminID,
		"reason", opts.Reason,
	)

	return nil
}

// RequirementOptions configures requirement checking.
type RequirementOptions struct {
	Action    string    `json:"action"`
	RiskLevel RiskLevel `json:"risk_level,omitempty"`
	IPAddress string    `json:"ip_address,omitempty"`
	DeviceNew bool      `json:"device_new,omitempty"`
}

// IsRequired checks if MFA is required for an action.
func (m *Machine) IsRequired(ctx context.Context, userID string, opts RequirementOptions) (bool, error) {
	current, _ := m.GetState(ctx, userID)

	switch m.enforcementPolicy {
	case PolicyNone:
		return false, nil
	case PolicyFlexible:
		// Only required for high-risk actions or new devices
		if opts.RiskLevel == RiskLevelHigh || opts.DeviceNew {
			return current == MFAEnabled, nil
		}
		return false, nil
	case PolicyStrict:
		return current == MFAEnabled, nil
	}

	return false, nil
}

// Requirements contains the MFA requirements for a user.
type Requirements struct {
	Required        bool      `json:"required"`
	Methods         []string  `json:"methods,omitempty"`
	GracePeriodEnds time.Time `json:"grace_period_ends,omitempty"`
	EnforcedBy      string    `json:"enforced_by"`
}

// GetRequirements returns the MFA requirements for a user.
func (m *Machine) GetRequirements(ctx context.Context, userID string) (*Requirements, error) {
	st, err := m.storage.GetMFAState(ctx, userID)
	if err != nil {
		return &Requirements{
			Required:   false,
			EnforcedBy: string(m.enforcementPolicy),
		}, nil
	}

	return &Requirements{
		Required:   State(st.State) == MFAEnabled,
		Methods:    st.Methods,
		EnforcedBy: string(m.enforcementPolicy),
	}, nil
}

// UserPolicy represents a user-specific MFA policy.
type UserPolicy struct {
	Required       bool          `json:"required"`
	AllowedMethods []string      `json:"allowed_methods"`
	GracePeriod    time.Duration `json:"grace_period,omitempty"`
}

// ApplyPolicy applies an MFA policy to a user.
func (m *Machine) ApplyPolicy(ctx context.Context, userID string, policy UserPolicy) error {
	if policy.Required {
		current, _ := m.GetState(ctx, userID)
		if current == MFADisabled {
			if policy.GracePeriod > 0 {
				_, err := m.Transition(ctx, userID, TransitionRequest{
					ToState: MFAGracePeriod,
					Reason:  "policy_applied",
					Metadata: map[string]string{
						"allowed_methods": fmt.Sprintf("%v", policy.AllowedMethods),
					},
				})
				return err
			}
		}
	}

	st := &storage.MFAState{
		UserID:          userID,
		Methods:         policy.AllowedMethods,
		LastStateChange: time.Now(),
		Metadata: map[string]string{
			"policy_applied": "true",
		},
	}

	// Preserve existing state
	existing, err := m.storage.GetMFAState(ctx, userID)
	if err == nil {
		st.State = existing.State
	} else {
		st.State = string(MFADisabled)
	}

	return m.storage.SetMFAState(ctx, userID, st)
}

func (m *Machine) fireHooks(ctx context.Context, userID string, from, to State, metadata map[string]string) {
	switch to {
	case MFAEnrollmentPending:
		if m.hooks.OnEnrollmentStarted != nil {
			m.hooks.OnEnrollmentStarted(ctx, userID)
		}
	case MFAEnabled:
		if from == MFAEnrollmentPending && m.hooks.OnEnrollmentCompleted != nil {
			method := metadata["method"]
			m.hooks.OnEnrollmentCompleted(ctx, userID, method)
		}
	case MFAVerified:
		if m.hooks.OnVerificationSuccess != nil {
			method := metadata["method"]
			m.hooks.OnVerificationSuccess(ctx, userID, method)
		}
	case MFADisabled:
		if m.hooks.OnMFADisabled != nil {
			m.hooks.OnMFADisabled(ctx, userID)
		}
	case MFARecoveryMode:
		if m.hooks.OnRecoveryInitiated != nil {
			m.hooks.OnRecoveryInitiated(ctx, userID)
		}
	}
}
