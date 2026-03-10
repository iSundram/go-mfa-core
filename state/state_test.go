package state

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage/memory"
)

func TestNewMachine(t *testing.T) {
	sm := NewMachine(
		WithInitialState(MFADisabled),
		WithGracePeriod(24*time.Hour),
		WithEnforcementPolicy(PolicyFlexible),
		WithRequireBackupCodes(true),
	)

	if sm.initialState != MFADisabled {
		t.Errorf("initialState = %q, want %q", sm.initialState, MFADisabled)
	}
	if sm.enforcementPolicy != PolicyFlexible {
		t.Errorf("enforcementPolicy = %q, want %q", sm.enforcementPolicy, PolicyFlexible)
	}
}

func TestGetState(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	// New user should have initial state
	state, err := sm.GetState(ctx, "user1")
	if err != nil {
		t.Fatalf("GetState() error = %v", err)
	}
	if state != MFADisabled {
		t.Errorf("state = %q, want %q", state, MFADisabled)
	}
}

func TestValidTransition(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	// disabled -> enrollment_pending
	newState, err := sm.Transition(ctx, "user1", TransitionRequest{
		ToState: MFAEnrollmentPending,
		Reason:  "user_started_setup",
	})
	if err != nil {
		t.Fatalf("Transition() error = %v", err)
	}
	if newState != MFAEnrollmentPending {
		t.Errorf("newState = %q, want %q", newState, MFAEnrollmentPending)
	}

	// enrollment_pending -> enabled
	newState, err = sm.Transition(ctx, "user1", TransitionRequest{
		ToState:  MFAEnabled,
		Reason:   "enrollment_completed",
		Metadata: map[string]string{"method": "totp"},
	})
	if err != nil {
		t.Fatalf("Transition() error = %v", err)
	}
	if newState != MFAEnabled {
		t.Errorf("newState = %q, want %q", newState, MFAEnabled)
	}

	// Verify current state
	state, _ := sm.GetState(ctx, "user1")
	if state != MFAEnabled {
		t.Errorf("state = %q, want %q", state, MFAEnabled)
	}
}

func TestInvalidTransition(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	// disabled -> verified (not valid)
	_, err := sm.Transition(ctx, "user1", TransitionRequest{
		ToState: MFAVerified,
		Reason:  "invalid",
	})
	if err == nil {
		t.Error("Transition should fail for invalid transition")
	}
}

func TestCanTransition(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	can, _ := sm.CanTransition(ctx, "user1", MFAEnrollmentPending)
	if !can {
		t.Error("Should be able to transition from disabled to enrollment_pending")
	}

	can, _ = sm.CanTransition(ctx, "user1", MFAVerified)
	if can {
		t.Error("Should not be able to transition from disabled to verified")
	}
}

func TestForceState(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	err := sm.ForceState(ctx, "user1", MFAEnabled, ForceOptions{
		AdminID:  "admin1",
		Reason:   "manual_override",
		AuditLog: true,
	})
	if err != nil {
		t.Fatalf("ForceState() error = %v", err)
	}

	state, _ := sm.GetState(ctx, "user1")
	if state != MFAEnabled {
		t.Errorf("state = %q, want %q", state, MFAEnabled)
	}
}

func TestIsRequired(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	// Strict policy
	sm := NewMachine(
		WithStorage(store),
		WithEnforcementPolicy(PolicyStrict),
	)
	ctx := context.Background()

	// Not enabled yet
	required, _ := sm.IsRequired(ctx, "user1", RequirementOptions{Action: "login"})
	if required {
		t.Error("MFA should not be required when disabled")
	}

	// Enable MFA
	_ = sm.ForceState(ctx, "user1", MFAEnabled, ForceOptions{AdminID: "admin"})

	required, _ = sm.IsRequired(ctx, "user1", RequirementOptions{Action: "login"})
	if !required {
		t.Error("MFA should be required when enabled with strict policy")
	}

	// None policy
	sm2 := NewMachine(
		WithStorage(store),
		WithEnforcementPolicy(PolicyNone),
	)

	required, _ = sm2.IsRequired(ctx, "user1", RequirementOptions{Action: "login"})
	if required {
		t.Error("MFA should not be required with none policy")
	}
}

func TestFlexiblePolicy(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(
		WithStorage(store),
		WithEnforcementPolicy(PolicyFlexible),
	)
	ctx := context.Background()

	_ = sm.ForceState(ctx, "user1", MFAEnabled, ForceOptions{AdminID: "admin"})

	// Low risk - not required
	required, _ := sm.IsRequired(ctx, "user1", RequirementOptions{
		Action:    "login",
		RiskLevel: RiskLevelLow,
	})
	if required {
		t.Error("MFA should not be required for low-risk action with flexible policy")
	}

	// High risk - required
	required, _ = sm.IsRequired(ctx, "user1", RequirementOptions{
		Action:    "login",
		RiskLevel: RiskLevelHigh,
	})
	if !required {
		t.Error("MFA should be required for high-risk action with flexible policy")
	}

	// New device - required
	required, _ = sm.IsRequired(ctx, "user1", RequirementOptions{
		Action:    "login",
		DeviceNew: true,
	})
	if !required {
		t.Error("MFA should be required for new device with flexible policy")
	}
}

func TestGetRequirements(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	reqs, err := sm.GetRequirements(ctx, "user1")
	if err != nil {
		t.Fatalf("GetRequirements() error = %v", err)
	}
	if reqs.Required {
		t.Error("Should not be required for new user")
	}
}

func TestHooks(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	var enrollmentStarted, mfaDisabled bool

	sm := NewMachine(
		WithStorage(store),
		WithHooks(Hooks{
			OnEnrollmentStarted: func(_ context.Context, _ string) {
				enrollmentStarted = true
			},
			OnMFADisabled: func(_ context.Context, _ string) {
				mfaDisabled = true
			},
		}),
	)
	ctx := context.Background()

	// Trigger enrollment started hook
	_, _ = sm.Transition(ctx, "user1", TransitionRequest{
		ToState: MFAEnrollmentPending,
		Reason:  "test",
	})
	if !enrollmentStarted {
		t.Error("OnEnrollmentStarted hook should have been called")
	}

	// Trigger disabled hook
	_, _ = sm.Transition(ctx, "user1", TransitionRequest{
		ToState: MFADisabled,
		Reason:  "test",
	})
	if !mfaDisabled {
		t.Error("OnMFADisabled hook should have been called")
	}
}

func TestApplyPolicy(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	sm := NewMachine(WithStorage(store))
	ctx := context.Background()

	err := sm.ApplyPolicy(ctx, "user1", UserPolicy{
		Required:       true,
		AllowedMethods: []string{"totp", "webauthn"},
		GracePeriod:    7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("ApplyPolicy() error = %v", err)
	}

	state, _ := sm.GetState(ctx, "user1")
	if state != MFAGracePeriod {
		t.Errorf("state = %q, want %q", state, MFAGracePeriod)
	}
}
