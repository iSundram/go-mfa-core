package recovery

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage/memory"
)

func TestNewManager(t *testing.T) {
	m := NewManager(
		WithMethods([]Method{MethodBackupCode, MethodTrustedDevice}),
		WithCooldown(12*time.Hour),
		WithMaxAttempts(5),
		WithLockoutDuration(48*time.Hour),
		WithFlowExpiry(2*time.Hour),
		WithNotifyOnRecovery(false),
	)

	if m.maxAttempts != 5 {
		t.Errorf("maxAttempts = %d, want 5", m.maxAttempts)
	}
	if len(m.methods) != 2 {
		t.Errorf("methods count = %d, want 2", len(m.methods))
	}
}

func TestInitiateRecovery(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	flow, err := m.InitiateRecovery(ctx, "user1", InitiateOptions{
		Reason: "lost_device",
	})
	if err != nil {
		t.Fatalf("InitiateRecovery() error = %v", err)
	}
	if flow.ID == "" {
		t.Error("Flow ID should not be empty")
	}
	if flow.UserID != "user1" {
		t.Errorf("UserID = %q, want %q", flow.UserID, "user1")
	}
	if flow.Status != "pending" {
		t.Errorf("Status = %q, want %q", flow.Status, "pending")
	}
	if len(flow.AvailableMethods) == 0 {
		t.Error("AvailableMethods should not be empty")
	}
}

func TestCompleteStep(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	flow, _ := m.InitiateRecovery(ctx, "user1", InitiateOptions{Reason: "test"})

	result, err := m.CompleteStep(ctx, flow.ID, StepCompletion{
		Method:     MethodBackupCode,
		BackupCode: "test-code",
	})
	if err != nil {
		t.Fatalf("CompleteStep() error = %v", err)
	}
	if !result.StepCompleted {
		t.Error("StepCompleted should be true")
	}
	if !result.FlowCompleted {
		t.Error("FlowCompleted should be true")
	}
}

func TestCompleteRecovery(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	flow, _ := m.InitiateRecovery(ctx, "user1", InitiateOptions{Reason: "test"})
	_, _ = m.CompleteStep(ctx, flow.ID, StepCompletion{Method: MethodBackupCode})

	completion, err := m.CompleteRecovery(ctx, flow.ID, CompletionOptions{
		ResetMFA:           true,
		InvalidateSessions: true,
		NotifyUser:         true,
	})
	if err != nil {
		t.Fatalf("CompleteRecovery() error = %v", err)
	}
	if !completion.Completed {
		t.Error("Completed should be true")
	}
}

func TestCompleteRecoveryNotCompleted(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	flow, _ := m.InitiateRecovery(ctx, "user1", InitiateOptions{Reason: "test"})

	// Try to complete without completing steps
	_, err := m.CompleteRecovery(ctx, flow.ID, CompletionOptions{})
	if err == nil {
		t.Error("CompleteRecovery should fail when flow is not completed")
	}
}

func TestFlowExpiry(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithFlowExpiry(1*time.Millisecond),
	)
	ctx := context.Background()

	flow, _ := m.InitiateRecovery(ctx, "user1", InitiateOptions{Reason: "test"})
	time.Sleep(10 * time.Millisecond)

	_, err := m.CompleteStep(ctx, flow.ID, StepCompletion{Method: MethodBackupCode})
	if err == nil {
		t.Error("CompleteStep should fail for expired flow")
	}
}

func TestAdminOverride(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	override, err := m.AdminInitiateOverride(ctx, AdminOverrideRequest{
		UserID:    "user1",
		AdminID:   "admin1",
		Reason:    "identity_verified",
		Evidence:  []string{"id_verified"},
		ExpiresIn: 1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("AdminInitiateOverride() error = %v", err)
	}
	if override.Token == "" {
		t.Error("Token should not be empty")
	}
	if override.ExpiresAt.IsZero() {
		t.Error("ExpiresAt should not be zero")
	}

	// Can complete recovery with the override token
	completion, err := m.CompleteRecovery(ctx, override.Token, CompletionOptions{
		ResetMFA: true,
	})
	if err != nil {
		t.Fatalf("CompleteRecovery(override) error = %v", err)
	}
	if !completion.Completed {
		t.Error("Completed should be true")
	}
}

func TestGetFlowStatus(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	flow, _ := m.InitiateRecovery(ctx, "user1", InitiateOptions{Reason: "test"})

	status, err := m.GetFlowStatus(ctx, flow.ID)
	if err != nil {
		t.Fatalf("GetFlowStatus() error = %v", err)
	}
	if status.ID != flow.ID {
		t.Errorf("ID = %q, want %q", status.ID, flow.ID)
	}
	if status.Status != "pending" {
		t.Errorf("Status = %q, want %q", status.Status, "pending")
	}
}

func TestFlowNotFound(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, err := m.GetFlowStatus(ctx, "nonexistent")
	if err == nil {
		t.Error("GetFlowStatus should fail for nonexistent flow")
	}
}
