package push

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage/memory"
)

func TestNewManager(t *testing.T) {
	m := NewManager(
		WithChallengeExpiry(30*time.Second),
		WithTitle("Custom Title"),
		WithBody("Custom Body"),
	)

	if m.challengeExpiry != 30*time.Second {
		t.Errorf("challengeExpiry = %v, want %v", m.challengeExpiry, 30*time.Second)
	}
	if m.title != "Custom Title" {
		t.Errorf("title = %q, want %q", m.title, "Custom Title")
	}
}

func TestSendChallenge(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	provider := &MockProvider{}
	m := NewManager(
		WithStorage(store),
		WithProvider(provider),
		WithChallengeExpiry(60*time.Second),
	)

	ctx := context.Background()

	result, err := m.SendChallenge(ctx, "user1", ChallengeOptions{
		DeviceToken: "device-token-123",
		DeviceInfo:  "iPhone 14",
		Reason:      "login_attempt",
	})
	if err != nil {
		t.Fatalf("SendChallenge() error = %v", err)
	}
	if result.ID == "" {
		t.Error("ID should not be empty")
	}
	if result.Status != StatusPending {
		t.Errorf("Status = %q, want %q", result.Status, StatusPending)
	}

	// Check provider received notification
	if len(provider.SentNotifications) != 1 {
		t.Fatalf("SentNotifications count = %d, want 1", len(provider.SentNotifications))
	}
}

func TestRespondToChallenge(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	provider := &MockProvider{}
	m := NewManager(
		WithStorage(store),
		WithProvider(provider),
	)

	ctx := context.Background()

	challenge, _ := m.SendChallenge(ctx, "user1", ChallengeOptions{
		DeviceToken: "token",
	})

	// Approve
	err := m.RespondToChallenge(ctx, challenge.ID, Response{
		Action: ActionApprove,
	})
	if err != nil {
		t.Fatalf("RespondToChallenge() error = %v", err)
	}

	// Check status
	status, err := m.GetChallengeStatus(ctx, challenge.ID)
	if err != nil {
		t.Fatalf("GetChallengeStatus() error = %v", err)
	}
	if status.Status != StatusApproved {
		t.Errorf("Status = %q, want %q", status.Status, StatusApproved)
	}
}

func TestRespondDeny(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithProvider(&MockProvider{}),
	)

	ctx := context.Background()

	challenge, _ := m.SendChallenge(ctx, "user1", ChallengeOptions{DeviceToken: "token"})

	err := m.RespondToChallenge(ctx, challenge.ID, Response{Action: ActionDeny})
	if err != nil {
		t.Fatalf("RespondToChallenge(deny) error = %v", err)
	}

	status, _ := m.GetChallengeStatus(ctx, challenge.ID)
	if status.Status != StatusDenied {
		t.Errorf("Status = %q, want %q", status.Status, StatusDenied)
	}
}

func TestChallengeExpiry(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithProvider(&MockProvider{}),
		WithChallengeExpiry(1*time.Millisecond),
	)

	ctx := context.Background()

	challenge, _ := m.SendChallenge(ctx, "user1", ChallengeOptions{DeviceToken: "token"})

	time.Sleep(10 * time.Millisecond)

	status, _ := m.GetChallengeStatus(ctx, challenge.ID)
	if status.Status != StatusExpired {
		t.Errorf("Status = %q, want %q", status.Status, StatusExpired)
	}

	err := m.RespondToChallenge(ctx, challenge.ID, Response{Action: ActionApprove})
	if err == nil {
		t.Error("RespondToChallenge should fail for expired challenge")
	}
}

func TestChallengeNotFound(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, err := m.GetChallengeStatus(ctx, "nonexistent")
	if err == nil {
		t.Error("GetChallengeStatus should fail for nonexistent challenge")
	}
}

func TestNoProvider(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, err := m.SendChallenge(ctx, "user1", ChallengeOptions{})
	if err == nil {
		t.Error("SendChallenge should fail without provider")
	}
}

func TestMockProvider(t *testing.T) {
	provider := &MockProvider{}
	err := provider.Send(context.Background(), "token", "Title", "Body", map[string]string{"key": "val"})
	if err != nil {
		t.Fatalf("MockProvider.Send() error = %v", err)
	}
	if len(provider.SentNotifications) != 1 {
		t.Fatalf("SentNotifications count = %d, want 1", len(provider.SentNotifications))
	}
	if provider.SentNotifications[0].Data["key"] != "val" {
		t.Error("Data should contain key=val")
	}
}
