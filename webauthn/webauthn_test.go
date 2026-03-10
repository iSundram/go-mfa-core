package webauthn

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/storage/memory"
)

func TestNewManager(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithRPID("example.com"),
		WithRPName("Test App"),
		WithRPOrigins([]string{"https://example.com"}),
		WithTimeout(30*time.Second),
		WithUserVerification(UserVerificationRequired),
		WithResidentKey(ResidentKeyRequired),
		WithAttestationPreference(AttestationDirect),
		WithChallengeLength(64),
		WithChallengeExpiry(10*time.Minute),
	)

	if m.rpID != "example.com" {
		t.Errorf("rpID = %q, want %q", m.rpID, "example.com")
	}
	if m.rpName != "Test App" {
		t.Errorf("rpName = %q, want %q", m.rpName, "Test App")
	}
	if m.timeout != 30*time.Second {
		t.Errorf("timeout = %v, want %v", m.timeout, 30*time.Second)
	}
}

func TestRegistrationCeremony(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithRPID("example.com"),
		WithRPName("Test App"),
	)

	ctx := context.Background()
	user := &User{
		ID:          []byte("user123"),
		Name:        "user@example.com",
		DisplayName: "Test User",
	}

	// Begin registration
	regData, sessionData, err := m.BeginRegistration(ctx, user, RegistrationOptions{
		CredentialNickname: "My Key",
	})
	if err != nil {
		t.Fatalf("BeginRegistration() error = %v", err)
	}

	if regData.RPID != "example.com" {
		t.Errorf("RPID = %q, want %q", regData.RPID, "example.com")
	}
	if regData.Challenge == "" {
		t.Error("Challenge should not be empty")
	}
	if sessionData.ChallengeID == "" {
		t.Error("ChallengeID should not be empty")
	}

	// Finish registration
	credID := []byte("cred-id-123")
	pubKey := []byte("public-key-data")

	cred, err := m.FinishRegistration(ctx, "user123", sessionData, credID, pubKey, FinishRegistrationOptions{
		Nickname: "My Key",
		Metadata: map[string]string{"device": "Chrome"},
	})
	if err != nil {
		t.Fatalf("FinishRegistration() error = %v", err)
	}

	if cred.Nickname != "My Key" {
		t.Errorf("Nickname = %q, want %q", cred.Nickname, "My Key")
	}
	if !cred.Enabled {
		t.Error("Credential should be enabled")
	}
}

func TestAuthenticationCeremony(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithRPID("example.com"),
		WithRPName("Test App"),
	)

	ctx := context.Background()
	user := &User{
		ID:          []byte("user123"),
		Name:        "user@example.com",
		DisplayName: "Test User",
	}

	// Register a credential first
	_, sessionData, _ := m.BeginRegistration(ctx, user, RegistrationOptions{})
	credID := []byte("cred-id-123")
	pubKey := []byte("public-key-data")
	_, _ = m.FinishRegistration(ctx, "user123", sessionData, credID, pubKey, FinishRegistrationOptions{
		Nickname: "Test Key",
	})

	// Begin authentication
	authData, authSession, err := m.BeginAuthentication(ctx, "user123", AuthenticationOptions{})
	if err != nil {
		t.Fatalf("BeginAuthentication() error = %v", err)
	}

	if authData.RPID != "example.com" {
		t.Errorf("RPID = %q, want %q", authData.RPID, "example.com")
	}
	if len(authData.AllowCredentials) == 0 {
		t.Error("AllowCredentials should not be empty")
	}

	// Finish authentication
	result, err := m.FinishAuthentication(ctx, authSession, credID, 1)
	if err != nil {
		t.Fatalf("FinishAuthentication() error = %v", err)
	}

	if !result.UserVerified {
		t.Error("UserVerified should be true")
	}
	if result.NewSignCount != 1 {
		t.Errorf("NewSignCount = %d, want 1", result.NewSignCount)
	}
}

func TestAuthenticationNoCredentials(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	_, _, err := m.BeginAuthentication(ctx, "nonexistent", AuthenticationOptions{})
	if err == nil {
		t.Error("BeginAuthentication() should fail for user with no credentials")
	}
}

func TestCredentialManagement(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()
	user := &User{ID: []byte("user123"), Name: "test"}

	// Register credential
	_, sd, _ := m.BeginRegistration(ctx, user, RegistrationOptions{})
	credID := []byte("cred1")
	_, _ = m.FinishRegistration(ctx, "user123", sd, credID, []byte("key"), FinishRegistrationOptions{
		Nickname: "Key 1",
	})

	// List credentials
	creds, err := m.ListCredentials(ctx, "user123", ListOptions{})
	if err != nil {
		t.Fatalf("ListCredentials() error = %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("ListCredentials() count = %d, want 1", len(creds))
	}

	// Get credential
	cred, err := m.GetCredential(ctx, "user123", credID)
	if err != nil {
		t.Fatalf("GetCredential() error = %v", err)
	}
	if cred.Nickname != "Key 1" {
		t.Errorf("Nickname = %q, want %q", cred.Nickname, "Key 1")
	}

	// Update credential
	err = m.UpdateCredential(ctx, "user123", credID, UpdateOptions{
		Nickname: "Updated Key",
	})
	if err != nil {
		t.Fatalf("UpdateCredential() error = %v", err)
	}

	cred, _ = m.GetCredential(ctx, "user123", credID)
	if cred.Nickname != "Updated Key" {
		t.Errorf("Nickname = %q, want %q", cred.Nickname, "Updated Key")
	}

	// Disable credential
	err = m.DisableCredential(ctx, "user123", credID)
	if err != nil {
		t.Fatalf("DisableCredential() error = %v", err)
	}

	cred, _ = m.GetCredential(ctx, "user123", credID)
	if cred.Enabled {
		t.Error("Credential should be disabled")
	}

	// List without disabled
	creds, _ = m.ListCredentials(ctx, "user123", ListOptions{IncludeDisabled: false})
	if len(creds) != 0 {
		t.Errorf("ListCredentials(disabled=false) count = %d, want 0", len(creds))
	}

	// List with disabled
	creds, _ = m.ListCredentials(ctx, "user123", ListOptions{IncludeDisabled: true})
	if len(creds) != 1 {
		t.Errorf("ListCredentials(disabled=true) count = %d, want 1", len(creds))
	}

	// Delete credential
	err = m.DeleteCredential(ctx, "user123", credID)
	if err != nil {
		t.Fatalf("DeleteCredential() error = %v", err)
	}

	creds, _ = m.ListCredentials(ctx, "user123", ListOptions{IncludeDisabled: true})
	if len(creds) != 0 {
		t.Errorf("After delete, count = %d, want 0", len(creds))
	}
}

func TestHasCredentials(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(WithStorage(store))
	ctx := context.Background()

	has, _ := m.HasCredentials(ctx, "nobody")
	if has {
		t.Error("HasCredentials should be false for user with no credentials")
	}

	user := &User{ID: []byte("user1"), Name: "test"}
	_, sd, _ := m.BeginRegistration(ctx, user, RegistrationOptions{})
	_, _ = m.FinishRegistration(ctx, "user1", sd, []byte("c1"), []byte("k1"), FinishRegistrationOptions{})

	has, _ = m.HasCredentials(ctx, "user1")
	if !has {
		t.Error("HasCredentials should be true after registration")
	}
}

func TestChallengeExpiry(t *testing.T) {
	store := memory.NewStorage(memory.Options{})
	defer store.Close()

	m := NewManager(
		WithStorage(store),
		WithChallengeExpiry(1*time.Millisecond),
	)

	ctx := context.Background()
	user := &User{ID: []byte("user1"), Name: "test"}

	_, sd, _ := m.BeginRegistration(ctx, user, RegistrationOptions{})

	// Wait for challenge to expire
	time.Sleep(10 * time.Millisecond)

	_, err := m.FinishRegistration(ctx, "user1", sd, []byte("c1"), []byte("k1"), FinishRegistrationOptions{})
	if err == nil {
		t.Error("FinishRegistration should fail with expired challenge")
	}
}
