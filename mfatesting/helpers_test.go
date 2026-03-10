package mfatesting

import (
	"context"
	"testing"
	"time"
)

func TestNewTestFixture(t *testing.T) {
	f := NewTestFixture()
	defer f.Cleanup()

	if f.Storage == nil {
		t.Error("Storage should not be nil")
	}
	if f.Clock == nil {
		t.Error("Clock should not be nil")
	}
}

func TestSeedTOTPSecret(t *testing.T) {
	f := NewTestFixture()
	defer f.Cleanup()

	f.SeedTOTPSecret(t, "user1", "JBSWY3DPEHPK3PXP")

	secret, err := f.Storage.GetTOTPSecret(context.Background(), "user1")
	AssertNoError(t, err)
	AssertEqual(t, secret.Secret, "JBSWY3DPEHPK3PXP", "secret")
	AssertTrue(t, secret.Enabled, "enabled")
	AssertTrue(t, secret.Verified, "verified")
}

func TestSeedBackupCodes(t *testing.T) {
	f := NewTestFixture()
	defer f.Cleanup()

	f.SeedBackupCodes(t, "user1", []string{"hash1", "hash2", "hash3"})

	codes, err := f.Storage.GetBackupCodes(context.Background(), "user1")
	AssertNoError(t, err)
	AssertEqual(t, len(codes), 3, "code count")
}

func TestSeedMFAState(t *testing.T) {
	f := NewTestFixture()
	defer f.Cleanup()

	f.SeedMFAState(t, "user1", "enabled", []string{"totp"})

	state, err := f.Storage.GetMFAState(context.Background(), "user1")
	AssertNoError(t, err)
	AssertEqual(t, state.State, "enabled", "state")
}

func TestSeedSession(t *testing.T) {
	f := NewTestFixture()
	defer f.Cleanup()

	f.SeedSession(t, "sess1", "user1", "totp", 1*time.Hour)

	sess, err := f.Storage.GetSession(context.Background(), "sess1")
	AssertNoError(t, err)
	AssertEqual(t, sess.UserID, "user1", "user_id")
	AssertEqual(t, sess.Method, "totp", "method")
}

func TestSeedWebAuthnCredential(t *testing.T) {
	f := NewTestFixture()
	defer f.Cleanup()

	f.SeedWebAuthnCredential(t, "user1", []byte("cred1"), "My Key")

	cred, err := f.Storage.GetCredential(context.Background(), "user1", []byte("cred1"))
	AssertNoError(t, err)
	AssertEqual(t, cred.Nickname, "My Key", "nickname")
	AssertTrue(t, cred.Enabled, "enabled")
}

func TestAssertHelpers(t *testing.T) {
	AssertNoError(t, nil)
	AssertTrue(t, true, "should be true")
	AssertFalse(t, false, "should be false")
	AssertEqual(t, 42, 42, "number")
	AssertEqual(t, "hello", "hello", "string")
}
