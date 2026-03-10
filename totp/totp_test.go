package totp

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/mfatesting"
	"github.com/iSundram/go-mfa-core/storage/memory"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
)

func newTestManager() (*Manager, *mfatesting.MockClock) {
	store := memory.NewStorage(memory.Options{CleanupInterval: time.Hour})
	clock := mfatesting.NewMockClock(time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC))

	m := NewManager(
		WithStorage(store),
		WithIssuer("TestApp"),
		WithAlgorithm(SHA1),
		WithDigits(6),
		WithPeriod(30),
		WithSkew(1),
		WithSecretLength(20),
		WithReplayProtection(true),
		WithReplayWindow(2*time.Minute),
		WithClock(clock),
	)

	return m, clock
}

func TestBeginEnrollment(t *testing.T) {
	m, _ := newTestManager()

	ctx := context.Background()
	enrollment, err := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}

	if enrollment.Secret == "" {
		t.Error("enrollment should have a secret")
	}
	if enrollment.ProvisioningURI == "" {
		t.Error("enrollment should have a provisioning URI")
	}
	if enrollment.EnrollmentToken == "" {
		t.Error("enrollment should have an enrollment token")
	}
	if enrollment.Digits != 6 {
		t.Errorf("digits = %d, want 6", enrollment.Digits)
	}
	if enrollment.Period != 30 {
		t.Errorf("period = %d, want 30", enrollment.Period)
	}
}

func TestCompleteEnrollment(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	enrollment, err := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}

	// Generate a valid code
	code, err := m.GenerateCode(enrollment.Secret)
	if err != nil {
		t.Fatalf("GenerateCode error: %v", err)
	}

	// Complete with valid code
	err = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)
	if err != nil {
		t.Fatalf("CompleteEnrollment error: %v", err)
	}

	// Check status
	status, err := m.Status(ctx, "user1")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if !status.Enrolled {
		t.Error("should be enrolled")
	}
	if !status.Enabled {
		t.Error("should be enabled")
	}
}

func TestCompleteEnrollment_InvalidCode(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	enrollment, err := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}

	// Complete with invalid code
	err = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, "000000")
	if err == nil {
		t.Error("CompleteEnrollment should fail with invalid code")
	}
}

func TestCompleteEnrollment_InvalidToken(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	_, err := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}

	err = m.CompleteEnrollment(ctx, "user1", "wrong-token", "000000")
	if err == nil {
		t.Error("CompleteEnrollment should fail with invalid token")
	}
}

func TestVerify(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	// Enroll user
	enrollment, err := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}

	code, _ := m.GenerateCode(enrollment.Secret)
	_ = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)

	// Generate a new code (same time window, but different code needed for replay)
	code, err = m.GenerateCode(enrollment.Secret)
	if err != nil {
		t.Fatalf("GenerateCode error: %v", err)
	}

	// Verify
	result, err := m.Verify(ctx, "user1", code, VerifyOptions{TrackUsage: true})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if !result.Valid {
		t.Error("verification should be valid")
	}
	if result.Method != "totp" {
		t.Errorf("method = %s, want totp", result.Method)
	}
}

func TestVerify_ReplayProtection(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	// Enroll user
	enrollment, _ := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	code, _ := m.GenerateCode(enrollment.Secret)
	_ = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)

	// Generate and verify a code
	code, _ = m.GenerateCode(enrollment.Secret)
	_, err := m.Verify(ctx, "user1", code, VerifyOptions{})
	if err != nil {
		t.Fatalf("first Verify error: %v", err)
	}

	// Try to reuse the same code
	_, err = m.Verify(ctx, "user1", code, VerifyOptions{})
	if err == nil {
		t.Error("second Verify should fail (replay protection)")
	}
	if err != mfaerrors.ErrTOTPCodeReused {
		t.Errorf("expected ErrTOTPCodeReused, got: %v", err)
	}
}

func TestVerify_InvalidCode(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	// Enroll user
	enrollment, _ := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	code, _ := m.GenerateCode(enrollment.Secret)
	_ = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)

	// Verify with invalid code
	_, err := m.Verify(ctx, "user1", "000000", VerifyOptions{})
	if err == nil {
		t.Error("Verify should fail with invalid code")
	}
}

func TestVerify_NotEnrolled(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	_, err := m.Verify(ctx, "nonexistent", "123456", VerifyOptions{})
	if err == nil {
		t.Error("Verify should fail for non-enrolled user")
	}
}

func TestVerify_TimeSkew(t *testing.T) {
	m, clock := newTestManager()
	ctx := context.Background()

	// Enroll user
	enrollment, _ := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	code, _ := m.GenerateCode(enrollment.Secret)
	_ = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)

	// Generate code
	code, _ = m.GenerateCode(enrollment.Secret)

	// Advance time by one period (should still be within skew=1)
	clock.Advance(30 * time.Second)

	result, err := m.Verify(ctx, "user1", code, VerifyOptions{})
	if err != nil {
		t.Fatalf("Verify with time skew error: %v", err)
	}
	if !result.Valid {
		t.Error("code from previous window should be valid within skew")
	}
}

func TestStatus_NotEnrolled(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	status, err := m.Status(ctx, "nonexistent")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if status.Enrolled {
		t.Error("non-enrolled user should not show as enrolled")
	}
}

func TestDisable(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	// Enroll user
	enrollment, _ := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	code, _ := m.GenerateCode(enrollment.Secret)
	_ = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)

	// Disable
	if err := m.Disable(ctx, "user1"); err != nil {
		t.Fatalf("Disable error: %v", err)
	}

	// Verify should fail
	code, _ = m.GenerateCode(enrollment.Secret)
	_, err := m.Verify(ctx, "user1", code, VerifyOptions{})
	if err == nil {
		t.Error("Verify should fail after disable")
	}
}

func TestDisable_NotEnrolled(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	err := m.Disable(ctx, "nonexistent")
	if err == nil {
		t.Error("Disable should fail for non-enrolled user")
	}
}

func TestBeginEnrollment_AlreadyEnrolled(t *testing.T) {
	m, _ := newTestManager()
	ctx := context.Background()

	// Enroll user
	enrollment, _ := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	code, _ := m.GenerateCode(enrollment.Secret)
	_ = m.CompleteEnrollment(ctx, "user1", enrollment.EnrollmentToken, code)

	// Try to enroll again
	_, err := m.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		AccountName: "user@example.com",
	})
	if err != mfaerrors.ErrTOTPAlreadyEnrolled {
		t.Errorf("second enrollment should return ErrTOTPAlreadyEnrolled, got: %v", err)
	}
}
