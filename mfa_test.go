package mfa

import (
	"context"
	"testing"
	"time"

	"github.com/iSundram/go-mfa-core/backup"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/mfatesting"
	"github.com/iSundram/go-mfa-core/ratelimit"
	"github.com/iSundram/go-mfa-core/storage/memory"
	"github.com/iSundram/go-mfa-core/totp"
)

func newTestManager() (*Manager, *totp.Manager, *backup.Manager, *mfatesting.MockClock) {
	store := memory.NewStorage(memory.Options{CleanupInterval: time.Hour})
	clock := mfatesting.NewMockClock(time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC))

	totpMgr := totp.NewManager(
		totp.WithStorage(store),
		totp.WithIssuer("TestApp"),
		totp.WithClock(clock),
	)

	backupMgr := backup.NewManager(
		backup.WithStorage(store),
		backup.WithCodeCount(10),
		backup.WithCodeLength(8),
	)

	rateLimiter := ratelimit.NewLimiter(
		ratelimit.WithStorage(store),
		ratelimit.WithKeyPrefix("mfa:"),
	)

	mgr := NewManager(
		WithStorage(store),
		WithTOTP(totpMgr),
		WithBackupCodes(backupMgr),
		WithRateLimiter(rateLimiter),
		WithDefaultMethod(MethodTOTP),
		WithAllowedMethods([]Method{MethodTOTP, MethodBackupCode}),
		WithRequireBackupCodes(true),
	)

	return mgr, totpMgr, backupMgr, clock
}

func enrollUser(t *testing.T, ctx context.Context, mgr *Manager, totpMgr *totp.Manager, userID string) string {
	t.Helper()

	enrollment, err := mgr.BeginEnrollment(ctx, userID, EnrollmentOptions{
		Method:              MethodTOTP,
		AccountName:         userID + "@example.com",
		GenerateBackupCodes: true,
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}

	code, err := totpMgr.GenerateCode(enrollment.TOTPEnrollment.Secret)
	if err != nil {
		t.Fatalf("GenerateCode error: %v", err)
	}

	err = mgr.CompleteEnrollment(ctx, userID, enrollment.TOTPEnrollment.EnrollmentToken, CompleteEnrollmentOptions{
		VerificationCode: code,
	})
	if err != nil {
		t.Fatalf("CompleteEnrollment error: %v", err)
	}

	return enrollment.TOTPEnrollment.Secret
}

func TestHasMFA(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	// No MFA
	has, methods, err := mgr.HasMFA(ctx, "user1")
	if err != nil {
		t.Fatalf("HasMFA error: %v", err)
	}
	if has {
		t.Error("should not have MFA")
	}
	if len(methods) != 0 {
		t.Errorf("methods should be empty, got %v", methods)
	}

	// Enroll
	enrollUser(t, ctx, mgr, totpMgr, "user1")

	has, methods, err = mgr.HasMFA(ctx, "user1")
	if err != nil {
		t.Fatalf("HasMFA after enrollment error: %v", err)
	}
	if !has {
		t.Error("should have MFA after enrollment")
	}
	if len(methods) < 1 {
		t.Error("should have at least TOTP method")
	}
}

func TestBeginEnrollment(t *testing.T) {
	mgr, _, _, _ := newTestManager()
	ctx := context.Background()

	result, err := mgr.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		Method:              MethodTOTP,
		AccountName:         "user@example.com",
		GenerateBackupCodes: true,
	})
	if err != nil {
		t.Fatalf("BeginEnrollment error: %v", err)
	}
	if result.TOTPEnrollment == nil {
		t.Error("TOTP enrollment should be present")
	}
	if result.BackupCodes == nil {
		t.Error("backup codes should be generated")
	}
}

func TestBeginEnrollment_DisallowedMethod(t *testing.T) {
	mgr, _, _, _ := newTestManager()
	ctx := context.Background()

	_, err := mgr.BeginEnrollment(ctx, "user1", EnrollmentOptions{
		Method: Method("sms"),
	})
	if err == nil {
		t.Error("should fail for disallowed method")
	}
}

func TestVerify_TOTP(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	secret := enrollUser(t, ctx, mgr, totpMgr, "user1")

	code, _ := totpMgr.GenerateCode(secret)

	result, err := mgr.Verify(ctx, "user1", code, VerifyOptions{
		AllowedMethods: []Method{MethodTOTP, MethodBackupCode},
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if !result.Verified {
		t.Error("should be verified")
	}
	if result.Method != MethodTOTP {
		t.Errorf("method = %s, want %s", result.Method, MethodTOTP)
	}
}

func TestVerify_BackupCode(t *testing.T) {
	mgr, totpMgr, backupMgr, _ := newTestManager()
	ctx := context.Background()

	enrollUser(t, ctx, mgr, totpMgr, "user1")

	// Generate backup codes
	backupResult, err := backupMgr.Generate(ctx, "user1", backup.GenerateOptions{
		InvalidateExisting: true,
		Reason:             "test",
	})
	if err != nil {
		t.Fatalf("Generate backup codes error: %v", err)
	}

	// Verify with backup code
	result, err := mgr.Verify(ctx, "user1", backupResult.PlainCodes[0], VerifyOptions{
		AllowedMethods: []Method{MethodTOTP, MethodBackupCode},
	})
	if err != nil {
		t.Fatalf("Verify with backup code error: %v", err)
	}
	if !result.Verified {
		t.Error("should be verified with backup code")
	}
	if result.Method != MethodBackupCode {
		t.Errorf("method = %s, want %s", result.Method, MethodBackupCode)
	}
}

func TestVerify_Invalid(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	enrollUser(t, ctx, mgr, totpMgr, "user1")

	result, err := mgr.Verify(ctx, "user1", "000000", VerifyOptions{})
	if err == nil {
		t.Error("invalid code should fail")
	}
	if result.Verified {
		t.Error("should not be verified")
	}
}

func TestDisableMethod(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	secret := enrollUser(t, ctx, mgr, totpMgr, "user1")

	// Disable TOTP
	if err := mgr.DisableMethod(ctx, "user1", MethodTOTP); err != nil {
		t.Fatalf("DisableMethod error: %v", err)
	}

	// Verify should fail
	code, _ := totpMgr.GenerateCode(secret)
	_, err := mgr.Verify(ctx, "user1", code, VerifyOptions{
		AllowedMethods: []Method{MethodTOTP},
	})
	if err == nil {
		t.Error("Verify should fail after disabling TOTP")
	}
}

func TestDisableAllMFA(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	enrollUser(t, ctx, mgr, totpMgr, "user1")

	if err := mgr.DisableAllMFA(ctx, "user1"); err != nil {
		t.Fatalf("DisableAllMFA error: %v", err)
	}

	has, _, _ := mgr.HasMFA(ctx, "user1")
	if has {
		t.Error("should not have MFA after disabling all")
	}
}

func TestVerify_RateLimit(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	enrollUser(t, ctx, mgr, totpMgr, "user1")

	// Exhaust rate limit
	for i := 0; i < 5; i++ {
		_, _ = mgr.Verify(ctx, "user1", "000000", VerifyOptions{})
	}

	// Next should be rate limited
	_, err := mgr.Verify(ctx, "user1", "000000", VerifyOptions{})
	if err == nil {
		t.Error("should be rate limited")
	}

	var mfaErr *mfaerrors.MFAError
	isMFAErr := false
	if e, ok := err.(*mfaerrors.MFAError); ok {
		mfaErr = e
		isMFAErr = true
	}
	if isMFAErr && mfaErr.Code != mfaerrors.CodeRateLimited {
		t.Errorf("error code = %s, want %s", mfaErr.Code, mfaerrors.CodeRateLimited)
	}
}

func TestGetAvailableMethods(t *testing.T) {
	mgr, totpMgr, _, _ := newTestManager()
	ctx := context.Background()

	// No methods before enrollment
	methods, _ := mgr.GetAvailableMethods(ctx, "user1")
	if len(methods) != 0 {
		t.Errorf("should have no methods, got %v", methods)
	}

	enrollUser(t, ctx, mgr, totpMgr, "user1")

	methods, _ = mgr.GetAvailableMethods(ctx, "user1")
	if len(methods) == 0 {
		t.Error("should have methods after enrollment")
	}
}
