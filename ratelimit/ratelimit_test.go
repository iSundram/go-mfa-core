package ratelimit

import (
	"context"
	"testing"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage/memory"
)

func newTestLimiter() *Limiter {
	store := memory.NewStorage(memory.Options{CleanupInterval: time.Hour})
	return NewLimiter(
		WithStorage(store),
		WithAlgorithm(SlidingWindow),
		WithKeyPrefix("test:"),
	)
}

func TestCheck_Allowed(t *testing.T) {
	l := newTestLimiter()
	ctx := context.Background()

	result, err := l.Check(ctx, CheckOptions{
		Key:       "user1",
		Limit:     5,
		Window:    time.Minute,
		Increment: true,
	})
	if err != nil {
		t.Fatalf("Check error: %v", err)
	}
	if !result.Allowed {
		t.Error("first check should be allowed")
	}
	if result.Remaining != 4 {
		t.Errorf("remaining = %d, want 4", result.Remaining)
	}
}

func TestCheck_RateLimited(t *testing.T) {
	l := newTestLimiter()
	ctx := context.Background()

	// Hit the limit
	for i := 0; i < 5; i++ {
		_, err := l.Check(ctx, CheckOptions{
			Key:       "user1",
			Limit:     5,
			Window:    time.Minute,
			Increment: true,
		})
		if err != nil {
			t.Fatalf("Check %d error: %v", i, err)
		}
	}

	// Next should be rate limited
	result, err := l.Check(ctx, CheckOptions{
		Key:       "user1",
		Limit:     5,
		Window:    time.Minute,
		Increment: true,
	})
	if err == nil {
		t.Error("should return rate limit error")
	}
	if result.Allowed {
		t.Error("should not be allowed")
	}

	var mfaErr *mfaerrors.MFAError
	if !isRateLimitError(err, &mfaErr) {
		t.Error("error should be rate limit error")
	}
}

func isRateLimitError(err error, target **mfaerrors.MFAError) bool {
	mfaErr, ok := err.(*mfaerrors.MFAError)
	if ok {
		*target = mfaErr
		return mfaErr.Code == mfaerrors.CodeRateLimited
	}
	return false
}

func TestCheck_NoIncrement(t *testing.T) {
	l := newTestLimiter()
	ctx := context.Background()

	// Check without incrementing
	result, err := l.Check(ctx, CheckOptions{
		Key:       "user1",
		Limit:     5,
		Window:    time.Minute,
		Increment: false,
	})
	if err != nil {
		t.Fatalf("Check error: %v", err)
	}
	if !result.Allowed {
		t.Error("should be allowed")
	}
	if result.Remaining != 5 {
		t.Errorf("remaining = %d, want 5", result.Remaining)
	}

	// Check again - should still show full limit
	result, err = l.Check(ctx, CheckOptions{
		Key:       "user1",
		Limit:     5,
		Window:    time.Minute,
		Increment: false,
	})
	if err != nil {
		t.Fatalf("second Check error: %v", err)
	}
	if result.Remaining != 5 {
		t.Errorf("remaining after no-increment = %d, want 5", result.Remaining)
	}
}

func TestIncrement(t *testing.T) {
	l := newTestLimiter()
	ctx := context.Background()

	if err := l.Increment(ctx, "user1", time.Minute); err != nil {
		t.Fatalf("Increment error: %v", err)
	}

	count, err := l.Status(ctx, "user1")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if count != 1 {
		t.Errorf("count = %d, want 1", count)
	}
}

func TestReset(t *testing.T) {
	l := newTestLimiter()
	ctx := context.Background()

	_ = l.Increment(ctx, "user1", time.Minute)
	_ = l.Increment(ctx, "user1", time.Minute)

	if err := l.Reset(ctx, "user1"); err != nil {
		t.Fatalf("Reset error: %v", err)
	}

	count, err := l.Status(ctx, "user1")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if count != 0 {
		t.Errorf("count after reset = %d, want 0", count)
	}
}

func TestMFALimiters(t *testing.T) {
	store := memory.NewStorage(memory.Options{CleanupInterval: time.Hour})
	limiters := MFALimiters(store, MFALimiterOptions{
		TOTPAttempts: Limit{
			Count:  5,
			Window: time.Minute,
			Scope:  ScopeUser,
		},
		BackupCodeAttempts: Limit{
			Count:  3,
			Window: time.Minute,
			Scope:  ScopeUser,
		},
	})

	if _, ok := limiters["totp"]; !ok {
		t.Error("should have totp limiter")
	}
	if _, ok := limiters["backup"]; !ok {
		t.Error("should have backup limiter")
	}
}
