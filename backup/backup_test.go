package backup

import (
	"context"
	"strings"
	"testing"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage/memory"
)

func newTestManager() *Manager {
	store := memory.NewStorage(memory.Options{CleanupInterval: time.Hour})
	return NewManager(
		WithStorage(store),
		WithCodeCount(10),
		WithCodeLength(8),
		WithCodeFormat(FormatAlphanumeric),
		WithGroupSize(4),
		WithSeparator("-"),
		WithSingleUse(true),
		WithRegenerateThreshold(2),
	)
}

func TestGenerate(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, err := m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
		Reason:             "test",
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}

	if len(result.PlainCodes) != 10 {
		t.Errorf("generated %d codes, want 10", len(result.PlainCodes))
	}

	if len(result.FormattedCodes) != 10 {
		t.Errorf("formatted %d codes, want 10", len(result.FormattedCodes))
	}

	// Check code length
	for i, code := range result.PlainCodes {
		if len(code) != 8 {
			t.Errorf("code[%d] length = %d, want 8", i, len(code))
		}
	}

	// Check formatted codes contain separator
	for i, code := range result.FormattedCodes {
		if !strings.Contains(code, "-") {
			t.Errorf("formatted code[%d] = %s, should contain separator", i, code)
		}
	}

	// All codes should be unique
	seen := make(map[string]bool)
	for _, code := range result.PlainCodes {
		if seen[code] {
			t.Errorf("duplicate code: %s", code)
		}
		seen[code] = true
	}
}

func TestGenerate_CustomCount(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, err := m.Generate(ctx, "user1", GenerateOptions{
		Count: 5,
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}

	if len(result.PlainCodes) != 5 {
		t.Errorf("generated %d codes, want 5", len(result.PlainCodes))
	}
}

func TestVerify(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, err := m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}

	// Verify a valid code
	verifyResult, err := m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{
		MarkAsUsed:          true,
		NormalizeSeparators: true,
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if !verifyResult.Valid {
		t.Error("verification should be valid")
	}
	if verifyResult.RemainingCodes != 9 {
		t.Errorf("remaining = %d, want 9", verifyResult.RemainingCodes)
	}
}

func TestVerify_FormattedCode(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, err := m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}

	// Verify using the formatted code (with separator)
	verifyResult, err := m.Verify(ctx, "user1", result.FormattedCodes[0], VerifyOptions{
		MarkAsUsed:          true,
		NormalizeSeparators: true,
	})
	if err != nil {
		t.Fatalf("Verify formatted error: %v", err)
	}
	if !verifyResult.Valid {
		t.Error("formatted code verification should be valid")
	}
}

func TestVerify_CaseInsensitive(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, err := m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}

	// Verify with lowercase
	lowerCode := strings.ToLower(result.PlainCodes[0])
	verifyResult, err := m.Verify(ctx, "user1", lowerCode, VerifyOptions{
		MarkAsUsed:          true,
		CaseSensitive:       false,
		NormalizeSeparators: true,
	})
	if err != nil {
		t.Fatalf("Verify lowercase error: %v", err)
	}
	if !verifyResult.Valid {
		t.Error("lowercase code verification should be valid")
	}
}

func TestVerify_SingleUse(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, _ := m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
	})

	// First use should succeed
	_, err := m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{
		MarkAsUsed: true,
	})
	if err != nil {
		t.Fatalf("first Verify error: %v", err)
	}

	// Second use should fail
	_, err = m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{
		MarkAsUsed: true,
	})
	if err == nil {
		t.Error("second use of single-use code should fail")
	}
}

func TestVerify_InvalidCode(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	_, _ = m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
	})

	_, err := m.Verify(ctx, "user1", "INVALID!", VerifyOptions{})
	if err == nil {
		t.Error("invalid code should fail verification")
	}
}

func TestVerify_NoCodesRemaining(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, _ := m.Generate(ctx, "user1", GenerateOptions{
		Count:              1,
		InvalidateExisting: true,
	})

	// Use the only code
	_, err := m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{
		MarkAsUsed: true,
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}

	// Try another code - should fail with no remaining
	_, err = m.Verify(ctx, "user1", "XXXXXXXX", VerifyOptions{})
	if err != mfaerrors.ErrNoCodesRemaining {
		t.Errorf("expected ErrNoCodesRemaining, got: %v", err)
	}
}

func TestVerify_NoCodes(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	_, err := m.Verify(ctx, "nonexistent", "ANYTHING", VerifyOptions{})
	if err == nil {
		t.Error("Verify should fail when user has no codes")
	}
}

func TestVerify_Warning(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	// Generate only 3 codes, threshold is 2
	result, _ := m.Generate(ctx, "user1", GenerateOptions{
		Count:              3,
		InvalidateExisting: true,
	})

	// Use first code - 2 remaining, should trigger warning
	verifyResult, err := m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{
		MarkAsUsed: true,
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if verifyResult.Warning == "" {
		t.Error("should have warning when codes are low")
	}
}

func TestStatus(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	result, _ := m.Generate(ctx, "user1", GenerateOptions{
		InvalidateExisting: true,
	})

	// Use a code
	_, _ = m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{
		MarkAsUsed: true,
	})

	status, err := m.Status(ctx, "user1")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if status.TotalCodes != 10 {
		t.Errorf("TotalCodes = %d, want 10", status.TotalCodes)
	}
	if status.UsedCodes != 1 {
		t.Errorf("UsedCodes = %d, want 1", status.UsedCodes)
	}
	if status.RemainingCodes != 9 {
		t.Errorf("RemainingCodes = %d, want 9", status.RemainingCodes)
	}
}

func TestStatus_NoCodes(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	status, err := m.Status(ctx, "nonexistent")
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if status.TotalCodes != 0 {
		t.Errorf("TotalCodes = %d, want 0", status.TotalCodes)
	}
}

func TestHasCodes(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	has, _ := m.HasCodes(ctx, "user1")
	if has {
		t.Error("HasCodes should be false before generation")
	}

	_, _ = m.Generate(ctx, "user1", GenerateOptions{})

	has, _ = m.HasCodes(ctx, "user1")
	if !has {
		t.Error("HasCodes should be true after generation")
	}
}

func TestRemainingCount(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	remaining, _ := m.RemainingCount(ctx, "user1")
	if remaining != 0 {
		t.Errorf("RemainingCount = %d, want 0", remaining)
	}

	result, _ := m.Generate(ctx, "user1", GenerateOptions{
		Count: 5,
	})

	remaining, _ = m.RemainingCount(ctx, "user1")
	if remaining != 5 {
		t.Errorf("RemainingCount = %d, want 5", remaining)
	}

	_, _ = m.Verify(ctx, "user1", result.PlainCodes[0], VerifyOptions{MarkAsUsed: true})

	remaining, _ = m.RemainingCount(ctx, "user1")
	if remaining != 4 {
		t.Errorf("after use, RemainingCount = %d, want 4", remaining)
	}
}

func TestInvalidateAll(t *testing.T) {
	m := newTestManager()
	ctx := context.Background()

	_, _ = m.Generate(ctx, "user1", GenerateOptions{})

	if err := m.InvalidateAll(ctx, "user1"); err != nil {
		t.Fatalf("InvalidateAll error: %v", err)
	}

	has, _ := m.HasCodes(ctx, "user1")
	if has {
		t.Error("HasCodes should be false after invalidation")
	}
}

func TestNumericFormat(t *testing.T) {
	store := memory.NewStorage(memory.Options{CleanupInterval: time.Hour})
	m := NewManager(
		WithStorage(store),
		WithCodeCount(5),
		WithCodeLength(8),
		WithCodeFormat(FormatNumeric),
		WithGroupSize(4),
		WithSeparator("-"),
	)

	ctx := context.Background()
	result, err := m.Generate(ctx, "user1", GenerateOptions{})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}

	for i, code := range result.PlainCodes {
		for _, c := range code {
			if c < '0' || c > '9' {
				t.Errorf("code[%d] = %s contains non-numeric character", i, code)
			}
		}
	}
}
