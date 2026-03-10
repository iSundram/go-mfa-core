package errors

import (
	"errors"
	"net/http"
	"testing"
)

func TestMFAError_Error(t *testing.T) {
	err := &MFAError{
		Code:    CodeInvalidTOTPCode,
		Message: "invalid code",
	}
	got := err.Error()
	if got != "INVALID_TOTP_CODE: invalid code" {
		t.Errorf("Error() = %q, want %q", got, "INVALID_TOTP_CODE: invalid code")
	}

	errWithCause := &MFAError{
		Code:    CodeInvalidTOTPCode,
		Message: "invalid code",
		Cause:   ErrInvalidTOTPCode,
	}
	got = errWithCause.Error()
	want := "INVALID_TOTP_CODE: invalid code: invalid TOTP code"
	if got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestMFAError_Unwrap(t *testing.T) {
	cause := ErrInvalidTOTPCode
	err := &MFAError{
		Code:    CodeInvalidTOTPCode,
		Message: "test",
		Cause:   cause,
	}
	if !errors.Is(err, ErrInvalidTOTPCode) {
		t.Error("errors.Is should return true for wrapped error")
	}
}

func TestMFAError_WithContext(t *testing.T) {
	err := &MFAError{
		Code:    CodeInvalidTOTPCode,
		Message: "test",
	}
	errCtx := err.WithContext("user_id", "user123")
	if errCtx.Context["user_id"] != "user123" {
		t.Error("WithContext should add context")
	}
	// Original should be unchanged
	if err.Context != nil {
		t.Error("WithContext should not modify original")
	}
}

func TestHTTPStatus(t *testing.T) {
	tests := []struct {
		err    error
		status int
	}{
		{nil, http.StatusOK},
		{ErrNotFound, http.StatusNotFound},
		{ErrRateLimited, http.StatusTooManyRequests},
		{ErrInvalidInput, http.StatusBadRequest},
		{ErrInvalidTOTPCode, http.StatusUnauthorized},
		{ErrTOTPAlreadyEnrolled, http.StatusConflict},
		{ErrMFARequired, http.StatusForbidden},
		{ErrTOTPDisabled, http.StatusForbidden},
		{ErrExpired, http.StatusGone},
		{errors.New("unknown"), http.StatusInternalServerError},
	}

	for _, tt := range tests {
		got := HTTPStatus(tt.err)
		if got != tt.status {
			t.Errorf("HTTPStatus(%v) = %d, want %d", tt.err, got, tt.status)
		}
	}
}

func TestWrap(t *testing.T) {
	// Nil input
	if Wrap(nil) != nil {
		t.Error("Wrap(nil) should return nil")
	}

	// Already MFAError
	original := &MFAError{Code: CodeInvalidTOTPCode, Message: "test"}
	wrapped := Wrap(original)
	if wrapped != original {
		t.Error("Wrap should return same MFAError")
	}

	// Sentinel error
	wrapped = Wrap(ErrRateLimited)
	if wrapped.Code != CodeRateLimited {
		t.Errorf("Wrap(ErrRateLimited).Code = %s, want %s", wrapped.Code, CodeRateLimited)
	}
	if wrapped.HTTPStatus != http.StatusTooManyRequests {
		t.Errorf("Wrap(ErrRateLimited).HTTPStatus = %d, want %d", wrapped.HTTPStatus, http.StatusTooManyRequests)
	}
}

func TestToJSON(t *testing.T) {
	if ToJSON(nil) != nil {
		t.Error("ToJSON(nil) should return nil")
	}

	b := ToJSON(ErrInvalidTOTPCode)
	if len(b) == 0 {
		t.Error("ToJSON should return non-empty JSON")
	}
	// Check it contains expected fields
	s := string(b)
	if !contains(s, "INVALID_TOTP_CODE") {
		t.Errorf("ToJSON should contain error code, got: %s", s)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
