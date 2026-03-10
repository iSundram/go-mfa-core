// Package errors provides error types and codes for the MFA library.
package errors

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Sentinel errors for type checking with errors.Is.
var (
	// General
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidInput  = errors.New("invalid input")
	ErrExpired       = errors.New("expired")
	ErrRateLimited   = errors.New("rate limited")

	// TOTP
	ErrTOTPNotEnrolled    = errors.New("TOTP not enrolled")
	ErrTOTPAlreadyEnrolled = errors.New("TOTP already enrolled")
	ErrInvalidTOTPCode    = errors.New("invalid TOTP code")
	ErrTOTPCodeReused     = errors.New("TOTP code already used")
	ErrTOTPDisabled       = errors.New("TOTP disabled")

	// Backup Codes
	ErrNoBackupCodes     = errors.New("no backup codes")
	ErrInvalidBackupCode = errors.New("invalid backup code")
	ErrBackupCodeUsed    = errors.New("backup code already used")
	ErrNoCodesRemaining  = errors.New("no backup codes remaining")

	// Session
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionExpired  = errors.New("session expired")
	ErrSessionInvalid  = errors.New("session invalid")

	// State
	ErrInvalidTransition = errors.New("invalid state transition")
	ErrMFARequired       = errors.New("MFA required")
	ErrMFANotEnabled     = errors.New("MFA not enabled")
)

// Code represents a machine-readable error code.
type Code string

// Error codes.
const (
	CodeNotFound           Code = "NOT_FOUND"
	CodeAlreadyExists      Code = "ALREADY_EXISTS"
	CodeInvalidInput       Code = "INVALID_INPUT"
	CodeExpired            Code = "EXPIRED"
	CodeRateLimited        Code = "RATE_LIMITED"
	CodeTOTPNotEnrolled    Code = "TOTP_NOT_ENROLLED"
	CodeTOTPAlreadyEnrolled Code = "TOTP_ALREADY_ENROLLED"
	CodeInvalidTOTPCode    Code = "INVALID_TOTP_CODE"
	CodeTOTPCodeReused     Code = "TOTP_CODE_REUSED"
	CodeTOTPDisabled       Code = "TOTP_DISABLED"
	CodeNoBackupCodes      Code = "NO_BACKUP_CODES"
	CodeInvalidBackupCode  Code = "INVALID_BACKUP_CODE"
	CodeBackupCodeUsed     Code = "BACKUP_CODE_USED"
	CodeNoCodesRemaining   Code = "NO_CODES_REMAINING"
	CodeSessionNotFound    Code = "SESSION_NOT_FOUND"
	CodeSessionExpired     Code = "SESSION_EXPIRED"
	CodeSessionInvalid     Code = "SESSION_INVALID"
	CodeInvalidTransition  Code = "INVALID_TRANSITION"
	CodeMFARequired        Code = "MFA_REQUIRED"
	CodeMFANotEnabled      Code = "MFA_NOT_ENABLED"
)

// MFAError is a rich error type with context for MFA operations.
type MFAError struct {
	Code       Code              `json:"code"`
	Message    string            `json:"message"`
	Cause      error             `json:"-"`
	Context    map[string]string `json:"context,omitempty"`
	HTTPStatus int               `json:"-"`
	Retryable  bool              `json:"retryable"`
	RetryAfter time.Duration     `json:"-"`
}

// Error implements the error interface.
func (e *MFAError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause for use with errors.Is/As.
func (e *MFAError) Unwrap() error {
	return e.Cause
}

// WithContext returns a copy of the error with additional context.
func (e *MFAError) WithContext(key, value string) *MFAError {
	cp := *e
	if cp.Context == nil {
		cp.Context = make(map[string]string)
	}
	cp.Context[key] = value
	return &cp
}

// New creates a new MFAError wrapping a sentinel error.
func New(code Code, message string, cause error, httpStatus int) *MFAError {
	return &MFAError{
		Code:       code,
		Message:    message,
		Cause:      cause,
		HTTPStatus: httpStatus,
	}
}

// Wrap wraps a sentinel error into an MFAError with an appropriate code and HTTP status.
func Wrap(err error) *MFAError {
	if err == nil {
		return nil
	}
	if mfaErr, ok := err.(*MFAError); ok {
		return mfaErr
	}

	code, msg, status := mapError(err)
	return &MFAError{
		Code:       code,
		Message:    msg,
		Cause:      err,
		HTTPStatus: status,
	}
}

// HTTPStatus returns the HTTP status code for an error.
func HTTPStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var mfaErr *MFAError
	if errors.As(err, &mfaErr) {
		return mfaErr.HTTPStatus
	}
	_, _, status := mapError(err)
	return status
}

// ToJSON converts an error into a JSON-serializable response.
func ToJSON(err error) []byte {
	if err == nil {
		return nil
	}
	mfaErr := Wrap(err)

	type jsonError struct {
		Error struct {
			Code              Code   `json:"code"`
			Message           string `json:"message"`
			Retryable         bool   `json:"retryable"`
			RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
		} `json:"error"`
	}

	resp := jsonError{}
	resp.Error.Code = mfaErr.Code
	resp.Error.Message = mfaErr.Message
	resp.Error.Retryable = mfaErr.Retryable
	if mfaErr.RetryAfter > 0 {
		resp.Error.RetryAfterSeconds = int(mfaErr.RetryAfter.Seconds())
	}

	b, _ := json.Marshal(resp)
	return b
}

func mapError(err error) (Code, string, int) {
	switch {
	case errors.Is(err, ErrNotFound):
		return CodeNotFound, "resource not found", http.StatusNotFound
	case errors.Is(err, ErrAlreadyExists):
		return CodeAlreadyExists, "resource already exists", http.StatusConflict
	case errors.Is(err, ErrInvalidInput):
		return CodeInvalidInput, "invalid input", http.StatusBadRequest
	case errors.Is(err, ErrExpired):
		return CodeExpired, "resource has expired", http.StatusGone
	case errors.Is(err, ErrRateLimited):
		return CodeRateLimited, "rate limit exceeded", http.StatusTooManyRequests
	case errors.Is(err, ErrTOTPNotEnrolled):
		return CodeTOTPNotEnrolled, "TOTP is not enrolled for this user", http.StatusBadRequest
	case errors.Is(err, ErrTOTPAlreadyEnrolled):
		return CodeTOTPAlreadyEnrolled, "TOTP is already enrolled", http.StatusConflict
	case errors.Is(err, ErrInvalidTOTPCode):
		return CodeInvalidTOTPCode, "invalid TOTP code", http.StatusUnauthorized
	case errors.Is(err, ErrTOTPCodeReused):
		return CodeTOTPCodeReused, "this TOTP code has already been used", http.StatusUnauthorized
	case errors.Is(err, ErrTOTPDisabled):
		return CodeTOTPDisabled, "TOTP is disabled", http.StatusForbidden
	case errors.Is(err, ErrNoBackupCodes):
		return CodeNoBackupCodes, "no backup codes configured", http.StatusBadRequest
	case errors.Is(err, ErrInvalidBackupCode):
		return CodeInvalidBackupCode, "invalid backup code", http.StatusUnauthorized
	case errors.Is(err, ErrBackupCodeUsed):
		return CodeBackupCodeUsed, "backup code has already been used", http.StatusUnauthorized
	case errors.Is(err, ErrNoCodesRemaining):
		return CodeNoCodesRemaining, "no backup codes remaining", http.StatusUnauthorized
	case errors.Is(err, ErrSessionNotFound):
		return CodeSessionNotFound, "session not found", http.StatusNotFound
	case errors.Is(err, ErrSessionExpired):
		return CodeSessionExpired, "session has expired", http.StatusUnauthorized
	case errors.Is(err, ErrSessionInvalid):
		return CodeSessionInvalid, "session is invalid", http.StatusUnauthorized
	case errors.Is(err, ErrInvalidTransition):
		return CodeInvalidTransition, "invalid state transition", http.StatusBadRequest
	case errors.Is(err, ErrMFARequired):
		return CodeMFARequired, "MFA verification required", http.StatusForbidden
	case errors.Is(err, ErrMFANotEnabled):
		return CodeMFANotEnabled, "MFA is not enabled", http.StatusBadRequest
	default:
		return "INTERNAL_ERROR", "an internal error occurred", http.StatusInternalServerError
	}
}
