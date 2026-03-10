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
	ErrTOTPNotEnrolled     = errors.New("TOTP not enrolled")
	ErrTOTPAlreadyEnrolled = errors.New("TOTP already enrolled")
	ErrInvalidTOTPCode     = errors.New("invalid TOTP code")
	ErrTOTPCodeReused      = errors.New("TOTP code already used")
	ErrTOTPDisabled        = errors.New("TOTP disabled")

	// WebAuthn
	ErrNoCredentials          = errors.New("no credentials registered")
	ErrCredentialNotFound     = errors.New("credential not found")
	ErrInvalidCredential      = errors.New("invalid credential")
	ErrChallengeExpired       = errors.New("challenge expired")
	ErrChallengeNotFound      = errors.New("challenge not found")
	ErrUserVerificationFailed = errors.New("user verification failed")
	ErrSignCountMismatch      = errors.New("sign count mismatch (possible cloned authenticator)")

	// Backup Codes
	ErrNoBackupCodes     = errors.New("no backup codes")
	ErrInvalidBackupCode = errors.New("invalid backup code")
	ErrBackupCodeUsed    = errors.New("backup code already used")
	ErrNoCodesRemaining  = errors.New("no backup codes remaining")

	// SMS/Email
	ErrInvalidPhoneNumber  = errors.New("invalid phone number")
	ErrInvalidEmail        = errors.New("invalid email")
	ErrOTPExpired          = errors.New("OTP expired")
	ErrOTPInvalid          = errors.New("invalid OTP")
	ErrMaxAttemptsExceeded = errors.New("max attempts exceeded")

	// Session
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionExpired  = errors.New("session expired")
	ErrSessionInvalid  = errors.New("session invalid")
	ErrDeviceMismatch  = errors.New("device mismatch")
	ErrIPMismatch      = errors.New("IP mismatch")

	// Recovery
	ErrRecoveryInProgress = errors.New("recovery already in progress")
	ErrRecoveryExpired    = errors.New("recovery flow expired")
	ErrRecoveryLocked     = errors.New("recovery locked (too many attempts)")

	// State
	ErrInvalidTransition = errors.New("invalid state transition")
	ErrMFARequired       = errors.New("MFA required")
	ErrMFANotEnabled     = errors.New("MFA not enabled")
)

// Code represents a machine-readable error code.
type Code string

// Error codes.
const (
	CodeNotFound            Code = "NOT_FOUND"
	CodeAlreadyExists       Code = "ALREADY_EXISTS"
	CodeInvalidInput        Code = "INVALID_INPUT"
	CodeExpired             Code = "EXPIRED"
	CodeRateLimited         Code = "RATE_LIMITED"
	CodeTOTPNotEnrolled     Code = "TOTP_NOT_ENROLLED"
	CodeTOTPAlreadyEnrolled Code = "TOTP_ALREADY_ENROLLED"
	CodeInvalidTOTPCode     Code = "INVALID_TOTP_CODE"
	CodeTOTPCodeReused      Code = "TOTP_CODE_REUSED"
	CodeTOTPDisabled        Code = "TOTP_DISABLED"
	CodeNoCredentials       Code = "NO_CREDENTIALS"
	CodeCredentialNotFound  Code = "CREDENTIAL_NOT_FOUND"
	CodeInvalidCredential   Code = "INVALID_CREDENTIAL"
	CodeChallengeExpired    Code = "CHALLENGE_EXPIRED"
	CodeChallengeNotFound   Code = "CHALLENGE_NOT_FOUND"
	CodeUserVerifyFailed    Code = "USER_VERIFICATION_FAILED"
	CodeSignCountMismatch   Code = "SIGN_COUNT_MISMATCH"
	CodeNoBackupCodes       Code = "NO_BACKUP_CODES"
	CodeInvalidBackupCode   Code = "INVALID_BACKUP_CODE"
	CodeBackupCodeUsed      Code = "BACKUP_CODE_USED"
	CodeNoCodesRemaining    Code = "NO_CODES_REMAINING"
	CodeInvalidPhoneNumber  Code = "INVALID_PHONE_NUMBER"
	CodeInvalidEmail        Code = "INVALID_EMAIL"
	CodeOTPExpired          Code = "OTP_EXPIRED"
	CodeOTPInvalid          Code = "OTP_INVALID"
	CodeMaxAttemptsExceeded Code = "MAX_ATTEMPTS_EXCEEDED"
	CodeSessionNotFound     Code = "SESSION_NOT_FOUND"
	CodeSessionExpired      Code = "SESSION_EXPIRED"
	CodeSessionInvalid      Code = "SESSION_INVALID"
	CodeDeviceMismatch      Code = "DEVICE_MISMATCH"
	CodeIPMismatch          Code = "IP_MISMATCH"
	CodeRecoveryInProgress  Code = "RECOVERY_IN_PROGRESS"
	CodeRecoveryExpired     Code = "RECOVERY_EXPIRED"
	CodeRecoveryLocked      Code = "RECOVERY_LOCKED"
	CodeInvalidTransition   Code = "INVALID_TRANSITION"
	CodeMFARequired         Code = "MFA_REQUIRED"
	CodeMFANotEnabled       Code = "MFA_NOT_ENABLED"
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
	case errors.Is(err, ErrNoCredentials):
		return CodeNoCredentials, "no credentials registered", http.StatusBadRequest
	case errors.Is(err, ErrCredentialNotFound):
		return CodeCredentialNotFound, "credential not found", http.StatusNotFound
	case errors.Is(err, ErrInvalidCredential):
		return CodeInvalidCredential, "invalid credential", http.StatusUnauthorized
	case errors.Is(err, ErrChallengeExpired):
		return CodeChallengeExpired, "challenge has expired", http.StatusGone
	case errors.Is(err, ErrChallengeNotFound):
		return CodeChallengeNotFound, "challenge not found", http.StatusNotFound
	case errors.Is(err, ErrUserVerificationFailed):
		return CodeUserVerifyFailed, "user verification failed", http.StatusUnauthorized
	case errors.Is(err, ErrSignCountMismatch):
		return CodeSignCountMismatch, "sign count mismatch", http.StatusUnauthorized
	case errors.Is(err, ErrNoBackupCodes):
		return CodeNoBackupCodes, "no backup codes configured", http.StatusBadRequest
	case errors.Is(err, ErrInvalidBackupCode):
		return CodeInvalidBackupCode, "invalid backup code", http.StatusUnauthorized
	case errors.Is(err, ErrBackupCodeUsed):
		return CodeBackupCodeUsed, "backup code has already been used", http.StatusUnauthorized
	case errors.Is(err, ErrNoCodesRemaining):
		return CodeNoCodesRemaining, "no backup codes remaining", http.StatusUnauthorized
	case errors.Is(err, ErrInvalidPhoneNumber):
		return CodeInvalidPhoneNumber, "invalid phone number", http.StatusBadRequest
	case errors.Is(err, ErrInvalidEmail):
		return CodeInvalidEmail, "invalid email address", http.StatusBadRequest
	case errors.Is(err, ErrOTPExpired):
		return CodeOTPExpired, "OTP has expired", http.StatusGone
	case errors.Is(err, ErrOTPInvalid):
		return CodeOTPInvalid, "invalid OTP", http.StatusUnauthorized
	case errors.Is(err, ErrMaxAttemptsExceeded):
		return CodeMaxAttemptsExceeded, "max verification attempts exceeded", http.StatusTooManyRequests
	case errors.Is(err, ErrSessionNotFound):
		return CodeSessionNotFound, "session not found", http.StatusNotFound
	case errors.Is(err, ErrSessionExpired):
		return CodeSessionExpired, "session has expired", http.StatusUnauthorized
	case errors.Is(err, ErrSessionInvalid):
		return CodeSessionInvalid, "session is invalid", http.StatusUnauthorized
	case errors.Is(err, ErrDeviceMismatch):
		return CodeDeviceMismatch, "device fingerprint mismatch", http.StatusUnauthorized
	case errors.Is(err, ErrIPMismatch):
		return CodeIPMismatch, "IP address mismatch", http.StatusUnauthorized
	case errors.Is(err, ErrRecoveryInProgress):
		return CodeRecoveryInProgress, "recovery already in progress", http.StatusConflict
	case errors.Is(err, ErrRecoveryExpired):
		return CodeRecoveryExpired, "recovery flow has expired", http.StatusGone
	case errors.Is(err, ErrRecoveryLocked):
		return CodeRecoveryLocked, "recovery locked due to too many attempts", http.StatusTooManyRequests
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
