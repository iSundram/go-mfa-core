// Package mfa provides a unified MFA orchestration manager that ties together
// TOTP, WebAuthn, backup codes, SMS, email, push notifications, rate limiting,
// session management, state machine, and recovery into a single, cohesive API.
package mfa

import (
"context"
"fmt"
"log/slog"
"time"

"github.com/iSundram/go-mfa-core/backup"
"github.com/iSundram/go-mfa-core/email"
mfaerrors "github.com/iSundram/go-mfa-core/errors"
"github.com/iSundram/go-mfa-core/metrics"
"github.com/iSundram/go-mfa-core/push"
"github.com/iSundram/go-mfa-core/ratelimit"
"github.com/iSundram/go-mfa-core/recovery"
"github.com/iSundram/go-mfa-core/session"
"github.com/iSundram/go-mfa-core/sms"
"github.com/iSundram/go-mfa-core/state"
"github.com/iSundram/go-mfa-core/storage"
"github.com/iSundram/go-mfa-core/totp"
"github.com/iSundram/go-mfa-core/webauthn"
)

// Method represents an MFA method.
type Method string

// Supported MFA methods.
const (
MethodTOTP       Method = "totp"
MethodWebAuthn   Method = "webauthn"
MethodBackupCode Method = "backup_code"
MethodSMS        Method = "sms"
MethodEmail      Method = "email"
MethodPush       Method = "push"
)

// Manager is the unified MFA orchestrator.
type Manager struct {
storage         storage.Storage
totpManager     *totp.Manager
webauthnManager *webauthn.Manager
backupManager   *backup.Manager
smsManager      *sms.Manager
emailManager    *email.Manager
pushManager     *push.Manager
stateMachine    *state.Machine
sessionManager  *session.Manager
recoveryManager *recovery.Manager
rateLimiter     *ratelimit.Limiter
metrics         *metrics.Collector
defaultMethod   Method
allowedMethods  []Method
requireBackup   bool
maxMethods      int
logger          *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
return func(m *Manager) { m.storage = s }
}

// WithTOTP sets the TOTP manager.
func WithTOTP(t *totp.Manager) Option {
return func(m *Manager) { m.totpManager = t }
}

// WithWebAuthn sets the WebAuthn manager.
func WithWebAuthn(w *webauthn.Manager) Option {
return func(m *Manager) { m.webauthnManager = w }
}

// WithBackupCodes sets the backup code manager.
func WithBackupCodes(b *backup.Manager) Option {
return func(m *Manager) { m.backupManager = b }
}

// WithSMS sets the SMS OTP manager.
func WithSMS(s *sms.Manager) Option {
return func(m *Manager) { m.smsManager = s }
}

// WithEmail sets the email OTP manager.
func WithEmail(e *email.Manager) Option {
return func(m *Manager) { m.emailManager = e }
}

// WithPush sets the push notification manager.
func WithPush(p *push.Manager) Option {
return func(m *Manager) { m.pushManager = p }
}

// WithStateMachine sets the state machine.
func WithStateMachine(sm *state.Machine) Option {
return func(m *Manager) { m.stateMachine = sm }
}

// WithSessionManager sets the session manager.
func WithSessionManager(sm *session.Manager) Option {
return func(m *Manager) { m.sessionManager = sm }
}

// WithRecoveryManager sets the recovery manager.
func WithRecoveryManager(rm *recovery.Manager) Option {
return func(m *Manager) { m.recoveryManager = rm }
}

// WithRateLimiter sets the rate limiter.
func WithRateLimiter(r *ratelimit.Limiter) Option {
return func(m *Manager) { m.rateLimiter = r }
}

// WithMetrics sets the metrics collector.
func WithMetrics(mc *metrics.Collector) Option {
return func(m *Manager) { m.metrics = mc }
}

// WithDefaultMethod sets the default MFA method.
func WithDefaultMethod(method Method) Option {
return func(m *Manager) { m.defaultMethod = method }
}

// WithAllowedMethods sets the allowed MFA methods.
func WithAllowedMethods(methods []Method) Option {
return func(m *Manager) { m.allowedMethods = methods }
}

// WithRequireBackupCodes sets whether backup codes are required when enrolling.
func WithRequireBackupCodes(require bool) Option {
return func(m *Manager) { m.requireBackup = require }
}

// WithMaxMethods sets the maximum number of MFA methods a user can have.
func WithMaxMethods(max int) Option {
return func(m *Manager) { m.maxMethods = max }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
return func(m *Manager) { m.logger = l }
}

// NewManager creates a new unified MFA manager.
func NewManager(opts ...Option) *Manager {
m := &Manager{
defaultMethod: MethodTOTP,
allowedMethods: []Method{
MethodTOTP,
MethodWebAuthn,
MethodBackupCode,
MethodSMS,
MethodEmail,
MethodPush,
},
requireBackup: true,
maxMethods:    3,
logger:        slog.Default(),
}
for _, opt := range opts {
opt(m)
}
return m
}

// HasMFA checks if MFA is set up for a user and returns the enabled methods.
func (m *Manager) HasMFA(ctx context.Context, userID string) (bool, []Method, error) {
var methods []Method

if m.totpManager != nil {
status, err := m.totpManager.Status(ctx, userID)
if err == nil && status.Enrolled && status.Enabled {
methods = append(methods, MethodTOTP)
}
}

if m.webauthnManager != nil {
has, err := m.webauthnManager.HasCredentials(ctx, userID)
if err == nil && has {
methods = append(methods, MethodWebAuthn)
}
}

if m.backupManager != nil {
has, err := m.backupManager.HasCodes(ctx, userID)
if err == nil && has {
remaining, _ := m.backupManager.RemainingCount(ctx, userID)
if remaining > 0 {
methods = append(methods, MethodBackupCode)
}
}
}

return len(methods) > 0, methods, nil
}

// GetAvailableMethods returns the MFA methods available for a user.
func (m *Manager) GetAvailableMethods(ctx context.Context, userID string) ([]Method, error) {
_, methods, err := m.HasMFA(ctx, userID)
return methods, err
}

// EnrollmentOptions configures an MFA enrollment.
type EnrollmentOptions struct {
Method              Method
AccountName         string
GenerateBackupCodes bool
}

// EnrollmentResult contains the result of beginning an MFA enrollment.
type EnrollmentResult struct {
Method         Method                `json:"method"`
TOTPEnrollment *totp.Enrollment      `json:"totp_enrollment,omitempty"`
BackupCodes    *backup.GenerateResult `json:"backup_codes,omitempty"`
}

// BeginEnrollment starts an MFA enrollment for a method.
func (m *Manager) BeginEnrollment(ctx context.Context, userID string, opts EnrollmentOptions) (*EnrollmentResult, error) {
if !m.isMethodAllowed(opts.Method) {
return nil, &mfaerrors.MFAError{
Code:       mfaerrors.CodeInvalidInput,
Message:    fmt.Sprintf("method %s is not allowed", opts.Method),
Cause:      mfaerrors.ErrInvalidInput,
HTTPStatus: 400,
}
}

result := &EnrollmentResult{Method: opts.Method}

switch opts.Method {
case MethodTOTP:
if m.totpManager == nil {
return nil, &mfaerrors.MFAError{
Code:       mfaerrors.CodeInvalidInput,
Message:    "TOTP manager not configured",
Cause:      mfaerrors.ErrInvalidInput,
HTTPStatus: 400,
}
}

enrollment, err := m.totpManager.BeginEnrollment(ctx, userID, totp.EnrollmentOptions{
AccountName: opts.AccountName,
})
if err != nil {
return nil, err
}
result.TOTPEnrollment = enrollment

default:
return nil, &mfaerrors.MFAError{
Code:       mfaerrors.CodeInvalidInput,
Message:    fmt.Sprintf("unsupported enrollment method: %s", opts.Method),
Cause:      mfaerrors.ErrInvalidInput,
HTTPStatus: 400,
}
}

// Generate backup codes if requested
if opts.GenerateBackupCodes && m.backupManager != nil {
codes, err := m.backupManager.Generate(ctx, userID, backup.GenerateOptions{
InvalidateExisting: true,
Reason:             "mfa_enrollment",
})
if err != nil {
m.logger.Warn("failed to generate backup codes during enrollment",
"user_id", userID,
"error", err,
)
} else {
result.BackupCodes = codes
}
}

if m.metrics != nil {
m.metrics.RecordEnrollment(string(opts.Method), true)
}

return result, nil
}

// CompleteEnrollmentOptions configures completing an MFA enrollment.
type CompleteEnrollmentOptions struct {
VerificationCode string
}

// CompleteEnrollment completes an MFA enrollment.
func (m *Manager) CompleteEnrollment(ctx context.Context, userID string, enrollmentToken string, opts CompleteEnrollmentOptions) error {
if m.totpManager == nil {
return mfaerrors.ErrTOTPNotEnrolled
}

err := m.totpManager.CompleteEnrollment(ctx, userID, enrollmentToken, opts.VerificationCode)
if err != nil {
return err
}

// Generate backup codes if required and not yet generated
if m.requireBackup && m.backupManager != nil {
has, _ := m.backupManager.HasCodes(ctx, userID)
if !has {
_, err := m.backupManager.Generate(ctx, userID, backup.GenerateOptions{
Reason: "auto_generated_on_enrollment",
})
if err != nil {
m.logger.Warn("failed to auto-generate backup codes",
"user_id", userID,
"error", err,
)
}
}
}

// Transition state if state machine is configured
if m.stateMachine != nil {
_, _ = m.stateMachine.Transition(ctx, userID, state.TransitionRequest{
ToState: state.MFAEnabled,
Reason:  "enrollment_completed",
Metadata: map[string]string{
"method": string(MethodTOTP),
},
})
}

m.logger.Info("MFA enrollment completed",
"user_id", userID,
"method", MethodTOTP,
)

return nil
}

// VerifyOptions configures an MFA verification.
type VerifyOptions struct {
AllowedMethods  []Method
CreateSession   bool
SessionDuration time.Duration
}

// VerifyResult contains the result of an MFA verification.
type VerifyResult struct {
Verified bool             `json:"verified"`
Method   Method           `json:"method"`
Session  *session.Session `json:"session,omitempty"`
Warnings []string         `json:"warnings,omitempty"`
}

// Verify verifies an MFA code, trying allowed methods.
func (m *Manager) Verify(ctx context.Context, userID string, code string, opts VerifyOptions) (*VerifyResult, error) {
start := time.Now()

// Check rate limit
if m.rateLimiter != nil {
result, err := m.rateLimiter.Check(ctx, ratelimit.CheckOptions{
Key:       fmt.Sprintf("verify:%s", userID),
Limit:     5,
Window:    time.Minute,
Increment: true,
})
if err != nil {
return nil, err
}
if !result.Allowed {
if m.metrics != nil {
m.metrics.RecordRateLimitHit("verify")
}
return nil, mfaerrors.ErrRateLimited
}
}

allowedMethods := opts.AllowedMethods
if len(allowedMethods) == 0 {
allowedMethods = m.allowedMethods
}

var verifiedMethod Method
var warnings []string

// Try each method
for _, method := range allowedMethods {
switch method {
case MethodTOTP:
if m.totpManager != nil {
result, err := m.totpManager.Verify(ctx, userID, code, totp.VerifyOptions{
TrackUsage: true,
})
if err == nil && result.Valid {
verifiedMethod = MethodTOTP
}
}

case MethodBackupCode:
if m.backupManager != nil {
result, err := m.backupManager.Verify(ctx, userID, code, backup.VerifyOptions{
MarkAsUsed:          true,
NormalizeSeparators: true,
})
if err == nil && result.Valid {
verifiedMethod = MethodBackupCode
if result.Warning != "" {
warnings = append(warnings, result.Warning)
}
}
}
}

if verifiedMethod != "" {
break
}
}

duration := time.Since(start)

if verifiedMethod == "" {
if m.metrics != nil {
m.metrics.RecordVerification("unknown", false, duration)
}
m.logger.Warn("MFA verification failed", "user_id", userID)
return &VerifyResult{Verified: false}, mfaerrors.ErrInvalidTOTPCode
}

if m.metrics != nil {
m.metrics.RecordVerification(string(verifiedMethod), true, duration)
}

m.logger.Info("MFA verification successful",
"user_id", userID,
"method", verifiedMethod,
"duration_ms", duration.Milliseconds(),
)

result := &VerifyResult{
Verified: true,
Method:   verifiedMethod,
Warnings: warnings,
}

// Create session if requested
if opts.CreateSession && m.sessionManager != nil {
sess, err := m.sessionManager.CreateMFASession(ctx, userID, session.CreateOptions{
Method:         string(verifiedMethod),
RememberDevice: opts.SessionDuration > 0,
})
if err == nil {
result.Session = sess
}
}

return result, nil
}

// DisableOptions configures disabling a method.
type DisableOptions struct {
RequireVerification bool
VerificationCode    string
}

// DisableMethod disables a specific MFA method for a user.
func (m *Manager) DisableMethod(ctx context.Context, userID string, method Method, opts ...DisableOptions) error {
switch method {
case MethodTOTP:
if m.totpManager != nil {
return m.totpManager.Disable(ctx, userID)
}
case MethodBackupCode:
if m.backupManager != nil {
return m.backupManager.InvalidateAll(ctx, userID)
}
}
return nil
}

// DisableAllMFA disables all MFA methods for a user.
func (m *Manager) DisableAllMFA(ctx context.Context, userID string) error {
if m.totpManager != nil {
_ = m.totpManager.Disable(ctx, userID)
}
if m.backupManager != nil {
_ = m.backupManager.InvalidateAll(ctx, userID)
}

if m.storage != nil {
_ = m.storage.SetMFAState(ctx, userID, &storage.MFAState{
UserID:          userID,
State:           "disabled",
LastStateChange: time.Now(),
})
}

if m.sessionManager != nil {
_ = m.sessionManager.InvalidateAllSessions(ctx, userID, session.InvalidateOptions{
Reason: "mfa_disabled",
})
}

m.logger.Info("all MFA methods disabled", "user_id", userID)
return nil
}

func (m *Manager) isMethodAllowed(method Method) bool {
for _, allowed := range m.allowedMethods {
if allowed == method {
return true
}
}
return false
}
