// Package totp provides TOTP (Time-based One-Time Password) implementation
// with replay protection and lifecycle management.
package totp

import (
	"context"
	"encoding/base32"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/mfatesting"
	"github.com/iSundram/go-mfa-core/storage"
)

// Algorithm represents the hash algorithm used for TOTP generation.
type Algorithm = mfacrypto.Algorithm

// Algorithm constants.
const (
	SHA1   = mfacrypto.AlgorithmSHA1
	SHA256 = mfacrypto.AlgorithmSHA256
	SHA512 = mfacrypto.AlgorithmSHA512
)

// Manager handles TOTP lifecycle management.
type Manager struct {
	storage          storage.Storage
	issuer           string
	algorithm        Algorithm
	digits           int
	period           int
	skew             int
	secretLength     int
	replayProtection bool
	replayWindow     time.Duration
	clock            mfatesting.Clock
	logger           *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithIssuer sets the TOTP issuer name.
func WithIssuer(issuer string) Option {
	return func(m *Manager) { m.issuer = issuer }
}

// WithAlgorithm sets the hash algorithm.
func WithAlgorithm(alg Algorithm) Option {
	return func(m *Manager) { m.algorithm = alg }
}

// WithDigits sets the number of digits in the TOTP code.
func WithDigits(digits int) Option {
	return func(m *Manager) { m.digits = digits }
}

// WithPeriod sets the TOTP period in seconds.
func WithPeriod(period int) Option {
	return func(m *Manager) { m.period = period }
}

// WithSkew sets the allowed time drift windows.
func WithSkew(skew int) Option {
	return func(m *Manager) { m.skew = skew }
}

// WithSecretLength sets the secret key length in bytes.
func WithSecretLength(length int) Option {
	return func(m *Manager) { m.secretLength = length }
}

// WithReplayProtection enables or disables replay protection.
func WithReplayProtection(enabled bool) Option {
	return func(m *Manager) { m.replayProtection = enabled }
}

// WithReplayWindow sets the replay protection window duration.
func WithReplayWindow(d time.Duration) Option {
	return func(m *Manager) { m.replayWindow = d }
}

// WithClock sets a custom clock (useful for testing).
func WithClock(c mfatesting.Clock) Option {
	return func(m *Manager) { m.clock = c }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new TOTP manager with the given options.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		issuer:           "MyApp",
		algorithm:        SHA1,
		digits:           6,
		period:           30,
		skew:             1,
		secretLength:     20,
		replayProtection: true,
		replayWindow:     2 * time.Minute,
		clock:            mfatesting.RealClock{},
		logger:           slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// EnrollmentOptions configures a TOTP enrollment.
type EnrollmentOptions struct {
	AccountName string
	Issuer      string
	Algorithm   Algorithm
	Digits      int
	Period      int
}

// Enrollment contains the result of beginning a TOTP enrollment.
type Enrollment struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioning_uri"`
	EnrollmentToken string `json:"enrollment_token"`
	Algorithm       string `json:"algorithm"`
	Digits          int    `json:"digits"`
	Period          int    `json:"period"`
}

// BeginEnrollment starts a TOTP enrollment for a user.
func (m *Manager) BeginEnrollment(ctx context.Context, userID string, opts EnrollmentOptions) (*Enrollment, error) {
	// Check if already enrolled
	existing, err := m.storage.GetTOTPSecret(ctx, userID)
	if err == nil && existing != nil && existing.Verified {
		return nil, mfaerrors.ErrTOTPAlreadyEnrolled
	}

	// Apply defaults from manager
	algorithm := m.algorithm
	if opts.Algorithm != "" {
		algorithm = opts.Algorithm
	}
	digits := m.digits
	if opts.Digits > 0 {
		digits = opts.Digits
	}
	period := m.period
	if opts.Period > 0 {
		period = opts.Period
	}
	issuer := m.issuer
	if opts.Issuer != "" {
		issuer = opts.Issuer
	}
	accountName := opts.AccountName
	if accountName == "" {
		accountName = userID
	}

	// Generate secret
	secret, err := mfacrypto.RandomBase32(m.secretLength)
	if err != nil {
		return nil, fmt.Errorf("generating secret: %w", err)
	}

	// Generate enrollment token
	token, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, fmt.Errorf("generating enrollment token: %w", err)
	}

	// Build provisioning URI
	uri := buildProvisioningURI(issuer, accountName, secret, algorithm, digits, period)

	// Store the secret (unverified)
	totpSecret := &storage.TOTPSecret{
		UserID:    userID,
		Secret:    secret,
		Algorithm: string(algorithm),
		Digits:    digits,
		Period:    period,
		Issuer:    issuer,
		Account:   accountName,
		Enabled:   false,
		Verified:  false,
		CreatedAt: m.clock.Now(),
	}
	if err := m.storage.StoreTOTPSecret(ctx, userID, totpSecret); err != nil {
		return nil, fmt.Errorf("storing secret: %w", err)
	}

	// Store enrollment token in MFA state
	if err := m.storage.SetMFAState(ctx, userID, &storage.MFAState{
		UserID:          userID,
		State:           "enrollment_pending",
		LastStateChange: m.clock.Now(),
		Metadata: map[string]string{
			"enrollment_token": token,
		},
	}); err != nil {
		return nil, fmt.Errorf("storing enrollment state: %w", err)
	}

	m.logger.Info("TOTP enrollment started",
		"user_id", userID,
		"algorithm", string(algorithm),
		"digits", digits,
	)

	return &Enrollment{
		Secret:          secret,
		ProvisioningURI: uri,
		EnrollmentToken: token,
		Algorithm:       string(algorithm),
		Digits:          digits,
		Period:          period,
	}, nil
}

// CompleteEnrollment completes the TOTP enrollment after user verification.
func (m *Manager) CompleteEnrollment(ctx context.Context, userID string, enrollmentToken string, verificationCode string) error {
	// Verify enrollment token
	state, err := m.storage.GetMFAState(ctx, userID)
	if err != nil {
		return fmt.Errorf("getting enrollment state: %w", err)
	}
	if state.State != "enrollment_pending" {
		return mfaerrors.ErrTOTPNotEnrolled
	}
	storedToken := state.Metadata["enrollment_token"]
	if !mfacrypto.ConstantTimeEqual(storedToken, enrollmentToken) {
		return mfaerrors.ErrInvalidInput
	}

	// Verify the TOTP code
	secret, err := m.storage.GetTOTPSecret(ctx, userID)
	if err != nil {
		return fmt.Errorf("getting secret: %w", err)
	}

	if !m.validateCode(secret, verificationCode) {
		return mfaerrors.ErrInvalidTOTPCode
	}

	// Mark as verified and enabled
	secret.Verified = true
	secret.Enabled = true
	if err := m.storage.StoreTOTPSecret(ctx, userID, secret); err != nil {
		return fmt.Errorf("updating secret: %w", err)
	}

	// Update state
	if err := m.storage.SetMFAState(ctx, userID, &storage.MFAState{
		UserID:          userID,
		State:           "enabled",
		Methods:         []string{"totp"},
		LastStateChange: m.clock.Now(),
	}); err != nil {
		return fmt.Errorf("updating state: %w", err)
	}

	m.logger.Info("TOTP enrollment completed", "user_id", userID)
	return nil
}

// VerifyOptions configures a TOTP verification.
type VerifyOptions struct {
	AllowRecoveryCode bool
	TrackUsage        bool
}

// VerifyResult contains the result of a TOTP verification.
type VerifyResult struct {
	Valid      bool      `json:"valid"`
	Method     string    `json:"method"` // "totp" or "recovery_code"
	UsedAt     time.Time `json:"used_at"`
	TimeWindow int64     `json:"time_window"`
}

// Verify verifies a TOTP code with replay protection.
func (m *Manager) Verify(ctx context.Context, userID string, code string, opts VerifyOptions) (*VerifyResult, error) {
	secret, err := m.storage.GetTOTPSecret(ctx, userID)
	if err != nil {
		return nil, mfaerrors.ErrTOTPNotEnrolled
	}
	if !secret.Enabled || !secret.Verified {
		return nil, mfaerrors.ErrTOTPDisabled
	}

	now := m.clock.Now()
	period := int64(secret.Period)
	currentWindow := now.Unix() / period

	// Try each window within the allowed skew
	for offset := -m.skew; offset <= m.skew; offset++ {
		window := currentWindow + int64(offset)
		expectedCode := m.generateCode(secret, window)

		if mfacrypto.ConstantTimeEqual(code, expectedCode) {
			// Check replay protection
			if m.replayProtection {
				used, err := m.storage.IsCodeUsed(ctx, userID, code, window)
				if err != nil {
					return nil, fmt.Errorf("checking replay: %w", err)
				}
				if used {
					m.logger.Warn("TOTP replay attack detected",
						"user_id", userID,
						"window", window,
					)
					return nil, mfaerrors.ErrTOTPCodeReused
				}

				// Mark code as used
				if err := m.storage.MarkCodeUsed(ctx, userID, code, window, m.replayWindow); err != nil {
					return nil, fmt.Errorf("marking code used: %w", err)
				}
			}

			// Update last used time
			if opts.TrackUsage {
				secret.LastUsed = now
				_ = m.storage.StoreTOTPSecret(ctx, userID, secret)
			}

			m.logger.Info("TOTP verification successful",
				"user_id", userID,
				"window_offset", offset,
			)

			return &VerifyResult{
				Valid:      true,
				Method:     "totp",
				UsedAt:     now,
				TimeWindow: window,
			}, nil
		}
	}

	m.logger.Warn("TOTP verification failed", "user_id", userID)
	return &VerifyResult{Valid: false}, mfaerrors.ErrInvalidTOTPCode
}

// Status represents the TOTP enrollment status for a user.
type Status struct {
	Enrolled  bool      `json:"enrolled"`
	Enabled   bool      `json:"enabled"`
	Verified  bool      `json:"verified"`
	LastUsed  time.Time `json:"last_used,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Status returns the TOTP status for a user.
func (m *Manager) Status(ctx context.Context, userID string) (*Status, error) {
	secret, err := m.storage.GetTOTPSecret(ctx, userID)
	if err != nil {
		return &Status{Enrolled: false, Enabled: false}, nil
	}
	return &Status{
		Enrolled:  true,
		Enabled:   secret.Enabled,
		Verified:  secret.Verified,
		LastUsed:  secret.LastUsed,
		CreatedAt: secret.CreatedAt,
	}, nil
}

// Disable disables TOTP for a user.
func (m *Manager) Disable(ctx context.Context, userID string) error {
	secret, err := m.storage.GetTOTPSecret(ctx, userID)
	if err != nil {
		return mfaerrors.ErrTOTPNotEnrolled
	}
	secret.Enabled = false
	if err := m.storage.StoreTOTPSecret(ctx, userID, secret); err != nil {
		return fmt.Errorf("disabling TOTP: %w", err)
	}

	m.logger.Info("TOTP disabled", "user_id", userID)
	return nil
}

// GenerateCode generates a TOTP code for the current time (useful for testing).
func (m *Manager) GenerateCode(secret string) (string, error) {
	decoded, err := mfacrypto.DecodeBase32Secret(secret)
	if err != nil {
		return "", err
	}
	now := m.clock.Now()
	window := now.Unix() / int64(m.period)
	return mfacrypto.TOTP(decoded, uint64(window), m.digits, m.algorithm), nil
}

func (m *Manager) generateCode(secret *storage.TOTPSecret, window int64) string {
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret.Secret)
	if err != nil {
		return ""
	}
	return mfacrypto.TOTP(decoded, uint64(window), secret.Digits, Algorithm(secret.Algorithm))
}

func (m *Manager) validateCode(secret *storage.TOTPSecret, code string) bool {
	now := m.clock.Now()
	period := int64(secret.Period)
	currentWindow := now.Unix() / period

	for offset := -m.skew; offset <= m.skew; offset++ {
		window := currentWindow + int64(offset)
		expected := m.generateCode(secret, window)
		if mfacrypto.ConstantTimeEqual(code, expected) {
			return true
		}
	}
	return false
}

func buildProvisioningURI(issuer, accountName, secret string, algorithm Algorithm, digits, period int) string {
	u := &url.URL{
		Scheme: "otpauth",
		Host:   "totp",
		Path:   fmt.Sprintf("/%s:%s", url.PathEscape(issuer), url.PathEscape(accountName)),
	}
	q := u.Query()
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", string(algorithm))
	q.Set("digits", fmt.Sprintf("%d", digits))
	q.Set("period", fmt.Sprintf("%d", period))
	u.RawQuery = q.Encode()
	return u.String()
}
