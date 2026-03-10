// Package email provides email-based OTP verification for the MFA library.
// It defines a provider interface for email delivery and manages OTP lifecycle.
package email

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Purpose represents the purpose of an email OTP.
type Purpose string

const (
	PurposeLogin         Purpose = "login"
	PurposeEnrollment    Purpose = "enrollment"
	PurposeEmailVerify   Purpose = "email_verify"
	PurposePasswordReset Purpose = "password_reset"
)

// Format represents the OTP code format.
type Format string

const (
	FormatNumeric      Format = "numeric"
	FormatAlphanumeric Format = "alphanumeric"
)

// Provider is the interface that email delivery backends must implement.
type Provider interface {
	Send(ctx context.Context, to string, subject string, body string) error
}

// MockProvider is a mock email provider for testing.
type MockProvider struct {
	SentEmails []SentEmail
}

// SentEmail represents a sent email.
type SentEmail struct {
	To      string
	Subject string
	Body    string
	SentAt  time.Time
}

// Send records the email for testing.
func (p *MockProvider) Send(_ context.Context, to string, subject string, body string) error {
	p.SentEmails = append(p.SentEmails, SentEmail{
		To:      to,
		Subject: subject,
		Body:    body,
		SentAt:  time.Now(),
	})
	return nil
}

// Template represents an email template.
type Template struct {
	Subject string `json:"subject"`
	HTML    string `json:"html,omitempty"`
	Text    string `json:"text"`
}

// Templates holds email templates for different purposes.
type Templates struct {
	OTP Template `json:"otp"`
}

// Manager handles email OTP lifecycle.
type Manager struct {
	storage     storage.Storage
	provider    Provider
	codeLength  int
	format      Format
	expiry      time.Duration
	maxAttempts int
	fromAddress string
	fromName    string
	templates   Templates
	logger      *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithProvider sets the email delivery provider.
func WithProvider(p Provider) Option {
	return func(m *Manager) { m.provider = p }
}

// WithCodeLength sets the OTP code length.
func WithCodeLength(n int) Option {
	return func(m *Manager) { m.codeLength = n }
}

// WithCodeFormat sets the OTP code format.
func WithCodeFormat(f Format) Option {
	return func(m *Manager) { m.format = f }
}

// WithExpiry sets the OTP expiry duration.
func WithExpiry(d time.Duration) Option {
	return func(m *Manager) { m.expiry = d }
}

// WithMaxAttempts sets the max verification attempts.
func WithMaxAttempts(n int) Option {
	return func(m *Manager) { m.maxAttempts = n }
}

// WithFromAddress sets the from email address.
func WithFromAddress(addr string) Option {
	return func(m *Manager) { m.fromAddress = addr }
}

// WithFromName sets the from name.
func WithFromName(name string) Option {
	return func(m *Manager) { m.fromName = name }
}

// WithTemplates sets email templates.
func WithTemplates(t Templates) Option {
	return func(m *Manager) { m.templates = t }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new email OTP manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		codeLength:  6,
		format:      FormatNumeric,
		expiry:      15 * time.Minute,
		maxAttempts: 5,
		fromAddress: "noreply@example.com",
		fromName:    "MyApp Security",
		templates: Templates{
			OTP: Template{
				Subject: "Your verification code",
				Text:    "Your verification code is: {{code}}. Valid for {{expiry}} minutes.",
			},
		},
		logger: slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// SendOptions configures OTP sending.
type SendOptions struct {
	Purpose   Purpose `json:"purpose"`
	Language  string  `json:"language,omitempty"`
	IPAddress string  `json:"ip_address,omitempty"`
}

// SendResult contains the result of sending an OTP.
type SendResult struct {
	Sent              bool      `json:"sent"`
	ExpiresAt         time.Time `json:"expires_at"`
	RemainingAttempts int       `json:"remaining_attempts"`
}

// Send sends an OTP to the given email address.
func (m *Manager) Send(ctx context.Context, userID string, emailAddress string, opts SendOptions) (*SendResult, error) {
	if !isValidEmail(emailAddress) {
		return nil, mfaerrors.ErrInvalidEmail
	}

	if m.provider == nil {
		return nil, fmt.Errorf("email provider not configured")
	}

	// Generate OTP code
	var code string
	var err error
	switch m.format {
	case FormatAlphanumeric:
		code, err = mfacrypto.RandomAlphanumeric(m.codeLength)
	default:
		code, err = mfacrypto.RandomNumeric(m.codeLength)
	}
	if err != nil {
		return nil, fmt.Errorf("generating OTP: %w", err)
	}

	otpID, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, fmt.Errorf("generating OTP ID: %w", err)
	}

	now := time.Now()
	expiresAt := now.Add(m.expiry)

	// Hash the code before storing
	h := sha256.Sum256([]byte(code))
	codeHash := hex.EncodeToString(h[:])

	otp := &storage.OTPRecord{
		ID:          otpID,
		UserID:      userID,
		Destination: emailAddress,
		Code:        codeHash,
		Purpose:     string(opts.Purpose),
		Attempts:    0,
		MaxAttempts: m.maxAttempts,
		Used:        false,
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
	}

	if err := m.storage.StoreOTP(ctx, otp); err != nil {
		return nil, fmt.Errorf("storing OTP: %w", err)
	}

	// Build message
	subject := m.templates.OTP.Subject
	body := m.buildMessage(code)

	// Send via provider
	if err := m.provider.Send(ctx, emailAddress, subject, body); err != nil {
		return nil, fmt.Errorf("sending email: %w", err)
	}

	m.logger.Info("email OTP sent",
		"user_id", userID,
		"purpose", string(opts.Purpose),
	)

	return &SendResult{
		Sent:              true,
		ExpiresAt:         expiresAt,
		RemainingAttempts: m.maxAttempts,
	}, nil
}

// VerifyOptions configures OTP verification.
type VerifyOptions struct {
	Purpose    Purpose `json:"purpose"`
	MarkAsUsed bool    `json:"mark_as_used"`
}

// VerifyResult contains the result of an OTP verification.
type VerifyResult struct {
	Valid             bool      `json:"valid"`
	UsedAt            time.Time `json:"used_at"`
	AttemptsRemaining int       `json:"attempts_remaining"`
}

// Verify verifies an email OTP.
func (m *Manager) Verify(ctx context.Context, userID string, emailAddress string, code string, opts VerifyOptions) (*VerifyResult, error) {
	otp, err := m.storage.GetOTP(ctx, userID, emailAddress, string(opts.Purpose))
	if err != nil {
		return nil, mfaerrors.ErrOTPInvalid
	}

	if otp.Used {
		return nil, mfaerrors.ErrOTPInvalid
	}

	if time.Now().After(otp.ExpiresAt) {
		return nil, mfaerrors.ErrOTPExpired
	}

	if otp.Attempts >= otp.MaxAttempts {
		return nil, mfaerrors.ErrMaxAttemptsExceeded
	}

	// Hash the provided code and compare
	h := sha256.Sum256([]byte(code))
	codeHash := hex.EncodeToString(h[:])

	if !mfacrypto.ConstantTimeEqual(codeHash, otp.Code) {
		_ = m.storage.IncrementOTPAttempts(ctx, otp.ID)
		remaining := otp.MaxAttempts - otp.Attempts - 1
		m.logger.Warn("email OTP verification failed",
			"user_id", userID,
			"remaining_attempts", remaining,
		)
		return &VerifyResult{
			Valid:             false,
			AttemptsRemaining: remaining,
		}, mfaerrors.ErrOTPInvalid
	}

	now := time.Now()
	if opts.MarkAsUsed {
		_ = m.storage.MarkOTPUsed(ctx, otp.ID)
	}

	m.logger.Info("email OTP verified",
		"user_id", userID,
		"purpose", string(opts.Purpose),
	)

	return &VerifyResult{
		Valid:             true,
		UsedAt:            now,
		AttemptsRemaining: otp.MaxAttempts - otp.Attempts,
	}, nil
}

func (m *Manager) buildMessage(code string) string {
	msg := m.templates.OTP.Text
	msg = strings.ReplaceAll(msg, "{{code}}", code)
	msg = strings.ReplaceAll(msg, "{{expiry}}", fmt.Sprintf("%d", int(m.expiry.Minutes())))
	return msg
}

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

func isValidEmail(email string) bool {
	return emailRegex.MatchString(email)
}
