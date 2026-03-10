// Package sms provides SMS-based OTP verification for the MFA library.
// It defines a provider interface for SMS delivery and manages OTP lifecycle.
package sms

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

// Purpose represents the purpose of an SMS OTP.
type Purpose string

const (
	PurposeLogin          Purpose = "login"
	PurposeEnrollment     Purpose = "enrollment"
	PurposePhoneVerify    Purpose = "phone_verify"
	PurposePasswordReset  Purpose = "password_reset"
)

// Format represents the OTP code format.
type Format string

const (
	FormatNumeric      Format = "numeric"
	FormatAlphanumeric Format = "alphanumeric"
)

// Provider is the interface that SMS delivery backends must implement.
type Provider interface {
	Send(ctx context.Context, phoneNumber string, message string) (messageID string, err error)
}

// MockProvider is a mock SMS provider for testing.
type MockProvider struct {
	SentMessages []SentMessage
}

// SentMessage represents a sent SMS message.
type SentMessage struct {
	PhoneNumber string
	Message     string
	SentAt      time.Time
}

// Send records the message for testing.
func (p *MockProvider) Send(_ context.Context, phoneNumber string, message string) (string, error) {
	msgID, _ := mfacrypto.RandomAlphanumeric(16)
	p.SentMessages = append(p.SentMessages, SentMessage{
		PhoneNumber: phoneNumber,
		Message:     message,
		SentAt:      time.Now(),
	})
	return msgID, nil
}

// Manager handles SMS OTP lifecycle.
type Manager struct {
	storage         storage.Storage
	provider        Provider
	codeLength      int
	format          Format
	expiry          time.Duration
	maxAttempts     int
	messageTemplate string
	logger          *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithProvider sets the SMS delivery provider.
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

// WithMessageTemplate sets the SMS message template.
func WithMessageTemplate(t string) Option {
	return func(m *Manager) { m.messageTemplate = t }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new SMS OTP manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		codeLength:      6,
		format:          FormatNumeric,
		expiry:          10 * time.Minute,
		maxAttempts:     3,
		messageTemplate: "Your verification code is: {{code}}. Valid for {{expiry}} minutes.",
		logger:          slog.Default(),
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
	Sent              bool       `json:"sent"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RemainingAttempts int        `json:"remaining_attempts"`
	MessageID         string     `json:"message_id,omitempty"`
}

// Send sends an OTP to the given phone number.
func (m *Manager) Send(ctx context.Context, userID string, phoneNumber string, opts SendOptions) (*SendResult, error) {
	if !isValidPhoneNumber(phoneNumber) {
		return nil, mfaerrors.ErrInvalidPhoneNumber
	}

	if m.provider == nil {
		return nil, fmt.Errorf("SMS provider not configured")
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
		Destination: phoneNumber,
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
	message := m.buildMessage(code)

	// Send via provider
	messageID, err := m.provider.Send(ctx, phoneNumber, message)
	if err != nil {
		return nil, fmt.Errorf("sending SMS: %w", err)
	}

	m.logger.Info("SMS OTP sent",
		"user_id", userID,
		"purpose", string(opts.Purpose),
	)

	return &SendResult{
		Sent:              true,
		ExpiresAt:         expiresAt,
		RemainingAttempts: m.maxAttempts,
		MessageID:         messageID,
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

// Verify verifies an SMS OTP.
func (m *Manager) Verify(ctx context.Context, userID string, phoneNumber string, code string, opts VerifyOptions) (*VerifyResult, error) {
	otp, err := m.storage.GetOTP(ctx, userID, phoneNumber, string(opts.Purpose))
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
		m.logger.Warn("SMS OTP verification failed",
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

	m.logger.Info("SMS OTP verified",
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
	msg := m.messageTemplate
	msg = strings.ReplaceAll(msg, "{{code}}", code)
	msg = strings.ReplaceAll(msg, "{{expiry}}", fmt.Sprintf("%d", int(m.expiry.Minutes())))
	return msg
}

var phoneRegex = regexp.MustCompile(`^\+?[1-9]\d{6,14}$`)

func isValidPhoneNumber(phone string) bool {
	return phoneRegex.MatchString(phone)
}
