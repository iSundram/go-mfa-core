// Package push provides push notification-based MFA for the MFA library.
// It defines a provider interface for push delivery and manages challenge lifecycle.
package push

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Platform represents a mobile platform.
type Platform string

const (
	PlatformIOS     Platform = "ios"
	PlatformAndroid Platform = "android"
	PlatformWeb     Platform = "web"
)

// Action represents a user's response to a push challenge.
type Action string

const (
	ActionApprove Action = "approved"
	ActionDeny    Action = "denied"
)

// Status constants for push challenges.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
)

// Provider is the interface that push notification delivery backends must implement.
type Provider interface {
	Send(ctx context.Context, deviceToken string, title string, body string, data map[string]string) error
}

// MockProvider is a mock push provider for testing.
type MockProvider struct {
	SentNotifications []SentNotification
}

// SentNotification represents a sent push notification.
type SentNotification struct {
	DeviceToken string
	Title       string
	Body        string
	Data        map[string]string
	SentAt      time.Time
}

// Send records the notification for testing.
func (p *MockProvider) Send(_ context.Context, deviceToken string, title string, body string, data map[string]string) error {
	p.SentNotifications = append(p.SentNotifications, SentNotification{
		DeviceToken: deviceToken,
		Title:       title,
		Body:        body,
		Data:        data,
		SentAt:      time.Now(),
	})
	return nil
}

// Manager handles push MFA lifecycle.
type Manager struct {
	storage         storage.Storage
	provider        Provider
	challengeExpiry time.Duration
	title           string
	body            string
	logger          *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithProvider sets the push notification provider.
func WithProvider(p Provider) Option {
	return func(m *Manager) { m.provider = p }
}

// WithChallengeExpiry sets the challenge expiry duration.
func WithChallengeExpiry(d time.Duration) Option {
	return func(m *Manager) { m.challengeExpiry = d }
}

// WithTitle sets the notification title.
func WithTitle(t string) Option {
	return func(m *Manager) { m.title = t }
}

// WithBody sets the notification body template.
func WithBody(b string) Option {
	return func(m *Manager) { m.body = b }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new push MFA manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		challengeExpiry: 60 * time.Second,
		title:           "Login Request",
		body:            "Tap to approve login request",
		logger:          slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// ChallengeOptions configures a push challenge.
type ChallengeOptions struct {
	DeviceToken string `json:"device_token"`
	DeviceInfo  string `json:"device_info,omitempty"`
	IPAddress   string `json:"ip_address,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// ChallengeResult contains the result of sending a push challenge.
type ChallengeResult struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

// SendChallenge sends a push challenge to the user's device.
func (m *Manager) SendChallenge(ctx context.Context, userID string, opts ChallengeOptions) (*ChallengeResult, error) {
	if m.provider == nil {
		return nil, fmt.Errorf("push provider not configured")
	}

	challengeID, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, fmt.Errorf("generating challenge ID: %w", err)
	}

	now := time.Now()
	expiresAt := now.Add(m.challengeExpiry)

	challenge := &storage.PushChallenge{
		ID:         challengeID,
		UserID:     userID,
		Status:     StatusPending,
		DeviceInfo: opts.DeviceInfo,
		IPAddress:  opts.IPAddress,
		Reason:     opts.Reason,
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
	}

	if err := m.storage.StorePushChallenge(ctx, challenge); err != nil {
		return nil, fmt.Errorf("storing challenge: %w", err)
	}

	// Send push notification
	data := map[string]string{
		"challenge_id": challengeID,
		"type":         "mfa_challenge",
	}
	if err := m.provider.Send(ctx, opts.DeviceToken, m.title, m.body, data); err != nil {
		return nil, fmt.Errorf("sending push notification: %w", err)
	}

	m.logger.Info("push challenge sent",
		"user_id", userID,
		"challenge_id", challengeID,
	)

	return &ChallengeResult{
		ID:        challengeID,
		ExpiresAt: expiresAt,
		Status:    StatusPending,
	}, nil
}

// GetChallengeStatus returns the current status of a push challenge.
func (m *Manager) GetChallengeStatus(ctx context.Context, challengeID string) (*ChallengeResult, error) {
	challenge, err := m.storage.GetPushChallenge(ctx, challengeID)
	if err != nil {
		return nil, mfaerrors.ErrChallengeNotFound
	}

	status := challenge.Status
	if time.Now().After(challenge.ExpiresAt) && status == StatusPending {
		status = StatusExpired
		_ = m.storage.UpdatePushChallengeStatus(ctx, challengeID, StatusExpired)
	}

	return &ChallengeResult{
		ID:        challengeID,
		ExpiresAt: challenge.ExpiresAt,
		Status:    status,
	}, nil
}

// Response represents a user's response to a push challenge.
type Response struct {
	Action Action `json:"action"`
}

// RespondToChallenge processes a user's response to a push challenge.
func (m *Manager) RespondToChallenge(ctx context.Context, challengeID string, resp Response) error {
	challenge, err := m.storage.GetPushChallenge(ctx, challengeID)
	if err != nil {
		return mfaerrors.ErrChallengeNotFound
	}

	if time.Now().After(challenge.ExpiresAt) {
		_ = m.storage.UpdatePushChallengeStatus(ctx, challengeID, StatusExpired)
		return mfaerrors.ErrChallengeExpired
	}

	if challenge.Status != StatusPending {
		return mfaerrors.ErrInvalidInput
	}

	status := string(resp.Action)
	if err := m.storage.UpdatePushChallengeStatus(ctx, challengeID, status); err != nil {
		return fmt.Errorf("updating challenge status: %w", err)
	}

	m.logger.Info("push challenge responded",
		"challenge_id", challengeID,
		"action", string(resp.Action),
	)

	return nil
}

// WaitOptions configures waiting for a push response.
type WaitOptions struct {
	Timeout      time.Duration `json:"timeout"`
	PollInterval time.Duration `json:"poll_interval"`
}

// WaitForResponse polls for a push challenge response.
func (m *Manager) WaitForResponse(ctx context.Context, challengeID string, opts WaitOptions) (*ChallengeResult, error) {
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = m.challengeExpiry
	}
	pollInterval := opts.PollInterval
	if pollInterval == 0 {
		pollInterval = 2 * time.Second
	}

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		result, err := m.GetChallengeStatus(ctx, challengeID)
		if err != nil {
			return nil, err
		}

		if result.Status != StatusPending {
			return result, nil
		}

		time.Sleep(pollInterval)
	}

	// Expired
	_ = m.storage.UpdatePushChallengeStatus(ctx, challengeID, StatusExpired)
	return &ChallengeResult{
		ID:     challengeID,
		Status: StatusExpired,
	}, mfaerrors.ErrChallengeExpired
}
