// Package ratelimit provides rate limiting implementations for the MFA library.
package ratelimit

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Algorithm represents the rate limiting algorithm to use.
type Algorithm string

const (
	SlidingWindow Algorithm = "sliding_window"
	FixedWindow   Algorithm = "fixed_window"
)

// Scope represents the scope of a rate limit.
type Scope string

const (
	ScopeUser  Scope = "user"
	ScopeIP    Scope = "ip"
	ScopePhone Scope = "phone"
	ScopeEmail Scope = "email"
)

// Limiter implements rate limiting using a storage backend.
type Limiter struct {
	storage   storage.Storage
	algorithm Algorithm
	keyPrefix string
	logger    *slog.Logger
}

// Option configures a Limiter.
type Option func(*Limiter)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(l *Limiter) { l.storage = s }
}

// WithAlgorithm sets the rate limiting algorithm.
func WithAlgorithm(alg Algorithm) Option {
	return func(l *Limiter) { l.algorithm = alg }
}

// WithKeyPrefix sets the key prefix for rate limit counters.
func WithKeyPrefix(prefix string) Option {
	return func(l *Limiter) { l.keyPrefix = prefix }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(lim *Limiter) { lim.logger = l }
}

// NewLimiter creates a new rate limiter.
func NewLimiter(opts ...Option) *Limiter {
	l := &Limiter{
		algorithm: SlidingWindow,
		keyPrefix: "mfa:",
		logger:    slog.Default(),
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// CheckOptions configures a rate limit check.
type CheckOptions struct {
	Key       string
	Limit     int64
	Window    time.Duration
	Increment bool
}

// CheckResult contains the result of a rate limit check.
type CheckResult struct {
	Allowed    bool          `json:"allowed"`
	Remaining  int64         `json:"remaining"`
	ResetAt    time.Time     `json:"reset_at"`
	RetryAfter time.Duration `json:"retry_after"`
}

// Check checks a rate limit, optionally incrementing the counter.
func (l *Limiter) Check(ctx context.Context, opts CheckOptions) (*CheckResult, error) {
	key := l.keyPrefix + opts.Key

	current, err := l.storage.GetCounter(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("getting counter: %w", err)
	}

	now := time.Now()
	resetAt := now.Add(opts.Window)

	if current >= opts.Limit {
		l.logger.Warn("rate limit exceeded",
			"key", opts.Key,
			"current", current,
			"limit", opts.Limit,
		)
		return &CheckResult{
			Allowed:    false,
			Remaining:  0,
			ResetAt:    resetAt,
			RetryAfter: opts.Window,
		}, &mfaerrors.MFAError{
			Code:       mfaerrors.CodeRateLimited,
			Message:    "rate limit exceeded",
			Cause:      mfaerrors.ErrRateLimited,
			Retryable:  true,
			RetryAfter: opts.Window,
			HTTPStatus: 429,
		}
	}

	if opts.Increment {
		newCount, err := l.storage.IncrementCounter(ctx, key, opts.Window)
		if err != nil {
			return nil, fmt.Errorf("incrementing counter: %w", err)
		}

		if newCount > opts.Limit {
			return &CheckResult{
				Allowed:    false,
				Remaining:  0,
				ResetAt:    resetAt,
				RetryAfter: opts.Window,
			}, &mfaerrors.MFAError{
				Code:       mfaerrors.CodeRateLimited,
				Message:    "rate limit exceeded",
				Cause:      mfaerrors.ErrRateLimited,
				Retryable:  true,
				RetryAfter: opts.Window,
				HTTPStatus: 429,
			}
		}

		return &CheckResult{
			Allowed:   true,
			Remaining: opts.Limit - newCount,
			ResetAt:   resetAt,
		}, nil
	}

	return &CheckResult{
		Allowed:   true,
		Remaining: opts.Limit - current,
		ResetAt:   resetAt,
	}, nil
}

// Increment manually increments a rate limit counter.
func (l *Limiter) Increment(ctx context.Context, key string, window time.Duration) error {
	fullKey := l.keyPrefix + key
	_, err := l.storage.IncrementCounter(ctx, fullKey, window)
	return err
}

// Reset resets a rate limit counter.
func (l *Limiter) Reset(ctx context.Context, key string) error {
	fullKey := l.keyPrefix + key
	return l.storage.ResetCounter(ctx, fullKey)
}

// Status returns the current status of a rate limit.
func (l *Limiter) Status(ctx context.Context, key string) (int64, error) {
	fullKey := l.keyPrefix + key
	return l.storage.GetCounter(ctx, fullKey)
}

// Limit represents a rate limit configuration.
type Limit struct {
	Count  int64
	Window time.Duration
	Scope  Scope
}

// MFALimiterOptions configures pre-built MFA rate limiters.
type MFALimiterOptions struct {
	TOTPAttempts       Limit
	BackupCodeAttempts Limit
}

// MFALimiters returns pre-configured rate limiters for common MFA operations.
func MFALimiters(store storage.Storage, opts MFALimiterOptions) map[string]*Limiter {
	limiters := make(map[string]*Limiter)

	if opts.TOTPAttempts.Count > 0 {
		limiters["totp"] = NewLimiter(
			WithStorage(store),
			WithKeyPrefix("mfa:totp:"),
		)
	}

	if opts.BackupCodeAttempts.Count > 0 {
		limiters["backup"] = NewLimiter(
			WithStorage(store),
			WithKeyPrefix("mfa:backup:"),
		)
	}

	return limiters
}
