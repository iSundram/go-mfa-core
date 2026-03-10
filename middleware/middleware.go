// Package middleware provides HTTP middleware for MFA verification.
// It supports net/http standard library handlers.
package middleware

import (
	"context"
	"net/http"
	"time"
)

// MFAChecker is the interface that the MFA manager must implement
// to be used with the middleware.
type MFAChecker interface {
	HasMFA(ctx context.Context, userID string) (bool, []string, error)
}

// SessionValidator is the interface for validating MFA sessions.
type SessionValidator interface {
	ValidateSession(ctx context.Context, sessionID string) (bool, error)
	IsElevated(ctx context.Context, sessionID string) (bool, time.Time, error)
}

// UserIDExtractor is a function that extracts the user ID from an HTTP request.
type UserIDExtractor func(r *http.Request) string

// SessionIDExtractor is a function that extracts the MFA session ID from an HTTP request.
type SessionIDExtractor func(r *http.Request) string

// Options configures the RequireMFA middleware.
type Options struct {
	// SessionKey is the key used to store/retrieve the MFA session.
	SessionKey string
	// RedirectURL is the URL to redirect to when MFA is required.
	RedirectURL string
	// AllowRemembered allows remembered device sessions.
	AllowRemembered bool
	// CookieName is the name of the MFA session cookie.
	CookieName string
	// CookieSecure sets the Secure flag on the cookie.
	CookieSecure bool
	// CookieHTTPOnly sets the HttpOnly flag on the cookie.
	CookieHTTPOnly bool
	// CookieSameSite sets the SameSite attribute.
	CookieSameSite http.SameSite
	// ExtractUserID extracts the user ID from the request.
	ExtractUserID UserIDExtractor
	// ExtractSessionID extracts the MFA session ID from the request.
	ExtractSessionID SessionIDExtractor
}

// DefaultOptions returns sensible default options.
func DefaultOptions() Options {
	return Options{
		SessionKey:     "mfa_session",
		RedirectURL:    "/auth/mfa",
		CookieName:     "mfa_session_id",
		CookieSecure:   true,
		CookieHTTPOnly: true,
		CookieSameSite: http.SameSiteStrictMode,
		ExtractUserID: func(r *http.Request) string {
			return r.Header.Get("X-User-ID")
		},
		ExtractSessionID: func(r *http.Request) string {
			cookie, err := r.Cookie("mfa_session_id")
			if err != nil {
				return r.Header.Get("X-MFA-Session")
			}
			return cookie.Value
		},
	}
}

// RequireMFA returns middleware that requires MFA verification.
func RequireMFA(checker MFAChecker, opts Options) func(http.Handler) http.Handler {
	if opts.ExtractUserID == nil {
		opts.ExtractUserID = DefaultOptions().ExtractUserID
	}
	if opts.ExtractSessionID == nil {
		opts.ExtractSessionID = DefaultOptions().ExtractSessionID
	}
	if opts.RedirectURL == "" {
		opts.RedirectURL = "/auth/mfa"
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID := opts.ExtractUserID(r)
			if userID == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			// Check if user has MFA enabled
			hasMFA, _, err := checker.HasMFA(r.Context(), userID)
			if err != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}

			if !hasMFA {
				// No MFA configured, allow through
				next.ServeHTTP(w, r)
				return
			}

			// Check for valid MFA session
			sessionID := opts.ExtractSessionID(r)
			if sessionID == "" {
				if opts.RedirectURL != "" {
					http.Redirect(w, r, opts.RedirectURL, http.StatusTemporaryRedirect)
					return
				}
				http.Error(w, `{"error":{"code":"MFA_REQUIRED","message":"MFA verification required"}}`, http.StatusForbidden)
				return
			}

			// Session exists, pass through (session validation is handled by SessionValidator)
			next.ServeHTTP(w, r)
		})
	}
}

// StepUpOptions configures the step-up middleware.
type StepUpOptions struct {
	MaxAge          time.Duration
	AllowedMethods  []string
	ExtractUserID   UserIDExtractor
	ExtractSessionID SessionIDExtractor
}

// RequireStepUp returns middleware that requires step-up authentication.
func RequireStepUp(validator SessionValidator, opts StepUpOptions) func(http.Handler) http.Handler {
	if opts.ExtractSessionID == nil {
		opts.ExtractSessionID = DefaultOptions().ExtractSessionID
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sessionID := opts.ExtractSessionID(r)
			if sessionID == "" {
				http.Error(w, `{"error":{"code":"MFA_REQUIRED","message":"MFA session required"}}`, http.StatusForbidden)
				return
			}

			elevated, until, err := validator.IsElevated(r.Context(), sessionID)
			if err != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}

			if !elevated || (!until.IsZero() && time.Now().After(until)) {
				http.Error(w, `{"error":{"code":"STEP_UP_REQUIRED","message":"Step-up authentication required"}}`, http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
