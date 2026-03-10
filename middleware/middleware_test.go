package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type mockMFAChecker struct {
	hasMFA  bool
	methods []string
}

func (m *mockMFAChecker) HasMFA(_ context.Context, _ string) (bool, []string, error) {
	return m.hasMFA, m.methods, nil
}

type mockSessionValidator struct {
	valid    bool
	elevated bool
	until    time.Time
}

func (m *mockSessionValidator) ValidateSession(_ context.Context, _ string) (bool, error) {
	return m.valid, nil
}

func (m *mockSessionValidator) IsElevated(_ context.Context, _ string) (bool, time.Time, error) {
	return m.elevated, m.until, nil
}

func TestRequireMFA_NoUser(t *testing.T) {
	checker := &mockMFAChecker{hasMFA: true}
	handler := RequireMFA(checker, Options{
		ExtractUserID: func(r *http.Request) string { return "" },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestRequireMFA_NoMFAConfigured(t *testing.T) {
	checker := &mockMFAChecker{hasMFA: false}
	handler := RequireMFA(checker, Options{
		ExtractUserID: func(r *http.Request) string { return "user1" },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestRequireMFA_NoSession(t *testing.T) {
	checker := &mockMFAChecker{hasMFA: true, methods: []string{"totp"}}
	handler := RequireMFA(checker, Options{
		ExtractUserID:    func(r *http.Request) string { return "user1" },
		ExtractSessionID: func(r *http.Request) string { return "" },
		RedirectURL:      "",
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRequireMFA_WithSession(t *testing.T) {
	checker := &mockMFAChecker{hasMFA: true}
	handler := RequireMFA(checker, Options{
		ExtractUserID:    func(r *http.Request) string { return "user1" },
		ExtractSessionID: func(r *http.Request) string { return "session123" },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestRequireMFA_Redirect(t *testing.T) {
	checker := &mockMFAChecker{hasMFA: true}
	handler := RequireMFA(checker, Options{
		ExtractUserID:    func(r *http.Request) string { return "user1" },
		ExtractSessionID: func(r *http.Request) string { return "" },
		RedirectURL:      "/auth/mfa",
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/dashboard", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusTemporaryRedirect)
	}
	if loc := rec.Header().Get("Location"); loc != "/auth/mfa" {
		t.Errorf("Location = %q, want %q", loc, "/auth/mfa")
	}
}

func TestRequireStepUp_NoSession(t *testing.T) {
	validator := &mockSessionValidator{}
	handler := RequireStepUp(validator, StepUpOptions{
		ExtractSessionID: func(r *http.Request) string { return "" },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/sensitive", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRequireStepUp_NotElevated(t *testing.T) {
	validator := &mockSessionValidator{elevated: false}
	handler := RequireStepUp(validator, StepUpOptions{
		ExtractSessionID: func(r *http.Request) string { return "session123" },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/sensitive", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRequireStepUp_Elevated(t *testing.T) {
	validator := &mockSessionValidator{
		elevated: true,
		until:    time.Now().Add(5 * time.Minute),
	}
	handler := RequireStepUp(validator, StepUpOptions{
		ExtractSessionID: func(r *http.Request) string { return "session123" },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/sensitive", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()
	if opts.SessionKey != "mfa_session" {
		t.Errorf("SessionKey = %q, want %q", opts.SessionKey, "mfa_session")
	}
	if opts.CookieName != "mfa_session_id" {
		t.Errorf("CookieName = %q, want %q", opts.CookieName, "mfa_session_id")
	}
	if !opts.CookieSecure {
		t.Error("CookieSecure should be true")
	}
	if !opts.CookieHTTPOnly {
		t.Error("CookieHTTPOnly should be true")
	}

	// Test extractors
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-User-ID", "user1")
	if opts.ExtractUserID(req) != "user1" {
		t.Error("ExtractUserID should extract from X-User-ID header")
	}

	req.Header.Set("X-MFA-Session", "sess1")
	if opts.ExtractSessionID(req) != "sess1" {
		t.Error("ExtractSessionID should extract from X-MFA-Session header")
	}
}
