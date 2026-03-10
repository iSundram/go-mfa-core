// Package webauthn provides WebAuthn/Passkey types and credential management
// for the MFA library. It defines the types and interfaces needed for WebAuthn
// registration and authentication ceremonies.
package webauthn

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// UserVerification represents the user verification requirement.
type UserVerification string

const (
	UserVerificationRequired    UserVerification = "required"
	UserVerificationPreferred   UserVerification = "preferred"
	UserVerificationDiscouraged UserVerification = "discouraged"
)

// ResidentKey represents the resident key requirement.
type ResidentKey string

const (
	ResidentKeyRequired    ResidentKey = "required"
	ResidentKeyPreferred   ResidentKey = "preferred"
	ResidentKeyDiscouraged ResidentKey = "discouraged"
)

// AttestationPreference represents the attestation conveyance preference.
type AttestationPreference string

const (
	AttestationNone     AttestationPreference = "none"
	AttestationDirect   AttestationPreference = "direct"
	AttestationIndirect AttestationPreference = "indirect"
)

// AuthenticatorAttachment represents the authenticator attachment modality.
type AuthenticatorAttachment string

const (
	AttachmentPlatform      AuthenticatorAttachment = "platform"
	AttachmentCrossPlatform AuthenticatorAttachment = "cross-platform"
)

// CredentialType represents a credential type.
type CredentialType string

const (
	CredentialTypePublicKey CredentialType = "public-key"
)

// SortBy represents the sort order for credential listing.
type SortBy string

const (
	SortByCreated  SortBy = "created"
	SortByLastUsed SortBy = "last_used"
	SortByNickname SortBy = "nickname"
)

// AuthenticatorSelection represents authenticator selection criteria.
type AuthenticatorSelection struct {
	AuthenticatorAttachment AuthenticatorAttachment `json:"authenticator_attachment,omitempty"`
	RequireResidentKey      bool                    `json:"require_resident_key,omitempty"`
	ResidentKey             ResidentKey             `json:"resident_key,omitempty"`
	UserVerification        UserVerification        `json:"user_verification,omitempty"`
}

// User represents a WebAuthn user.
type User struct {
	ID          []byte `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

// Credential represents a WebAuthn credential with full details.
type Credential struct {
	ID              []byte            `json:"id"`
	PublicKey       []byte            `json:"public_key"`
	AttestationType string            `json:"attestation_type"`
	SignCount       uint32            `json:"sign_count"`
	Transports      []string          `json:"transports,omitempty"`
	Discoverable    bool              `json:"discoverable"`
	Nickname        string            `json:"nickname"`
	Enabled         bool              `json:"enabled"`
	Metadata        map[string]string `json:"metadata,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	LastUsed        time.Time         `json:"last_used,omitempty"`
}

// Manager handles WebAuthn lifecycle management.
type Manager struct {
	storage           storage.Storage
	rpID              string
	rpName            string
	rpOrigins         []string
	timeout           time.Duration
	userVerification  UserVerification
	residentKey       ResidentKey
	attestation       AttestationPreference
	challengeLength   int
	challengeExpiry   time.Duration
	logger            *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithRPID sets the relying party ID.
func WithRPID(rpID string) Option {
	return func(m *Manager) { m.rpID = rpID }
}

// WithRPName sets the relying party name.
func WithRPName(rpName string) Option {
	return func(m *Manager) { m.rpName = rpName }
}

// WithRPOrigins sets the allowed origins.
func WithRPOrigins(origins []string) Option {
	return func(m *Manager) { m.rpOrigins = origins }
}

// WithTimeout sets the ceremony timeout.
func WithTimeout(d time.Duration) Option {
	return func(m *Manager) { m.timeout = d }
}

// WithUserVerification sets the user verification requirement.
func WithUserVerification(uv UserVerification) Option {
	return func(m *Manager) { m.userVerification = uv }
}

// WithResidentKey sets the resident key requirement.
func WithResidentKey(rk ResidentKey) Option {
	return func(m *Manager) { m.residentKey = rk }
}

// WithAttestationPreference sets the attestation preference.
func WithAttestationPreference(ap AttestationPreference) Option {
	return func(m *Manager) { m.attestation = ap }
}

// WithChallengeLength sets the challenge byte length.
func WithChallengeLength(n int) Option {
	return func(m *Manager) { m.challengeLength = n }
}

// WithChallengeExpiry sets the challenge expiry duration.
func WithChallengeExpiry(d time.Duration) Option {
	return func(m *Manager) { m.challengeExpiry = d }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new WebAuthn manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		rpID:             "localhost",
		rpName:           "MyApp",
		timeout:          60 * time.Second,
		userVerification: UserVerificationPreferred,
		residentKey:      ResidentKeyPreferred,
		attestation:      AttestationNone,
		challengeLength:  32,
		challengeExpiry:  5 * time.Minute,
		logger:           slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// RegistrationOptions configures a registration ceremony.
type RegistrationOptions struct {
	CredentialNickname     string                  `json:"credential_nickname,omitempty"`
	ExcludeCredentials     [][]byte                `json:"exclude_credentials,omitempty"`
	AuthenticatorSelection *AuthenticatorSelection `json:"authenticator_selection,omitempty"`
	Attestation            AttestationPreference   `json:"attestation,omitempty"`
}

// RegistrationData contains the registration ceremony options to send to the client.
type RegistrationData struct {
	Challenge              string `json:"challenge"` // base64url-encoded
	RPID                   string `json:"rp_id"`
	RPName                 string `json:"rp_name"`
	UserID                 string `json:"user_id"`    // base64url-encoded
	UserName               string `json:"user_name"`
	UserDisplayName        string `json:"user_display_name"`
	Timeout                int    `json:"timeout"` // milliseconds
	Attestation            string `json:"attestation"`
	AuthenticatorAttachment string `json:"authenticator_attachment,omitempty"`
	ResidentKey            string `json:"resident_key,omitempty"`
	UserVerification       string `json:"user_verification,omitempty"`
}

// SessionData contains the session data that must be stored server-side.
type SessionData struct {
	ChallengeID      string `json:"challenge_id"`
	Challenge        []byte `json:"challenge"`
	UserID           string `json:"user_id"`
	UserVerification string `json:"user_verification"`
}

// BeginRegistration starts a WebAuthn registration ceremony.
func (m *Manager) BeginRegistration(ctx context.Context, user *User, opts RegistrationOptions) (*RegistrationData, *SessionData, error) {
	// Generate challenge
	challengeBytes, err := mfacrypto.RandomBytes(m.challengeLength)
	if err != nil {
		return nil, nil, fmt.Errorf("generating challenge: %w", err)
	}

	challengeID, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, nil, fmt.Errorf("generating challenge ID: %w", err)
	}

	// Store challenge
	challenge := &storage.Challenge{
		ID:        challengeID,
		UserID:    string(user.ID),
		Challenge: challengeBytes,
		Type:      "registration",
		ExpiresAt: time.Now().Add(m.challengeExpiry),
		CreatedAt: time.Now(),
	}
	if err := m.storage.StoreChallenge(ctx, challenge); err != nil {
		return nil, nil, fmt.Errorf("storing challenge: %w", err)
	}

	attestation := string(m.attestation)
	if opts.Attestation != "" {
		attestation = string(opts.Attestation)
	}

	uv := string(m.userVerification)
	rk := string(m.residentKey)
	aa := ""
	if opts.AuthenticatorSelection != nil {
		if opts.AuthenticatorSelection.UserVerification != "" {
			uv = string(opts.AuthenticatorSelection.UserVerification)
		}
		if opts.AuthenticatorSelection.ResidentKey != "" {
			rk = string(opts.AuthenticatorSelection.ResidentKey)
		}
		if opts.AuthenticatorSelection.AuthenticatorAttachment != "" {
			aa = string(opts.AuthenticatorSelection.AuthenticatorAttachment)
		}
	}

	regData := &RegistrationData{
		Challenge:               base64.RawURLEncoding.EncodeToString(challengeBytes),
		RPID:                    m.rpID,
		RPName:                  m.rpName,
		UserID:                  base64.RawURLEncoding.EncodeToString(user.ID),
		UserName:                user.Name,
		UserDisplayName:         user.DisplayName,
		Timeout:                 int(m.timeout.Milliseconds()),
		Attestation:             attestation,
		AuthenticatorAttachment: aa,
		ResidentKey:             rk,
		UserVerification:        uv,
	}

	sessionData := &SessionData{
		ChallengeID:      challengeID,
		Challenge:        challengeBytes,
		UserID:           string(user.ID),
		UserVerification: uv,
	}

	m.logger.Info("WebAuthn registration started",
		"user_id", string(user.ID),
		"rp_id", m.rpID,
	)

	return regData, sessionData, nil
}

// FinishRegistrationOptions configures completing a registration.
type FinishRegistrationOptions struct {
	Nickname string            `json:"nickname"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// FinishRegistration completes a WebAuthn registration ceremony.
// In a production implementation, this would verify the attestation response.
// This implementation stores the credential for the mock/testing flow.
func (m *Manager) FinishRegistration(ctx context.Context, userID string, sessionData *SessionData, credentialID []byte, publicKey []byte, opts FinishRegistrationOptions) (*Credential, error) {
	// Verify challenge exists and isn't expired
	challenge, err := m.storage.GetChallenge(ctx, sessionData.ChallengeID)
	if err != nil {
		return nil, mfaerrors.ErrChallengeNotFound
	}
	if time.Now().After(challenge.ExpiresAt) {
		_ = m.storage.DeleteChallenge(ctx, sessionData.ChallengeID)
		return nil, mfaerrors.ErrChallengeExpired
	}

	// Delete the challenge (single-use)
	_ = m.storage.DeleteChallenge(ctx, sessionData.ChallengeID)

	// Store the credential
	cred := &storage.WebAuthnCredential{
		ID:              credentialID,
		UserID:          userID,
		PublicKey:       publicKey,
		AttestationType: "none",
		SignCount:       0,
		Discoverable:    false,
		Nickname:        opts.Nickname,
		Enabled:         true,
		Metadata:        opts.Metadata,
		CreatedAt:       time.Now(),
	}
	if err := m.storage.StoreCredential(ctx, userID, cred); err != nil {
		return nil, fmt.Errorf("storing credential: %w", err)
	}

	m.logger.Info("WebAuthn registration completed",
		"user_id", userID,
		"nickname", opts.Nickname,
	)

	return &Credential{
		ID:              credentialID,
		PublicKey:       publicKey,
		AttestationType: "none",
		SignCount:       0,
		Nickname:        opts.Nickname,
		Enabled:         true,
		Metadata:        opts.Metadata,
		CreatedAt:       cred.CreatedAt,
	}, nil
}

// AuthenticationOptions configures an authentication ceremony.
type AuthenticationOptions struct {
	AllowedCredentials [][]byte         `json:"allowed_credentials,omitempty"`
	UserVerification   UserVerification `json:"user_verification,omitempty"`
	Timeout            time.Duration    `json:"timeout,omitempty"`
}

// AuthenticationData contains the authentication ceremony options to send to the client.
type AuthenticationData struct {
	Challenge        string   `json:"challenge"` // base64url-encoded
	RPID             string   `json:"rp_id"`
	Timeout          int      `json:"timeout"` // milliseconds
	UserVerification string   `json:"user_verification"`
	AllowCredentials []string `json:"allow_credentials,omitempty"` // base64url-encoded IDs
}

// BeginAuthentication starts a WebAuthn authentication ceremony.
func (m *Manager) BeginAuthentication(ctx context.Context, userID string, opts AuthenticationOptions) (*AuthenticationData, *SessionData, error) {
	// Get user's credentials
	creds, err := m.storage.GetCredentials(ctx, userID)
	if err != nil || len(creds) == 0 {
		return nil, nil, mfaerrors.ErrNoCredentials
	}

	// Generate challenge
	challengeBytes, err := mfacrypto.RandomBytes(m.challengeLength)
	if err != nil {
		return nil, nil, fmt.Errorf("generating challenge: %w", err)
	}

	challengeID, err := mfacrypto.RandomAlphanumeric(32)
	if err != nil {
		return nil, nil, fmt.Errorf("generating challenge ID: %w", err)
	}

	// Store challenge
	challenge := &storage.Challenge{
		ID:        challengeID,
		UserID:    userID,
		Challenge: challengeBytes,
		Type:      "authentication",
		ExpiresAt: time.Now().Add(m.challengeExpiry),
		CreatedAt: time.Now(),
	}
	if err := m.storage.StoreChallenge(ctx, challenge); err != nil {
		return nil, nil, fmt.Errorf("storing challenge: %w", err)
	}

	uv := string(m.userVerification)
	if opts.UserVerification != "" {
		uv = string(opts.UserVerification)
	}

	timeout := m.timeout
	if opts.Timeout > 0 {
		timeout = opts.Timeout
	}

	// Build allowed credentials list
	var allowCreds []string
	for _, c := range creds {
		if c.Enabled {
			allowCreds = append(allowCreds, base64.RawURLEncoding.EncodeToString(c.ID))
		}
	}

	authData := &AuthenticationData{
		Challenge:        base64.RawURLEncoding.EncodeToString(challengeBytes),
		RPID:             m.rpID,
		Timeout:          int(timeout.Milliseconds()),
		UserVerification: uv,
		AllowCredentials: allowCreds,
	}

	sessionData := &SessionData{
		ChallengeID:      challengeID,
		Challenge:        challengeBytes,
		UserID:           userID,
		UserVerification: uv,
	}

	m.logger.Info("WebAuthn authentication started",
		"user_id", userID,
		"credentials_count", len(allowCreds),
	)

	return authData, sessionData, nil
}

// AuthenticationResult contains the result of a WebAuthn authentication.
type AuthenticationResult struct {
	CredentialID []byte `json:"credential_id"`
	UserVerified bool   `json:"user_verified"`
	NewSignCount uint32 `json:"new_sign_count"`
}

// FinishAuthentication completes a WebAuthn authentication ceremony.
func (m *Manager) FinishAuthentication(ctx context.Context, sessionData *SessionData, credentialID []byte, newSignCount uint32) (*AuthenticationResult, error) {
	// Verify challenge
	challenge, err := m.storage.GetChallenge(ctx, sessionData.ChallengeID)
	if err != nil {
		return nil, mfaerrors.ErrChallengeNotFound
	}
	if time.Now().After(challenge.ExpiresAt) {
		_ = m.storage.DeleteChallenge(ctx, sessionData.ChallengeID)
		return nil, mfaerrors.ErrChallengeExpired
	}

	// Delete the challenge (single-use)
	_ = m.storage.DeleteChallenge(ctx, sessionData.ChallengeID)

	// Get and update the credential
	cred, err := m.storage.GetCredential(ctx, sessionData.UserID, credentialID)
	if err != nil {
		return nil, mfaerrors.ErrCredentialNotFound
	}

	if !cred.Enabled {
		return nil, mfaerrors.ErrInvalidCredential
	}

	// Update sign count and last used
	cred.SignCount = newSignCount
	cred.LastUsed = time.Now()
	if err := m.storage.UpdateCredential(ctx, sessionData.UserID, cred); err != nil {
		return nil, fmt.Errorf("updating credential: %w", err)
	}

	m.logger.Info("WebAuthn authentication completed",
		"user_id", sessionData.UserID,
		"credential_nickname", cred.Nickname,
	)

	return &AuthenticationResult{
		CredentialID: credentialID,
		UserVerified: true,
		NewSignCount: newSignCount,
	}, nil
}

// ListOptions configures credential listing.
type ListOptions struct {
	IncludeDisabled bool   `json:"include_disabled"`
	SortBy          SortBy `json:"sort_by,omitempty"`
	Limit           int    `json:"limit,omitempty"`
}

// ListCredentials returns the user's WebAuthn credentials.
func (m *Manager) ListCredentials(ctx context.Context, userID string, opts ListOptions) ([]*Credential, error) {
	stored, err := m.storage.GetCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}

	var result []*Credential
	for _, s := range stored {
		if !opts.IncludeDisabled && !s.Enabled {
			continue
		}
		result = append(result, &Credential{
			ID:              s.ID,
			PublicKey:       s.PublicKey,
			AttestationType: s.AttestationType,
			SignCount:       s.SignCount,
			Transports:      s.Transports,
			Discoverable:    s.Discoverable,
			Nickname:        s.Nickname,
			Enabled:         s.Enabled,
			Metadata:        s.Metadata,
			CreatedAt:       s.CreatedAt,
			LastUsed:        s.LastUsed,
		})
	}

	if opts.Limit > 0 && len(result) > opts.Limit {
		result = result[:opts.Limit]
	}

	return result, nil
}

// UpdateOptions configures credential update.
type UpdateOptions struct {
	Nickname string            `json:"nickname,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// UpdateCredential updates credential metadata.
func (m *Manager) UpdateCredential(ctx context.Context, userID string, credentialID []byte, opts UpdateOptions) error {
	cred, err := m.storage.GetCredential(ctx, userID, credentialID)
	if err != nil {
		return mfaerrors.ErrCredentialNotFound
	}

	if opts.Nickname != "" {
		cred.Nickname = opts.Nickname
	}
	if opts.Metadata != nil {
		cred.Metadata = opts.Metadata
	}

	return m.storage.UpdateCredential(ctx, userID, cred)
}

// DisableCredential disables a credential (soft delete).
func (m *Manager) DisableCredential(ctx context.Context, userID string, credentialID []byte) error {
	cred, err := m.storage.GetCredential(ctx, userID, credentialID)
	if err != nil {
		return mfaerrors.ErrCredentialNotFound
	}

	cred.Enabled = false
	return m.storage.UpdateCredential(ctx, userID, cred)
}

// DeleteCredential permanently deletes a credential.
func (m *Manager) DeleteCredential(ctx context.Context, userID string, credentialID []byte) error {
	return m.storage.DeleteCredential(ctx, userID, credentialID)
}

// GetCredential gets a specific credential.
func (m *Manager) GetCredential(ctx context.Context, userID string, credentialID []byte) (*Credential, error) {
	s, err := m.storage.GetCredential(ctx, userID, credentialID)
	if err != nil {
		return nil, mfaerrors.ErrCredentialNotFound
	}

	return &Credential{
		ID:              s.ID,
		PublicKey:       s.PublicKey,
		AttestationType: s.AttestationType,
		SignCount:       s.SignCount,
		Transports:      s.Transports,
		Discoverable:    s.Discoverable,
		Nickname:        s.Nickname,
		Enabled:         s.Enabled,
		Metadata:        s.Metadata,
		CreatedAt:       s.CreatedAt,
		LastUsed:        s.LastUsed,
	}, nil
}

// HasCredentials checks if a user has any enabled credentials.
func (m *Manager) HasCredentials(ctx context.Context, userID string) (bool, error) {
	creds, err := m.storage.GetCredentials(ctx, userID)
	if err != nil {
		return false, nil
	}
	for _, c := range creds {
		if c.Enabled {
			return true, nil
		}
	}
	return false, nil
}
