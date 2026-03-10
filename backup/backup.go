// Package backup provides backup code generation, hashing, and verification.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	mfacrypto "github.com/iSundram/go-mfa-core/crypto"
	mfaerrors "github.com/iSundram/go-mfa-core/errors"
	"github.com/iSundram/go-mfa-core/storage"
)

// Format represents the format of generated backup codes.
type Format string

const (
	FormatAlphanumeric Format = "alphanumeric"
	FormatNumeric      Format = "numeric"
	FormatHex          Format = "hex"
)

// Manager handles backup code lifecycle management.
type Manager struct {
	storage    storage.Storage
	codeCount  int
	codeLength int
	format     Format
	groupSize  int
	separator  string
	singleUse  bool
	regenThreshold int
	logger     *slog.Logger
}

// Option configures a Manager.
type Option func(*Manager)

// WithStorage sets the storage backend.
func WithStorage(s storage.Storage) Option {
	return func(m *Manager) { m.storage = s }
}

// WithCodeCount sets the number of backup codes to generate.
func WithCodeCount(n int) Option {
	return func(m *Manager) { m.codeCount = n }
}

// WithCodeLength sets the length of each backup code.
func WithCodeLength(n int) Option {
	return func(m *Manager) { m.codeLength = n }
}

// WithCodeFormat sets the code format.
func WithCodeFormat(f Format) Option {
	return func(m *Manager) { m.format = f }
}

// WithGroupSize sets the group size for display formatting.
func WithGroupSize(n int) Option {
	return func(m *Manager) { m.groupSize = n }
}

// WithSeparator sets the separator for display formatting.
func WithSeparator(sep string) Option {
	return func(m *Manager) { m.separator = sep }
}

// WithSingleUse sets whether codes are single-use.
func WithSingleUse(singleUse bool) Option {
	return func(m *Manager) { m.singleUse = singleUse }
}

// WithRegenerateThreshold sets the threshold for warning about low remaining codes.
func WithRegenerateThreshold(n int) Option {
	return func(m *Manager) { m.regenThreshold = n }
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) { m.logger = l }
}

// NewManager creates a new backup code manager.
func NewManager(opts ...Option) *Manager {
	m := &Manager{
		codeCount:      10,
		codeLength:     8,
		format:         FormatAlphanumeric,
		groupSize:      4,
		separator:      "-",
		singleUse:      true,
		regenThreshold: 2,
		logger:         slog.Default(),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// GenerateOptions configures backup code generation.
type GenerateOptions struct {
	Count              int
	InvalidateExisting bool
	Reason             string
}

// GenerateResult contains the generated backup codes.
type GenerateResult struct {
	PlainCodes     []string  `json:"plain_codes"`
	FormattedCodes []string  `json:"formatted_codes"`
	GeneratedAt    time.Time `json:"generated_at"`
}

// Generate generates new backup codes for a user.
func (m *Manager) Generate(ctx context.Context, userID string, opts GenerateOptions) (*GenerateResult, error) {
	count := m.codeCount
	if opts.Count > 0 {
		count = opts.Count
	}

	// Invalidate existing codes if requested
	if opts.InvalidateExisting {
		_ = m.storage.DeleteBackupCodes(ctx, userID)
	}

	plainCodes := make([]string, 0, count)
	formattedCodes := make([]string, 0, count)
	storageCodes := make([]storage.BackupCode, 0, count)

	now := time.Now()

	for i := 0; i < count; i++ {
		code, err := m.generateCode()
		if err != nil {
			return nil, fmt.Errorf("generating backup code: %w", err)
		}

		plainCodes = append(plainCodes, code)
		formattedCodes = append(formattedCodes, m.formatCode(code))

		hash := hashCode(code)
		storageCodes = append(storageCodes, storage.BackupCode{
			Hash:      hash,
			Used:      false,
			CreatedAt: now,
		})
	}

	if err := m.storage.StoreBackupCodes(ctx, userID, storageCodes); err != nil {
		return nil, fmt.Errorf("storing backup codes: %w", err)
	}

	m.logger.Info("backup codes generated",
		"user_id", userID,
		"count", count,
		"reason", opts.Reason,
	)

	return &GenerateResult{
		PlainCodes:     plainCodes,
		FormattedCodes: formattedCodes,
		GeneratedAt:    now,
	}, nil
}

// VerifyOptions configures backup code verification.
type VerifyOptions struct {
	MarkAsUsed          bool
	CaseSensitive       bool
	NormalizeSeparators bool
}

// VerifyResult contains the result of a backup code verification.
type VerifyResult struct {
	Valid          bool      `json:"valid"`
	CodeIndex      int       `json:"code_index"`
	RemainingCodes int       `json:"remaining_codes"`
	Warning        string    `json:"warning,omitempty"`
	UsedAt         time.Time `json:"used_at"`
}

// Verify verifies a backup code for a user.
func (m *Manager) Verify(ctx context.Context, userID string, code string, opts VerifyOptions) (*VerifyResult, error) {
	codes, err := m.storage.GetBackupCodes(ctx, userID)
	if err != nil {
		return nil, mfaerrors.ErrNoBackupCodes
	}

	// Normalize the input code
	normalizedCode := m.normalizeCode(code, opts)
	inputHash := hashCode(normalizedCode)

	remaining := 0
	for _, c := range codes {
		if !c.Used {
			remaining++
		}
	}

	if remaining == 0 {
		return nil, mfaerrors.ErrNoCodesRemaining
	}

	for i, c := range codes {
		if c.Used {
			continue
		}

		if mfacrypto.ConstantTimeEqual(inputHash, c.Hash) {
			now := time.Now()

			if opts.MarkAsUsed && m.singleUse {
				if err := m.storage.MarkBackupCodeUsed(ctx, userID, c.Hash); err != nil {
					return nil, fmt.Errorf("marking code used: %w", err)
				}
				remaining--
			}

			var warning string
			if remaining <= m.regenThreshold && remaining > 0 {
				warning = fmt.Sprintf("only %d backup codes remaining", remaining)
			} else if remaining == 0 {
				warning = "no backup codes remaining, please generate new codes"
			}

			m.logger.Info("backup code verified",
				"user_id", userID,
				"code_index", i,
				"remaining", remaining,
			)

			return &VerifyResult{
				Valid:          true,
				CodeIndex:      i,
				RemainingCodes: remaining,
				Warning:        warning,
				UsedAt:         now,
			}, nil
		}
	}

	m.logger.Warn("invalid backup code attempt", "user_id", userID)
	return &VerifyResult{Valid: false, RemainingCodes: remaining}, mfaerrors.ErrInvalidBackupCode
}

// CodeStatus contains the status of a user's backup codes.
type CodeStatus struct {
	TotalCodes     int       `json:"total_codes"`
	UsedCodes      int       `json:"used_codes"`
	RemainingCodes int       `json:"remaining_codes"`
	GeneratedAt    time.Time `json:"generated_at"`
	LastUsedAt     time.Time `json:"last_used_at,omitempty"`
}

// Status returns the backup code status for a user.
func (m *Manager) Status(ctx context.Context, userID string) (*CodeStatus, error) {
	codes, err := m.storage.GetBackupCodes(ctx, userID)
	if err != nil {
		return &CodeStatus{}, nil
	}

	status := &CodeStatus{
		TotalCodes: len(codes),
	}

	for _, c := range codes {
		if c.Used {
			status.UsedCodes++
			if c.UsedAt.After(status.LastUsedAt) {
				status.LastUsedAt = c.UsedAt
			}
		}
	}
	status.RemainingCodes = status.TotalCodes - status.UsedCodes

	if len(codes) > 0 {
		status.GeneratedAt = codes[0].CreatedAt
	}

	return status, nil
}

// HasCodes returns whether a user has backup codes.
func (m *Manager) HasCodes(ctx context.Context, userID string) (bool, error) {
	codes, err := m.storage.GetBackupCodes(ctx, userID)
	if err != nil {
		return false, nil
	}
	return len(codes) > 0, nil
}

// RemainingCount returns the number of remaining backup codes.
func (m *Manager) RemainingCount(ctx context.Context, userID string) (int, error) {
	codes, err := m.storage.GetBackupCodes(ctx, userID)
	if err != nil {
		return 0, nil
	}
	remaining := 0
	for _, c := range codes {
		if !c.Used {
			remaining++
		}
	}
	return remaining, nil
}

// InvalidateAll invalidates all backup codes for a user.
func (m *Manager) InvalidateAll(ctx context.Context, userID string) error {
	if err := m.storage.DeleteBackupCodes(ctx, userID); err != nil {
		return fmt.Errorf("deleting backup codes: %w", err)
	}

	m.logger.Info("all backup codes invalidated", "user_id", userID)
	return nil
}

func (m *Manager) generateCode() (string, error) {
	switch m.format {
	case FormatNumeric:
		return mfacrypto.RandomNumeric(m.codeLength)
	case FormatHex:
		bytes, err := mfacrypto.RandomBytes(m.codeLength / 2)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(bytes)[:m.codeLength], nil
	default: // alphanumeric
		return mfacrypto.RandomAlphanumeric(m.codeLength)
	}
}

func (m *Manager) formatCode(code string) string {
	if m.groupSize <= 0 || m.groupSize >= len(code) {
		return code
	}

	var parts []string
	for i := 0; i < len(code); i += m.groupSize {
		end := i + m.groupSize
		if end > len(code) {
			end = len(code)
		}
		parts = append(parts, code[i:end])
	}
	return strings.Join(parts, m.separator)
}

func (m *Manager) normalizeCode(code string, opts VerifyOptions) string {
	if opts.NormalizeSeparators {
		code = strings.ReplaceAll(code, m.separator, "")
		code = strings.ReplaceAll(code, " ", "")
	}
	if !opts.CaseSensitive {
		code = strings.ToUpper(code)
	}
	return code
}

func hashCode(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}
