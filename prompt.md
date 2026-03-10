# go-mfa-core: Comprehensive MFA Orchestration Library for Go

## Project Vision

**go-mfa-core** is a production-ready, batteries-included Multi-Factor Authentication (MFA) orchestration library for Go applications. Unlike low-level libraries like `pquerna/otp` (TOTP generation only) or `go-webauthn/webauthn` (WebAuthn primitives), go-mfa-core provides a **complete, secure, high-level abstraction** that handles the entire MFA lifecycle with built-in security best practices.

### Why This Library Exists

Every authentication system implementing MFA faces the same challenges:
1. **TOTP replay attacks** - Users can reuse the same code within its validity window
2. **WebAuthn complexity** - Challenge lifecycle, credential storage, ceremony orchestration
3. **Backup code management** - Secure generation, hashing, single-use enforcement
4. **State machine complexity** - MFA enrollment, verification, recovery flows
5. **Distributed systems** - Rate limiting, code tracking across multiple instances
6. **Security footguns** - Timing attacks, brute force, enumeration vulnerabilities

**go-mfa-core** solves all of these with a clean, idiomatic Go API.

---

## Core Design Principles

### 1. Security by Default
- All operations are constant-time where applicable
- Cryptographically secure random generation throughout
- Sensible, secure defaults that follow OWASP guidelines
- Built-in protection against common attacks

### 2. Storage Agnostic
- Pluggable storage backends (Redis, PostgreSQL, in-memory, custom)
- Interface-based design for easy testing and customization
- No vendor lock-in

### 3. Zero External Dependencies (Core)
- Core library uses only Go standard library
- Storage adapters as separate modules
- Optional integrations as sub-packages

### 4. Observable and Debuggable
- Structured logging via `log/slog`
- Prometheus metrics out of the box
- OpenTelemetry tracing support
- Comprehensive error types with context

### 5. Developer Experience
- Fluent, chainable API where appropriate
- Sensible defaults with full customization
- Comprehensive documentation and examples
- Type-safe configuration

---

## Module Structure

```
github.com/yourorg/go-mfa-core/
├── mfa.go                    # Main orchestrator
├── totp/                     # TOTP implementation
│   ├── totp.go               # Core TOTP logic
│   ├── manager.go            # TOTP lifecycle management
│   ├── replay.go             # Replay protection
│   ├── qr.go                 # QR code generation
│   └── recovery.go           # TOTP recovery flows
├── webauthn/                 # WebAuthn/Passkeys
│   ├── webauthn.go           # Core WebAuthn logic
│   ├── ceremony.go           # Registration/Authentication ceremonies
│   ├── challenge.go          # Challenge management
│   ├── credential.go         # Credential storage types
│   └── options.go            # Configuration options
├── backup/                   # Backup codes
│   ├── generator.go          # Code generation
│   ├── hasher.go             # Secure hashing
│   ├── manager.go            # Lifecycle management
│   └── formats.go            # Code format options
├── sms/                      # SMS-based OTP
│   ├── provider.go           # SMS provider interface
│   ├── otp.go                # SMS OTP generation
│   ├── ratelimit.go          # SMS-specific rate limiting
│   └── providers/            # Built-in provider implementations
│       ├── twilio/
│       ├── aws_sns/
│       └── mock/
├── email/                    # Email-based OTP
│   ├── provider.go           # Email provider interface
│   ├── otp.go                # Email OTP generation
│   └── templates.go          # Email templates
├── push/                     # Push notification MFA
│   ├── provider.go           # Push provider interface
│   ├── challenge.go          # Push challenge management
│   └── providers/
│       ├── firebase/
│       └── apns/
├── state/                    # MFA state machine
│   ├── machine.go            # State transitions
│   ├── events.go             # State change events
│   └── hooks.go              # Lifecycle hooks
├── session/                  # MFA session management
│   ├── session.go            # Session types
│   ├── binding.go            # Session binding
│   └── elevation.go          # Step-up authentication
├── recovery/                 # Account recovery
│   ├── flow.go               # Recovery flow orchestration
│   ├── trusted_device.go     # Trusted device management
│   └── admin.go              # Admin override support
├── ratelimit/                # Rate limiting
│   ├── limiter.go            # Rate limiter interface
│   ├── sliding_window.go     # Sliding window implementation
│   ├── token_bucket.go       # Token bucket implementation
│   └── distributed.go        # Distributed rate limiting
├── storage/                  # Storage backends
│   ├── interface.go          # Storage interfaces
│   ├── memory/               # In-memory (testing)
│   ├── redis/                # Redis adapter
│   ├── postgres/             # PostgreSQL adapter
│   ├── mysql/                # MySQL adapter
│   └── mongodb/              # MongoDB adapter
├── crypto/                   # Cryptographic utilities
│   ├── random.go             # Secure random generation
│   ├── constant_time.go      # Constant-time comparisons
│   ├── hash.go               # Hashing utilities
│   └── encrypt.go            # Encryption utilities
├── errors/                   # Error types
│   ├── errors.go             # Error definitions
│   ├── codes.go              # Error codes
│   └── http.go               # HTTP status mapping
├── metrics/                  # Observability
│   ├── prometheus.go         # Prometheus metrics
│   ├── otel.go               # OpenTelemetry integration
│   └── logging.go            # Structured logging
├── middleware/               # HTTP middleware
│   ├── chi.go                # go-chi middleware
│   ├── gin.go                # gin middleware
│   ├── echo.go               # echo middleware
│   ├── stdlib.go             # net/http middleware
│   └── grpc.go               # gRPC interceptors
├── testing/                  # Testing utilities
│   ├── mocks.go              # Mock implementations
│   ├── fixtures.go           # Test fixtures
│   ├── helpers.go            # Test helpers
│   └── clock.go              # Mockable clock
└── examples/                 # Example applications
    ├── basic/
    ├── chi-integration/
    ├── gin-integration/
    ├── microservices/
    └── full-featured/
```

---

## Feature Specifications

### 1. TOTP (Time-based One-Time Password)

#### 1.1 Core TOTP Features

```go
// Manager creation with options
manager := totp.NewManager(
    totp.WithStorage(redisStore),
    totp.WithIssuer("MyApp"),
    totp.WithAlgorithm(totp.SHA256),  // SHA1, SHA256, SHA512
    totp.WithDigits(6),                // 6 or 8
    totp.WithPeriod(30),               // seconds
    totp.WithSkew(1),                  // allowed time drift windows
    totp.WithSecretLength(32),         // bytes
    totp.WithReplayProtection(true),
    totp.WithReplayWindow(time.Minute * 2),
    totp.WithLogger(slog.Default()),
    totp.WithMetrics(prometheusRegistry),
)
```

#### 1.2 Secret Generation & Enrollment

```go
// Generate new TOTP secret for user
enrollment, err := manager.BeginEnrollment(ctx, userID, totp.EnrollmentOptions{
    AccountName: user.Email,
    Issuer:      "MyApp",
    Algorithm:   totp.SHA1,  // Most compatible
    Digits:      6,
    Period:      30,
})

// enrollment contains:
// - Secret (base32 encoded)
// - QRCode (PNG bytes or data URL)
// - ProvisioningURI (otpauth://...)
// - RecoveryCodes (if enabled)
// - EnrollmentToken (for verification step)

// Generate QR code in multiple formats
qrPNG, _ := enrollment.QRCode(totp.QRFormatPNG, 256)
qrSVG, _ := enrollment.QRCode(totp.QRFormatSVG, 256)
qrDataURL, _ := enrollment.QRCode(totp.QRFormatDataURL, 256)
```

#### 1.3 TOTP Verification with Replay Protection

```go
// Verify TOTP code with full replay protection
result, err := manager.Verify(ctx, userID, code, totp.VerifyOptions{
    AllowRecoveryCode: true,
    TrackUsage:        true,
    ExtendedInfo:      true,
})

// result contains:
// - Valid: bool
// - Method: "totp" | "recovery_code"
// - UsedAt: time.Time
// - TimeWindow: int (which 30s window was used)
// - RemainingRecoveryCodes: int
// - Warning: string (e.g., "recovery codes running low")

// Errors include:
// - ErrInvalidCode
// - ErrCodeAlreadyUsed (replay attack detected)
// - ErrCodeExpired
// - ErrTOTPNotEnrolled
// - ErrTOTPDisabled
// - ErrRateLimited
```

#### 1.4 Replay Protection Implementation

```go
// Replay protection tracks used codes per user
// Uses sliding window to prevent memory exhaustion

type ReplayProtector interface {
    // MarkUsed marks a code as used, returns error if already used
    MarkUsed(ctx context.Context, userID string, code string, window int64) error
    
    // IsUsed checks if a code was already used
    IsUsed(ctx context.Context, userID string, code string, window int64) (bool, error)
    
    // Cleanup removes expired entries
    Cleanup(ctx context.Context) error
}

// Built-in implementations:
// - InMemoryReplayProtector (single instance)
// - RedisReplayProtector (distributed)
// - PostgresReplayProtector (persistent)
```

#### 1.5 TOTP Management Operations

```go
// Complete enrollment after user verifies code
err := manager.CompleteEnrollment(ctx, userID, enrollmentToken, verificationCode)

// Disable TOTP for user
err := manager.Disable(ctx, userID, totp.DisableOptions{
    RequireVerification: true,
    VerificationCode:    code,
    Reason:              "user_requested",
    AdminOverride:       false,
})

// Check TOTP status
status, err := manager.Status(ctx, userID)
// status.Enrolled, status.Enabled, status.LastUsed, status.CreatedAt

// Regenerate secret (reset TOTP)
newEnrollment, err := manager.Reset(ctx, userID, totp.ResetOptions{
    RequireVerification: true,
    VerificationCode:    currentCode,
    InvalidateBackupCodes: true,
})

// Get TOTP metadata (without exposing secret)
metadata, err := manager.GetMetadata(ctx, userID)
// metadata.Algorithm, metadata.Digits, metadata.Period, metadata.CreatedAt
```

---

### 2. WebAuthn / Passkeys

#### 2.1 WebAuthn Configuration

```go
webauthnManager := webauthn.NewManager(
    webauthn.WithStorage(store),
    webauthn.WithRPID("example.com"),
    webauthn.WithRPName("My Application"),
    webauthn.WithRPOrigins([]string{
        "https://example.com",
        "https://app.example.com",
    }),
    webauthn.WithTimeout(60 * time.Second),
    webauthn.WithUserVerification(webauthn.UserVerificationPreferred),
    webauthn.WithResidentKey(webauthn.ResidentKeyPreferred),
    webauthn.WithAttestationPreference(webauthn.AttestationNone),
    webauthn.WithAuthenticatorSelection(webauthn.AuthenticatorSelection{
        AuthenticatorAttachment: webauthn.AttachmentCrossPlatform,
        RequireResidentKey:      false,
        UserVerification:        webauthn.UserVerificationPreferred,
    }),
    webauthn.WithAllowedCredentialTypes([]webauthn.CredentialType{
        webauthn.CredentialTypePublicKey,
    }),
    webauthn.WithChallengeLength(32),
    webauthn.WithChallengeExpiry(5 * time.Minute),
    webauthn.WithLogger(slog.Default()),
    webauthn.WithMetrics(prometheusRegistry),
)
```

#### 2.2 Registration Ceremony

```go
// Begin registration - generates challenge and options
options, sessionData, err := webauthnManager.BeginRegistration(ctx, user, webauthn.RegistrationOptions{
    CredentialNickname:   "My Security Key",
    ExcludeCredentials:   existingCredentialIDs,
    AuthenticatorSelection: &webauthn.AuthenticatorSelection{
        AuthenticatorAttachment: webauthn.AttachmentCrossPlatform,
        ResidentKey:             webauthn.ResidentKeyPreferred,
        UserVerification:        webauthn.UserVerificationRequired,
    },
    Attestation: webauthn.AttestationDirect,
    Extensions: map[string]interface{}{
        "credProps": true,
    },
})

// options is JSON-serializable for frontend:
// {
//   "publicKey": {
//     "challenge": "base64...",
//     "rp": {"id": "example.com", "name": "My App"},
//     "user": {"id": "base64...", "name": "user@example.com", "displayName": "John Doe"},
//     "pubKeyCredParams": [...],
//     "timeout": 60000,
//     "attestation": "direct",
//     "authenticatorSelection": {...},
//     "excludeCredentials": [...]
//   }
// }

// sessionData must be stored server-side (e.g., in session or Redis)
// Contains: Challenge, UserID, AllowedCredentialIDs, UserVerification, Extensions

// Complete registration - verify attestation response from browser
credential, err := webauthnManager.FinishRegistration(ctx, user, sessionData, attestationResponse, webauthn.FinishRegistrationOptions{
    VerifyAttestation: true,
    StoreCredential:   true,
    Nickname:          "My Security Key",
    Metadata: map[string]string{
        "device":    "Chrome on Windows",
        "location":  "New York",
        "ip":        clientIP,
    },
})

// credential contains:
// - ID: []byte (credential ID)
// - PublicKey: []byte (COSE-encoded public key)
// - AttestationType: string
// - Authenticator: AuthenticatorData
// - Transport: []AuthenticatorTransport
// - Flags: AuthenticatorFlags
// - SignCount: uint32
// - CreatedAt: time.Time
// - Nickname: string
// - Metadata: map[string]string
```

#### 2.3 Authentication Ceremony

```go
// Begin authentication - generates challenge
options, sessionData, err := webauthnManager.BeginAuthentication(ctx, user, webauthn.AuthenticationOptions{
    AllowedCredentials: nil,  // nil = all user's credentials
    UserVerification:   webauthn.UserVerificationPreferred,
    Timeout:            60 * time.Second,
    Extensions: map[string]interface{}{
        "appid": "https://legacy.example.com",  // for U2F migration
    },
})

// For passwordless/usernameless authentication:
options, sessionData, err := webauthnManager.BeginDiscoverableAuthentication(ctx, webauthn.DiscoverableOptions{
    UserVerification: webauthn.UserVerificationRequired,
    Timeout:          60 * time.Second,
})

// Complete authentication - verify assertion response from browser
result, err := webauthnManager.FinishAuthentication(ctx, sessionData, assertionResponse, webauthn.FinishAuthenticationOptions{
    UpdateSignCount:      true,
    EnforceSignCount:     true,  // fail if sign count doesn't increment
    AllowClonedDetection: true,
})

// result contains:
// - User: *User (resolved user for discoverable auth)
// - Credential: *Credential (used credential)
// - NewSignCount: uint32
// - UserVerified: bool
// - BackupEligible: bool
// - BackupState: bool
// - AuthenticatorData: []byte
// - Warnings: []string (e.g., "sign count not incrementing")
```

#### 2.4 Credential Management

```go
// List user's credentials
credentials, err := webauthnManager.ListCredentials(ctx, userID, webauthn.ListOptions{
    IncludeDisabled: false,
    SortBy:          webauthn.SortByLastUsed,
    Limit:           50,
})

// Update credential metadata
err := webauthnManager.UpdateCredential(ctx, userID, credentialID, webauthn.UpdateOptions{
    Nickname: "Work Security Key",
    Metadata: map[string]string{"location": "Office"},
})

// Disable credential (soft delete)
err := webauthnManager.DisableCredential(ctx, userID, credentialID, webauthn.DisableOptions{
    Reason: "lost_device",
})

// Delete credential (hard delete)
err := webauthnManager.DeleteCredential(ctx, userID, credentialID, webauthn.DeleteOptions{
    RequireVerification: true,
    VerificationMethod:  webauthn.VerifyWithAnotherCredential,
})

// Get credential details
credential, err := webauthnManager.GetCredential(ctx, userID, credentialID)
```

#### 2.5 Passkey-Specific Features

```go
// Check if user has discoverable credentials (passkeys)
hasPasskeys, err := webauthnManager.HasDiscoverableCredentials(ctx, userID)

// Upgrade existing credential to discoverable (if supported)
err := webauthnManager.UpgradeToDiscoverable(ctx, userID, credentialID)

// Cross-device authentication (hybrid transport)
options, sessionData, err := webauthnManager.BeginCrossDeviceAuthentication(ctx, user, webauthn.CrossDeviceOptions{
    ShowQRCode: true,
    Timeout:    120 * time.Second,
})

// options.QRCodeData contains data for cross-device QR code
```

---

### 3. Backup Codes

#### 3.1 Backup Code Configuration

```go
backupManager := backup.NewManager(
    backup.WithStorage(store),
    backup.WithCodeCount(10),           // number of codes to generate
    backup.WithCodeLength(8),           // characters per code
    backup.WithCodeFormat(backup.FormatAlphanumeric),  // Alphanumeric, Numeric, Hex
    backup.WithGroupSize(4),            // for display: XXXX-XXXX
    backup.WithSeparator("-"),
    backup.WithHashAlgorithm(backup.Argon2id),  // Argon2id, Bcrypt, SHA256
    backup.WithArgon2Params(backup.Argon2Params{
        Time:    1,
        Memory:  64 * 1024,
        Threads: 4,
    }),
    backup.WithSingleUse(true),
    backup.WithRegenerateThreshold(2),  // warn when X codes remaining
    backup.WithLogger(slog.Default()),
    backup.WithMetrics(prometheusRegistry),
)
```

#### 3.2 Code Generation

```go
// Generate new backup codes for user
codes, err := backupManager.Generate(ctx, userID, backup.GenerateOptions{
    Count:              10,
    InvalidateExisting: true,
    Reason:             "initial_setup",
})

// codes contains:
// - PlainCodes: []string (show to user ONCE)
// - FormattedCodes: []string (with separators for display)
// - HashedCodes: []string (stored in database)
// - GeneratedAt: time.Time
// - ExpiresAt: *time.Time (if expiration enabled)

// Display format example:
// ABCD-EFGH
// IJKL-MNOP
// ...

// Regenerate codes (user requested new codes)
newCodes, err := backupManager.Regenerate(ctx, userID, backup.RegenerateOptions{
    RequireVerification: true,
    VerificationCode:    totpCode,
    Reason:              "user_requested",
})
```

#### 3.3 Code Verification

```go
// Verify a backup code
result, err := backupManager.Verify(ctx, userID, code, backup.VerifyOptions{
    MarkAsUsed:    true,
    CaseSensitive: false,
    NormalizeSeparators: true,
})

// result contains:
// - Valid: bool
// - CodeIndex: int (which code was used)
// - RemainingCodes: int
// - Warning: string (e.g., "only 2 codes remaining")
// - UsedAt: time.Time

// Errors include:
// - ErrInvalidCode
// - ErrCodeAlreadyUsed
// - ErrNoCodesRemaining
// - ErrCodesExpired
```

#### 3.4 Code Management

```go
// Get backup code status
status, err := backupManager.Status(ctx, userID)
// status.TotalCodes, status.UsedCodes, status.RemainingCodes
// status.GeneratedAt, status.LastUsedAt, status.ExpiresAt

// Check if user has backup codes
hasBackupCodes, err := backupManager.HasCodes(ctx, userID)

// Get remaining code count
remaining, err := backupManager.RemainingCount(ctx, userID)

// Invalidate all backup codes
err := backupManager.InvalidateAll(ctx, userID, backup.InvalidateOptions{
    Reason: "security_concern",
})

// Get usage history (for audit)
history, err := backupManager.GetUsageHistory(ctx, userID, backup.HistoryOptions{
    Limit: 50,
})
```

#### 3.5 PDF/Printable Generation

```go
// Generate printable backup codes document
pdf, err := backupManager.GeneratePDF(ctx, userID, backup.PDFOptions{
    Title:       "Backup Recovery Codes",
    Subtitle:    "Keep these codes in a safe place",
    AppName:     "MyApp",
    AccountName: user.Email,
    Instructions: []string{
        "Each code can only be used once",
        "Store these codes securely",
        "Generate new codes if you run low",
    },
    IncludeQRCode: true,  // QR code linking to app
    Format:        backup.PDFFormatA4,
})

// pdf is []byte (PDF document)
```

---

### 4. SMS OTP

#### 4.1 SMS OTP Configuration

```go
smsManager := sms.NewManager(
    sms.WithStorage(store),
    sms.WithProvider(twilio.NewProvider(
        twilio.WithAccountSID(accountSID),
        twilio.WithAuthToken(authToken),
        twilio.WithFromNumber("+1234567890"),
        twilio.WithMessagingServiceSID(serviceSID),  // optional
    )),
    sms.WithCodeLength(6),
    sms.WithCodeFormat(sms.FormatNumeric),
    sms.WithExpiry(10 * time.Minute),
    sms.WithMaxAttempts(3),
    sms.WithRateLimiting(sms.RateLimitOptions{
        PerPhoneNumber: rate.NewLimiter(rate.Every(time.Minute), 3),
        PerUser:        rate.NewLimiter(rate.Every(time.Minute), 5),
        PerIP:          rate.NewLimiter(rate.Every(time.Minute), 10),
        GlobalDaily:    10000,
    }),
    sms.WithMessageTemplate("Your verification code is: {{code}}. Valid for {{expiry}} minutes."),
    sms.WithLogger(slog.Default()),
    sms.WithMetrics(prometheusRegistry),
)
```

#### 4.2 SMS OTP Flow

```go
// Send OTP to phone number
result, err := smsManager.Send(ctx, userID, phoneNumber, sms.SendOptions{
    Purpose:    sms.PurposeLogin,
    Language:   "en",
    IPAddress:  clientIP,
    DeviceInfo: deviceInfo,
})

// result contains:
// - Sent: bool
// - ExpiresAt: time.Time
// - RemainingAttempts: int
// - CooldownUntil: *time.Time (if rate limited)
// - MessageID: string (provider's message ID)

// Verify OTP
result, err := smsManager.Verify(ctx, userID, phoneNumber, code, sms.VerifyOptions{
    Purpose:    sms.PurposeLogin,
    MarkAsUsed: true,
})

// result contains:
// - Valid: bool
// - UsedAt: time.Time
// - AttemptsRemaining: int

// Resend OTP
result, err := smsManager.Resend(ctx, userID, phoneNumber, sms.ResendOptions{
    Purpose:   sms.PurposeLogin,
    ForceNew:  false,  // true = generate new code
})
```

#### 4.3 Phone Number Management

```go
// Verify phone number ownership
verification, err := smsManager.BeginPhoneVerification(ctx, userID, phoneNumber, sms.VerificationOptions{
    SendImmediately: true,
})

// Complete phone verification
err := smsManager.CompletePhoneVerification(ctx, userID, phoneNumber, code)

// List verified phone numbers
phones, err := smsManager.ListVerifiedPhones(ctx, userID)

// Set primary phone for MFA
err := smsManager.SetPrimaryPhone(ctx, userID, phoneNumber)

// Remove phone number
err := smsManager.RemovePhone(ctx, userID, phoneNumber, sms.RemoveOptions{
    RequireVerification: true,
})
```

---

### 5. Email OTP

#### 5.1 Email OTP Configuration

```go
emailManager := email.NewManager(
    email.WithStorage(store),
    email.WithProvider(smtp.NewProvider(
        smtp.WithHost("smtp.example.com"),
        smtp.WithPort(587),
        smtp.WithUsername(username),
        smtp.WithPassword(password),
        smtp.WithFromAddress("noreply@example.com"),
        smtp.WithFromName("MyApp Security"),
        smtp.WithTLS(true),
    )),
    email.WithCodeLength(6),
    email.WithCodeFormat(email.FormatNumeric),
    email.WithExpiry(15 * time.Minute),
    email.WithMaxAttempts(5),
    email.WithRateLimiting(email.RateLimitOptions{
        PerEmail: rate.NewLimiter(rate.Every(time.Minute), 3),
        PerUser:  rate.NewLimiter(rate.Every(time.Minute), 5),
        PerIP:    rate.NewLimiter(rate.Every(time.Minute), 10),
    }),
    email.WithTemplates(email.Templates{
        OTP: email.Template{
            Subject: "Your verification code",
            HTML:    htmlTemplate,
            Text:    textTemplate,
        },
    }),
    email.WithLogger(slog.Default()),
    email.WithMetrics(prometheusRegistry),
)
```

#### 5.2 Email OTP Flow

```go
// Send OTP to email
result, err := emailManager.Send(ctx, userID, emailAddress, email.SendOptions{
    Purpose:    email.PurposeLogin,
    Language:   "en",
    IPAddress:  clientIP,
    DeviceInfo: deviceInfo,
})

// Verify OTP
result, err := emailManager.Verify(ctx, userID, emailAddress, code, email.VerifyOptions{
    Purpose:    email.PurposeLogin,
    MarkAsUsed: true,
})

// Magic link alternative
link, err := emailManager.SendMagicLink(ctx, userID, emailAddress, email.MagicLinkOptions{
    Purpose:    email.PurposeLogin,
    Expiry:     15 * time.Minute,
    ReturnURL:  "https://app.example.com/auth/callback",
})

// Verify magic link token
result, err := emailManager.VerifyMagicLink(ctx, token)
```

---

### 6. Push Notification MFA

#### 6.1 Push Configuration

```go
pushManager := push.NewManager(
    push.WithStorage(store),
    push.WithProvider(firebase.NewProvider(
        firebase.WithCredentialsFile("firebase-credentials.json"),
        firebase.WithProjectID(projectID),
    )),
    push.WithChallengeExpiry(60 * time.Second),
    push.WithMaxPendingChallenges(3),
    push.WithRequireUserPresence(true),
    push.WithRichNotification(push.RichNotificationOptions{
        Title:      "Login Request",
        Body:       "Tap to approve login from {{device}} in {{location}}",
        Icon:       "https://example.com/icon.png",
        Actions:    []string{"Approve", "Deny"},
    }),
    push.WithLogger(slog.Default()),
    push.WithMetrics(prometheusRegistry),
)
```

#### 6.2 Push Authentication Flow

```go
// Send push challenge
challenge, err := pushManager.SendChallenge(ctx, userID, push.ChallengeOptions{
    DeviceInfo:  loginDeviceInfo,
    Location:    loginLocation,
    IPAddress:   clientIP,
    Reason:      "login_attempt",
})

// challenge contains:
// - ID: string (challenge ID)
// - ExpiresAt: time.Time
// - Status: "pending"
// - SentTo: []string (device tokens)

// Wait for user response (polling or websocket)
result, err := pushManager.WaitForResponse(ctx, challenge.ID, push.WaitOptions{
    Timeout:       60 * time.Second,
    PollInterval:  2 * time.Second,
})

// Or check status
status, err := pushManager.GetChallengeStatus(ctx, challenge.ID)
// status.Response: "approved" | "denied" | "expired" | "pending"
// status.RespondedAt: time.Time
// status.RespondedFrom: DeviceInfo

// Handle device response (called from mobile app)
err := pushManager.RespondToChallenge(ctx, challenge.ID, push.Response{
    Action:       push.ActionApprove,
    DeviceToken:  deviceToken,
    UserPresence: true,
    Biometric:    true,  // user used biometric to approve
})
```

#### 6.3 Device Management

```go
// Register device for push notifications
device, err := pushManager.RegisterDevice(ctx, userID, push.DeviceRegistration{
    Token:       fcmToken,
    Platform:    push.PlatformAndroid,  // iOS, Android, Web
    DeviceName:  "Pixel 6",
    AppVersion:  "1.0.0",
    PushEnabled: true,
})

// List registered devices
devices, err := pushManager.ListDevices(ctx, userID)

// Update device token
err := pushManager.UpdateDeviceToken(ctx, userID, oldToken, newToken)

// Remove device
err := pushManager.RemoveDevice(ctx, userID, deviceID)
```

---

### 7. MFA State Machine

#### 7.1 State Machine Configuration

```go
stateMachine := state.NewMachine(
    state.WithStorage(store),
    state.WithInitialState(state.MFADisabled),
    state.WithTransitions(state.DefaultTransitions()),
    state.WithHooks(state.Hooks{
        OnEnrollmentStarted:   onEnrollmentStartedHook,
        OnEnrollmentCompleted: onEnrollmentCompletedHook,
        OnVerificationSuccess: onVerificationSuccessHook,
        OnVerificationFailure: onVerificationFailureHook,
        OnMFADisabled:         onMFADisabledHook,
        OnRecoveryInitiated:   onRecoveryInitiatedHook,
    }),
    state.WithRequireBackupCodes(true),
    state.WithGracePeriod(7 * 24 * time.Hour),  // time to set up MFA after enrollment prompt
    state.WithEnforcementPolicy(state.PolicyStrict),  // None, Flexible, Strict
    state.WithLogger(slog.Default()),
    state.WithMetrics(prometheusRegistry),
)
```

#### 7.2 State Definitions

```go
// MFA States
const (
    MFADisabled           State = "disabled"              // No MFA set up
    MFAEnrollmentPending  State = "enrollment_pending"    // User started enrollment
    MFAEnabled            State = "enabled"               // MFA active and required
    MFAVerificationPending State = "verification_pending" // Awaiting MFA code
    MFAVerified           State = "verified"              // MFA passed for session
    MFARecoveryMode       State = "recovery_mode"         // Account recovery in progress
    MFAGracePeriod        State = "grace_period"          // MFA required but in grace period
    MFASuspended          State = "suspended"             // MFA temporarily disabled (admin)
)

// Valid Transitions
// disabled -> enrollment_pending (user starts setup)
// enrollment_pending -> enabled (user completes setup)
// enrollment_pending -> disabled (user cancels)
// enabled -> verification_pending (login attempt)
// verification_pending -> verified (correct code)
// verification_pending -> enabled (failed/timeout)
// verified -> enabled (session ends)
// enabled -> recovery_mode (recovery initiated)
// recovery_mode -> enabled (recovery completed)
// recovery_mode -> disabled (MFA reset)
// enabled -> suspended (admin action)
// suspended -> enabled (admin action)
```

#### 7.3 State Operations

```go
// Get current MFA state
currentState, err := stateMachine.GetState(ctx, userID)

// Transition state
newState, err := stateMachine.Transition(ctx, userID, state.TransitionRequest{
    ToState:   state.MFAEnabled,
    Reason:    "enrollment_completed",
    Metadata:  map[string]string{"method": "totp"},
})

// Check if transition is allowed
allowed, err := stateMachine.CanTransition(ctx, userID, state.MFAEnabled)

// Get transition history
history, err := stateMachine.GetHistory(ctx, userID, state.HistoryOptions{
    Limit: 50,
    Since: time.Now().Add(-30 * 24 * time.Hour),
})

// Force state (admin override)
err := stateMachine.ForceState(ctx, userID, state.MFADisabled, state.ForceOptions{
    AdminID:  adminUserID,
    Reason:   "account_recovery",
    AuditLog: true,
})
```

#### 7.4 Enforcement Policies

```go
// Check if MFA is required for action
required, err := stateMachine.IsRequired(ctx, userID, state.RequirementOptions{
    Action:       "login",
    RiskLevel:    state.RiskLevelHigh,
    IPAddress:    clientIP,
    DeviceNew:    true,
    GeoLocation:  geoLocation,
})

// Get MFA requirements for user
requirements, err := stateMachine.GetRequirements(ctx, userID)
// requirements.Required: bool
// requirements.Methods: []string (allowed methods)
// requirements.GracePeriodEnds: *time.Time
// requirements.EnforcedBy: "policy" | "admin" | "user"

// Apply policy to user
err := stateMachine.ApplyPolicy(ctx, userID, state.Policy{
    Required:       true,
    AllowedMethods: []string{"totp", "webauthn"},
    GracePeriod:    7 * 24 * time.Hour,
    EnforcedAt:     time.Now(),
})
```

---

### 8. MFA Session Management

#### 8.1 Session Configuration

```go
sessionManager := session.NewManager(
    session.WithStorage(store),
    session.WithMFATimeout(15 * time.Minute),      // how long to wait for MFA
    session.WithMFARememberDuration(30 * 24 * time.Hour),  // "remember this device"
    session.WithSessionBinding(session.BindingStrict),  // None, Loose, Strict
    session.WithDeviceFingerprinting(true),
    session.WithGeoValidation(true),
    session.WithIPValidation(session.IPValidationSubnet),  // None, Exact, Subnet
    session.WithStepUpTimeout(5 * time.Minute),    // re-auth for sensitive operations
    session.WithMaxConcurrentSessions(5),
    session.WithLogger(slog.Default()),
    session.WithMetrics(prometheusRegistry),
)
```

#### 8.2 Session Binding

```go
// Create MFA session after successful verification
mfaSession, err := sessionManager.CreateMFASession(ctx, userID, session.CreateOptions{
    Method:         "totp",
    DeviceInfo:     deviceInfo,
    IPAddress:      clientIP,
    GeoLocation:    geoLocation,
    RememberDevice: true,
    UserAgent:      userAgent,
})

// mfaSession contains:
// - ID: string (session ID)
// - UserID: string
// - Method: string
// - CreatedAt: time.Time
// - ExpiresAt: time.Time
// - DeviceFingerprint: string
// - IPAddress: string
// - GeoLocation: GeoLocation
// - Elevated: bool (step-up auth active)
// - ElevatedUntil: *time.Time

// Validate MFA session
valid, err := sessionManager.ValidateSession(ctx, mfaSession.ID, session.ValidateOptions{
    IPAddress:    currentIP,
    UserAgent:    currentUserAgent,
    StrictIP:     false,
    StrictDevice: true,
})

// Check if device is remembered
remembered, err := sessionManager.IsDeviceRemembered(ctx, userID, deviceFingerprint)

// Forget device
err := sessionManager.ForgetDevice(ctx, userID, deviceFingerprint)

// List remembered devices
devices, err := sessionManager.ListRememberedDevices(ctx, userID)
```

#### 8.3 Step-Up Authentication

```go
// Require step-up auth for sensitive operation
stepUp, err := sessionManager.RequireStepUp(ctx, mfaSessionID, session.StepUpOptions{
    Reason:           "change_password",
    RequiredMethods:  []string{"totp", "webauthn"},
    Timeout:          5 * time.Minute,
})

// stepUp contains:
// - Required: bool
// - Challenge: *Challenge (if required)
// - AllowedMethods: []string

// Complete step-up
err := sessionManager.CompleteStepUp(ctx, mfaSessionID, session.StepUpCompletion{
    Method:  "totp",
    Code:    totpCode,
})

// Check if session is elevated
elevated, until, err := sessionManager.IsElevated(ctx, mfaSessionID)
```

#### 8.4 Session Lifecycle

```go
// Extend MFA session
err := sessionManager.ExtendSession(ctx, mfaSessionID, 1 * time.Hour)

// Invalidate MFA session
err := sessionManager.InvalidateSession(ctx, mfaSessionID, session.InvalidateOptions{
    Reason: "logout",
})

// Invalidate all user's MFA sessions
err := sessionManager.InvalidateAllSessions(ctx, userID, session.InvalidateOptions{
    Reason:        "security_concern",
    ExceptCurrent: true,
    CurrentID:     currentSessionID,
})

// Get session info
info, err := sessionManager.GetSessionInfo(ctx, mfaSessionID)
```

---

### 9. Account Recovery

#### 9.1 Recovery Configuration

```go
recoveryManager := recovery.NewManager(
    recovery.WithStorage(store),
    recovery.WithMFAManager(mfaManager),
    recovery.WithMethods([]recovery.Method{
        recovery.MethodBackupCode,
        recovery.MethodTrustedDevice,
        recovery.MethodAdminOverride,
        recovery.MethodEmailVerification,
        recovery.MethodIdentityVerification,
    }),
    recovery.WithCooldown(24 * time.Hour),  // between recovery attempts
    recovery.WithMaxAttempts(3),
    recovery.WithLockoutDuration(72 * time.Hour),
    recovery.WithRequireMultipleMethods(false),
    recovery.WithNotifyOnRecovery(true),
    recovery.WithAuditLogging(true),
    recovery.WithLogger(slog.Default()),
    recovery.WithMetrics(prometheusRegistry),
)
```

#### 9.2 Recovery Flows

```go
// Initiate recovery
flow, err := recoveryManager.InitiateRecovery(ctx, userID, recovery.InitiateOptions{
    Reason:       "lost_device",
    IPAddress:    clientIP,
    DeviceInfo:   deviceInfo,
    ContactEmail: user.Email,  // for notifications
})

// flow contains:
// - ID: string (flow ID)
// - UserID: string
// - AvailableMethods: []Method
// - RequiredMethods: int (how many methods needed)
// - Status: "pending" | "in_progress" | "completed" | "failed"
// - ExpiresAt: time.Time
// - CompletedMethods: []Method

// Complete recovery step
result, err := recoveryManager.CompleteStep(ctx, flow.ID, recovery.StepCompletion{
    Method:      recovery.MethodBackupCode,
    BackupCode:  code,
})

// result contains:
// - StepCompleted: bool
// - FlowCompleted: bool
// - RemainingMethods: int
// - NextSteps: []Method

// Complete recovery flow
completion, err := recoveryManager.CompleteRecovery(ctx, flow.ID, recovery.CompletionOptions{
    ResetMFA:            true,
    InvalidateSessions:  true,
    RequirePasswordReset: false,
    NotifyUser:          true,
})
```

#### 9.3 Trusted Device Recovery

```go
// Register trusted device for recovery
device, err := recoveryManager.RegisterTrustedDevice(ctx, userID, recovery.TrustedDeviceOptions{
    DeviceInfo:     deviceInfo,
    Nickname:       "My iPhone",
    RequireMFA:     true,  // require MFA to register
    ExpiresIn:      365 * 24 * time.Hour,
})

// Use trusted device for recovery
result, err := recoveryManager.VerifyTrustedDevice(ctx, flow.ID, recovery.TrustedDeviceVerification{
    DeviceID:     deviceID,
    DeviceProof:  deviceProof,  // signed challenge from device
})

// List trusted devices
devices, err := recoveryManager.ListTrustedDevices(ctx, userID)

// Remove trusted device
err := recoveryManager.RemoveTrustedDevice(ctx, userID, deviceID)
```

#### 9.4 Admin Recovery Override

```go
// Admin initiates recovery override
override, err := recoveryManager.AdminInitiateOverride(ctx, recovery.AdminOverrideRequest{
    UserID:       userID,
    AdminID:      adminID,
    Reason:       "user_verification_completed",
    Evidence:     []string{"id_verified", "security_questions_passed"},
    ExpiresIn:    1 * time.Hour,
    OneTimeUse:   true,
})

// override contains:
// - Token: string (one-time recovery token)
// - ExpiresAt: time.Time
// - Restrictions: []string

// User uses admin override
result, err := recoveryManager.UseAdminOverride(ctx, override.Token, recovery.OverrideCompletion{
    NewMFAMethod:  "totp",
    DeviceInfo:    deviceInfo,
})
```

---

### 10. Rate Limiting

#### 10.1 Rate Limiter Configuration

```go
rateLimiter := ratelimit.NewLimiter(
    ratelimit.WithStorage(redisStore),
    ratelimit.WithAlgorithm(ratelimit.SlidingWindow),  // SlidingWindow, TokenBucket, FixedWindow
    ratelimit.WithDefaultLimits(ratelimit.Limits{
        PerSecond: 10,
        PerMinute: 100,
        PerHour:   1000,
    }),
    ratelimit.WithKeyPrefix("mfa:"),
    ratelimit.WithCleanupInterval(5 * time.Minute),
    ratelimit.WithLogger(slog.Default()),
    ratelimit.WithMetrics(prometheusRegistry),
)
```

#### 10.2 Pre-configured Limiters

```go
// Get pre-configured limiters for common MFA operations
limiters := ratelimit.MFALimiters(redisStore, ratelimit.MFALimiterOptions{
    TOTPAttempts: ratelimit.Limit{
        Count:  5,
        Window: time.Minute,
        Scope:  ratelimit.ScopeUser,
    },
    WebAuthnAttempts: ratelimit.Limit{
        Count:  10,
        Window: time.Minute,
        Scope:  ratelimit.ScopeUser,
    },
    BackupCodeAttempts: ratelimit.Limit{
        Count:  3,
        Window: time.Minute,
        Scope:  ratelimit.ScopeUser,
    },
    SMSSend: ratelimit.Limit{
        Count:  3,
        Window: time.Hour,
        Scope:  ratelimit.ScopePhone,
    },
    EmailSend: ratelimit.Limit{
        Count:  5,
        Window: time.Hour,
        Scope:  ratelimit.ScopeEmail,
    },
    RecoveryAttempts: ratelimit.Limit{
        Count:  3,
        Window: 24 * time.Hour,
        Scope:  ratelimit.ScopeUser,
    },
})
```

#### 10.3 Rate Limit Operations

```go
// Check rate limit
result, err := rateLimiter.Check(ctx, ratelimit.CheckOptions{
    Key:       fmt.Sprintf("totp:%s", userID),
    Limit:     5,
    Window:    time.Minute,
    Increment: true,
})

// result contains:
// - Allowed: bool
// - Remaining: int
// - ResetAt: time.Time
// - RetryAfter: time.Duration

// Manually increment
err := rateLimiter.Increment(ctx, key, 1)

// Reset rate limit
err := rateLimiter.Reset(ctx, key)

// Get current status
status, err := rateLimiter.Status(ctx, key)
```

---

### 11. Storage Interfaces

#### 11.1 Core Storage Interface

```go
// Storage is the main interface that all backends must implement
type Storage interface {
    // TOTP
    StoreTOTPSecret(ctx context.Context, userID string, secret *TOTPSecret) error
    GetTOTPSecret(ctx context.Context, userID string) (*TOTPSecret, error)
    DeleteTOTPSecret(ctx context.Context, userID string) error
    
    // WebAuthn
    StoreCredential(ctx context.Context, userID string, cred *WebAuthnCredential) error
    GetCredential(ctx context.Context, userID string, credID []byte) (*WebAuthnCredential, error)
    GetCredentials(ctx context.Context, userID string) ([]*WebAuthnCredential, error)
    UpdateCredential(ctx context.Context, userID string, cred *WebAuthnCredential) error
    DeleteCredential(ctx context.Context, userID string, credID []byte) error
    
    // WebAuthn Challenges
    StoreChallenge(ctx context.Context, challenge *Challenge) error
    GetChallenge(ctx context.Context, challengeID string) (*Challenge, error)
    DeleteChallenge(ctx context.Context, challengeID string) error
    
    // Backup Codes
    StoreBackupCodes(ctx context.Context, userID string, codes []*BackupCode) error
    GetBackupCodes(ctx context.Context, userID string) ([]*BackupCode, error)
    MarkBackupCodeUsed(ctx context.Context, userID string, codeHash string) error
    DeleteBackupCodes(ctx context.Context, userID string) error
    
    // Replay Protection
    MarkCodeUsed(ctx context.Context, userID string, code string, window int64, expiry time.Duration) error
    IsCodeUsed(ctx context.Context, userID string, code string, window int64) (bool, error)
    
    // MFA State
    GetMFAState(ctx context.Context, userID string) (*MFAState, error)
    SetMFAState(ctx context.Context, userID string, state *MFAState) error
    
    // Sessions
    StoreSession(ctx context.Context, session *MFASession) error
    GetSession(ctx context.Context, sessionID string) (*MFASession, error)
    DeleteSession(ctx context.Context, sessionID string) error
    GetUserSessions(ctx context.Context, userID string) ([]*MFASession, error)
    DeleteUserSessions(ctx context.Context, userID string) error
    
    // Rate Limiting
    IncrementCounter(ctx context.Context, key string, window time.Duration) (int64, error)
    GetCounter(ctx context.Context, key string) (int64, error)
    ResetCounter(ctx context.Context, key string) error
    
    // Audit Logging
    LogEvent(ctx context.Context, event *AuditEvent) error
    GetEvents(ctx context.Context, userID string, opts *EventQueryOptions) ([]*AuditEvent, error)
    
    // Health
    Ping(ctx context.Context) error
    Close() error
}
```

#### 11.2 Storage Implementations

```go
// In-Memory (for testing)
import "github.com/yourorg/go-mfa-core/storage/memory"

store := memory.NewStorage(memory.Options{
    CleanupInterval: 5 * time.Minute,
})

// Redis
import "github.com/yourorg/go-mfa-core/storage/redis"

store := redis.NewStorage(redis.Options{
    Client:    redisClient,
    KeyPrefix: "mfa:",
    TTL:       24 * time.Hour,
})

// PostgreSQL
import "github.com/yourorg/go-mfa-core/storage/postgres"

store := postgres.NewStorage(postgres.Options{
    DB:         pgxPool,
    TablePrefix: "mfa_",
    AutoMigrate: true,
})

// MySQL
import "github.com/yourorg/go-mfa-core/storage/mysql"

store := mysql.NewStorage(mysql.Options{
    DB:         sqlDB,
    TablePrefix: "mfa_",
})

// MongoDB
import "github.com/yourorg/go-mfa-core/storage/mongodb"

store := mongodb.NewStorage(mongodb.Options{
    Client:     mongoClient,
    Database:   "auth",
    Collection: "mfa",
})
```

---

### 12. Unified MFA Manager

#### 12.1 Manager Configuration

```go
// The unified manager ties everything together
mfaManager := mfa.NewManager(
    mfa.WithStorage(store),
    
    // Enable methods
    mfa.WithTOTP(totpManager),
    mfa.WithWebAuthn(webauthnManager),
    mfa.WithBackupCodes(backupManager),
    mfa.WithSMS(smsManager),
    mfa.WithEmail(emailManager),
    mfa.WithPush(pushManager),
    
    // Supporting services
    mfa.WithStateMachine(stateMachine),
    mfa.WithSessionManager(sessionManager),
    mfa.WithRecoveryManager(recoveryManager),
    mfa.WithRateLimiter(rateLimiter),
    
    // Configuration
    mfa.WithDefaultMethod(mfa.MethodTOTP),
    mfa.WithAllowedMethods([]mfa.Method{
        mfa.MethodTOTP,
        mfa.MethodWebAuthn,
        mfa.MethodBackupCode,
        mfa.MethodSMS,
    }),
    mfa.WithRequireBackupCodes(true),
    mfa.WithMaxMethods(3),
    
    // Observability
    mfa.WithLogger(slog.Default()),
    mfa.WithMetrics(prometheusRegistry),
    mfa.WithTracer(otelTracer),
)
```

#### 12.2 Unified Operations

```go
// Check if MFA is set up
hasSetup, methods, err := mfaManager.HasMFA(ctx, userID)

// Get available methods for user
available, err := mfaManager.GetAvailableMethods(ctx, userID)

// Begin MFA verification (auto-selects method or allows choice)
challenge, err := mfaManager.BeginVerification(ctx, userID, mfa.BeginOptions{
    PreferredMethod: mfa.MethodTOTP,
    IPAddress:       clientIP,
    DeviceInfo:      deviceInfo,
})

// challenge contains:
// - ID: string
// - Method: mfa.Method
// - ExpiresAt: time.Time
// - Data: interface{} (method-specific data, e.g., WebAuthn options)

// Complete MFA verification
result, err := mfaManager.CompleteVerification(ctx, challenge.ID, mfa.CompleteOptions{
    Method: mfa.MethodTOTP,
    Code:   totpCode,
    // OR
    WebAuthnResponse: webauthnResponse,
    // OR
    BackupCode: backupCode,
})

// result contains:
// - Verified: bool
// - Method: mfa.Method
// - Session: *MFASession
// - Warnings: []string

// One-line verify for simple cases
verified, session, err := mfaManager.Verify(ctx, userID, code, mfa.VerifyOptions{
    AllowedMethods:  []mfa.Method{mfa.MethodTOTP, mfa.MethodBackupCode},
    CreateSession:   true,
    SessionDuration: 24 * time.Hour,
})
```

#### 12.3 Enrollment Operations

```go
// Begin enrollment for a method
enrollment, err := mfaManager.BeginEnrollment(ctx, userID, mfa.EnrollmentOptions{
    Method:              mfa.MethodTOTP,
    GenerateBackupCodes: true,
})

// Complete enrollment
result, err := mfaManager.CompleteEnrollment(ctx, userID, enrollment.Token, mfa.CompleteEnrollmentOptions{
    VerificationCode: totpCode,
    // OR
    WebAuthnResponse: attestationResponse,
})

// Disable MFA method
err := mfaManager.DisableMethod(ctx, userID, mfa.MethodTOTP, mfa.DisableOptions{
    RequireVerification: true,
    VerificationCode:    code,
})

// Disable all MFA
err := mfaManager.DisableAllMFA(ctx, userID, mfa.DisableAllOptions{
    RequireVerification: true,
    VerificationMethod:  mfa.MethodBackupCode,
    VerificationCode:    backupCode,
})
```

---

### 13. HTTP Middleware

#### 13.1 Chi Middleware

```go
import "github.com/yourorg/go-mfa-core/middleware/chi"

// Require MFA for all routes in group
r.Group(func(r chi.Router) {
    r.Use(chimfa.RequireMFA(mfaManager, chimfa.Options{
        SessionKey:       "mfa_session",
        RedirectURL:      "/auth/mfa",
        AllowRemembered:  true,
        CookieName:       "mfa_session_id",
        CookieSecure:     true,
        CookieHTTPOnly:   true,
        CookieSameSite:   http.SameSiteStrictMode,
    }))
    
    r.Get("/dashboard", dashboardHandler)
    r.Get("/settings", settingsHandler)
})

// Require step-up authentication for sensitive routes
r.With(chimfa.RequireStepUp(mfaManager, chimfa.StepUpOptions{
    MaxAge:          5 * time.Minute,
    AllowedMethods:  []mfa.Method{mfa.MethodTOTP, mfa.MethodWebAuthn},
})).Post("/settings/password", changePasswordHandler)
```

#### 13.2 Gin Middleware

```go
import "github.com/yourorg/go-mfa-core/middleware/gin"

// Require MFA
protected := r.Group("/api")
protected.Use(ginmfa.RequireMFA(mfaManager, ginmfa.Options{
    SessionKey:      "mfa_session",
    AbortWithStatus: http.StatusUnauthorized,
}))

// Step-up auth
protected.POST("/transfer", ginmfa.RequireStepUp(mfaManager, ginmfa.StepUpOptions{
    MaxAge: 5 * time.Minute,
}), transferHandler)
```

#### 13.3 Standard Library Middleware

```go
import "github.com/yourorg/go-mfa-core/middleware/stdlib"

// Wrap handlers
mfaRequired := stdlibmfa.RequireMFA(mfaManager, stdlibmfa.Options{
    SessionKey:  "mfa_session",
    RedirectURL: "/auth/mfa",
})

http.Handle("/dashboard", mfaRequired(dashboardHandler))
```

#### 13.4 gRPC Interceptors

```go
import "github.com/yourorg/go-mfa-core/middleware/grpc"

// Unary interceptor
server := grpc.NewServer(
    grpc.UnaryInterceptor(grpcmfa.UnaryServerInterceptor(mfaManager, grpcmfa.Options{
        MetadataKey: "mfa-session-id",
        SkipMethods: []string{"/auth.Auth/Login", "/auth.Auth/MFAVerify"},
    })),
)

// Stream interceptor
server := grpc.NewServer(
    grpc.StreamInterceptor(grpcmfa.StreamServerInterceptor(mfaManager, grpcmfa.Options{
        MetadataKey: "mfa-session-id",
    })),
)
```

---

### 14. Error Handling

#### 14.1 Error Types

```go
package errors

// Base error types
var (
    // General
    ErrNotFound          = errors.New("not found")
    ErrAlreadyExists     = errors.New("already exists")
    ErrInvalidInput      = errors.New("invalid input")
    ErrExpired           = errors.New("expired")
    ErrRateLimited       = errors.New("rate limited")
    
    // TOTP
    ErrTOTPNotEnrolled   = errors.New("TOTP not enrolled")
    ErrTOTPAlreadyEnrolled = errors.New("TOTP already enrolled")
    ErrInvalidTOTPCode   = errors.New("invalid TOTP code")
    ErrTOTPCodeReused    = errors.New("TOTP code already used")
    ErrTOTPDisabled      = errors.New("TOTP disabled")
    
    // WebAuthn
    ErrNoCredentials           = errors.New("no credentials registered")
    ErrCredentialNotFound      = errors.New("credential not found")
    ErrInvalidCredential       = errors.New("invalid credential")
    ErrChallengeExpired        = errors.New("challenge expired")
    ErrChallengeNotFound       = errors.New("challenge not found")
    ErrUserVerificationFailed  = errors.New("user verification failed")
    ErrSignCountMismatch       = errors.New("sign count mismatch (possible cloned authenticator)")
    
    // Backup Codes
    ErrNoBackupCodes      = errors.New("no backup codes")
    ErrInvalidBackupCode  = errors.New("invalid backup code")
    ErrBackupCodeUsed     = errors.New("backup code already used")
    ErrNoCodesRemaining   = errors.New("no backup codes remaining")
    
    // SMS/Email
    ErrInvalidPhoneNumber = errors.New("invalid phone number")
    ErrInvalidEmail       = errors.New("invalid email")
    ErrOTPExpired         = errors.New("OTP expired")
    ErrOTPInvalid         = errors.New("invalid OTP")
    ErrMaxAttemptsExceeded = errors.New("max attempts exceeded")
    
    // Session
    ErrSessionNotFound    = errors.New("session not found")
    ErrSessionExpired     = errors.New("session expired")
    ErrSessionInvalid     = errors.New("session invalid")
    ErrDeviceMismatch     = errors.New("device mismatch")
    ErrIPMismatch         = errors.New("IP mismatch")
    
    // Recovery
    ErrRecoveryInProgress = errors.New("recovery already in progress")
    ErrRecoveryExpired    = errors.New("recovery flow expired")
    ErrRecoveryLocked     = errors.New("recovery locked (too many attempts)")
    
    // State
    ErrInvalidTransition  = errors.New("invalid state transition")
    ErrMFARequired        = errors.New("MFA required")
    ErrMFANotEnabled      = errors.New("MFA not enabled")
)
```

#### 14.2 Error Wrapping

```go
// Errors include context
type MFAError struct {
    Code       string            // machine-readable code
    Message    string            // human-readable message
    Cause      error             // underlying error
    Context    map[string]string // additional context
    HTTPStatus int               // suggested HTTP status
    Retryable  bool              // whether operation can be retried
    RetryAfter time.Duration     // when to retry (for rate limiting)
}

// Usage
if errors.Is(err, mfa.ErrRateLimited) {
    mfaErr := err.(*mfa.MFAError)
    w.Header().Set("Retry-After", mfaErr.RetryAfter.String())
    http.Error(w, mfaErr.Message, mfaErr.HTTPStatus)
}
```

#### 14.3 Error to HTTP Status Mapping

```go
// Automatic HTTP status mapping
status := errors.HTTPStatus(err)
// ErrNotFound -> 404
// ErrRateLimited -> 429
// ErrInvalidInput -> 400
// ErrMFARequired -> 403
// etc.

// JSON error response
response := errors.ToJSON(err)
// {
//   "error": {
//     "code": "TOTP_CODE_REUSED",
//     "message": "This TOTP code has already been used",
//     "retryable": true,
//     "retry_after_seconds": 30
//   }
// }
```

---

### 15. Observability

#### 15.1 Prometheus Metrics

```go
// Built-in metrics
var (
    mfaVerificationTotal = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "mfa_verification_total",
            Help: "Total MFA verification attempts",
        },
        []string{"method", "status"}, // method=totp|webauthn|..., status=success|failure
    )
    
    mfaVerificationDuration = prometheus.NewHistogramVec(
        prometheus.HistogramOpts{
            Name:    "mfa_verification_duration_seconds",
            Help:    "MFA verification duration",
            Buckets: prometheus.DefBuckets,
        },
        []string{"method"},
    )
    
    mfaEnrollmentTotal = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "mfa_enrollment_total",
            Help: "Total MFA enrollments",
        },
        []string{"method", "status"},
    )
    
    mfaSessionsActive = prometheus.NewGauge(
        prometheus.GaugeOpts{
            Name: "mfa_sessions_active",
            Help: "Number of active MFA sessions",
        },
    )
    
    mfaRecoveryAttempts = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "mfa_recovery_attempts_total",
            Help: "Total MFA recovery attempts",
        },
        []string{"method", "status"},
    )
    
    mfaRateLimitHits = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "mfa_rate_limit_hits_total",
            Help: "Total rate limit hits",
        },
        []string{"operation"},
    )
)
```

#### 15.2 Structured Logging

```go
// All operations log structured events
// Example log output (JSON):
{
    "time": "2024-01-15T10:30:00Z",
    "level": "INFO",
    "msg": "MFA verification successful",
    "user_id": "user123",
    "method": "totp",
    "session_id": "sess456",
    "ip_address": "192.168.1.1",
    "duration_ms": 45,
    "trace_id": "abc123"
}

// Error logging includes full context
{
    "time": "2024-01-15T10:30:01Z",
    "level": "WARN",
    "msg": "MFA verification failed",
    "user_id": "user123",
    "method": "totp",
    "error": "TOTP code already used",
    "error_code": "TOTP_CODE_REUSED",
    "ip_address": "192.168.1.1",
    "attempts_remaining": 4,
    "trace_id": "abc124"
}
```

#### 15.3 OpenTelemetry Tracing

```go
// Automatic span creation for all operations
import "go.opentelemetry.io/otel"

// Configure tracer
mfaManager := mfa.NewManager(
    mfa.WithTracer(otel.Tracer("mfa")),
    // ... other options
)

// Traces include:
// - mfa.verify (parent span)
//   - totp.validate
//   - storage.get_secret
//   - replay.check
//   - session.create
```

---

### 16. Testing Utilities

#### 16.1 Mock Implementations

```go
import "github.com/yourorg/go-mfa-core/testing"

// Create mock manager for tests
mockManager := testing.NewMockMFAManager(testing.MockOptions{
    // Pre-configured users
    Users: map[string]*testing.MockUser{
        "user1": {
            TOTPSecret: "JBSWY3DPEHPK3PXP",
            TOTPEnabled: true,
            BackupCodes: []string{"12345678", "87654321"},
        },
    },
    // Control verification behavior
    VerifyFunc: func(userID, code string) bool {
        return code == "123456"
    },
})

// Mock TOTP that returns predictable codes
mockTOTP := testing.NewMockTOTP(testing.MockTOTPOptions{
    FixedCode:   "123456",
    FixedSecret: "JBSWY3DPEHPK3PXP",
})

// Mock time for TOTP testing
clock := testing.NewMockClock(time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC))
manager := totp.NewManager(
    totp.WithClock(clock),
)

// Advance time
clock.Advance(30 * time.Second)
```

#### 16.2 Test Fixtures

```go
import "github.com/yourorg/go-mfa-core/testing/fixtures"

// Generate test data
user := fixtures.User()
totpSecret := fixtures.TOTPSecret()
webauthnCredential := fixtures.WebAuthnCredential()
backupCodes := fixtures.BackupCodes(10)

// Generate valid TOTP code for current time
code := fixtures.ValidTOTPCode(secret)

// Generate expired code
expiredCode := fixtures.ExpiredTOTPCode(secret, time.Now().Add(-5*time.Minute))
```

#### 16.3 Integration Test Helpers

```go
import "github.com/yourorg/go-mfa-core/testing/integration"

// Spin up test infrastructure
suite := integration.NewTestSuite(integration.Options{
    Redis:    true,
    Postgres: true,
})
defer suite.Cleanup()

// Get connected storage
store := suite.PostgresStorage()
redisStore := suite.RedisStorage()

// Run with test containers
func TestMFAFlow(t *testing.T) {
    integration.WithTestContainers(t, func(stores *integration.Stores) {
        manager := mfa.NewManager(
            mfa.WithStorage(stores.Postgres),
        )
        
        // Run tests...
    })
}
```

---

### 17. Security Considerations

#### 17.1 Built-in Protections

```go
// All security features enabled by default

// 1. Constant-time comparison for all secrets
// 2. Secure random generation (crypto/rand)
// 3. Timing attack protection
// 4. Replay attack protection (TOTP)
// 5. Rate limiting on all verification endpoints
// 6. Session binding to prevent session hijacking
// 7. Automatic lockout after failed attempts
// 8. Secure secret storage (encrypted at rest)
// 9. Audit logging for all operations
```

#### 17.2 Security Configuration

```go
// Security-focused configuration
manager := mfa.NewManager(
    // Strict session binding
    mfa.WithSessionBinding(mfa.BindingStrict),
    
    // Require user presence for WebAuthn
    mfa.WithUserVerification(mfa.VerificationRequired),
    
    // Short challenge expiry
    mfa.WithChallengeExpiry(2 * time.Minute),
    
    // Aggressive rate limiting
    mfa.WithRateLimiting(mfa.RateLimitStrict),
    
    // Account lockout
    mfa.WithLockout(mfa.LockoutOptions{
        MaxAttempts:     5,
        LockoutDuration: 15 * time.Minute,
        ResetAfter:      1 * time.Hour,
    }),
    
    // Audit everything
    mfa.WithAuditLogging(mfa.AuditAll),
)
```

---

### 18. Example Application

#### 18.1 Complete Authentication Flow

```go
package main

import (
    "github.com/go-chi/chi/v5"
    "github.com/yourorg/go-mfa-core"
    "github.com/yourorg/go-mfa-core/storage/redis"
    "github.com/yourorg/go-mfa-core/middleware/chi"
)

func main() {
    // Initialize storage
    store := redis.NewStorage(redis.Options{
        Client: redisClient,
    })
    
    // Initialize MFA manager
    mfaManager := mfa.NewManager(
        mfa.WithStorage(store),
        mfa.WithTOTP(totp.NewManager(totp.WithStorage(store))),
        mfa.WithWebAuthn(webauthn.NewManager(
            webauthn.WithStorage(store),
            webauthn.WithRPID("example.com"),
            webauthn.WithRPName("Example App"),
        )),
        mfa.WithBackupCodes(backup.NewManager(backup.WithStorage(store))),
    )
    
    // Setup routes
    r := chi.NewRouter()
    
    // Public routes
    r.Post("/auth/login", loginHandler(mfaManager))
    r.Post("/auth/mfa/verify", mfaVerifyHandler(mfaManager))
    
    // MFA enrollment routes
    r.Route("/auth/mfa", func(r chi.Router) {
        r.Use(requireAuth)  // require primary auth
        
        r.Get("/status", mfaStatusHandler(mfaManager))
        
        // TOTP
        r.Post("/totp/enroll", totpEnrollHandler(mfaManager))
        r.Post("/totp/verify", totpVerifyEnrollHandler(mfaManager))
        r.Delete("/totp", totpDisableHandler(mfaManager))
        
        // WebAuthn
        r.Post("/webauthn/register/begin", webauthnRegisterBeginHandler(mfaManager))
        r.Post("/webauthn/register/finish", webauthnRegisterFinishHandler(mfaManager))
        r.Get("/webauthn/credentials", webauthnListCredentialsHandler(mfaManager))
        r.Delete("/webauthn/credentials/{id}", webauthnDeleteCredentialHandler(mfaManager))
        
        // Backup codes
        r.Post("/backup-codes/generate", backupCodesGenerateHandler(mfaManager))
        r.Get("/backup-codes/status", backupCodesStatusHandler(mfaManager))
    })
    
    // Protected routes (require MFA)
    r.Route("/api", func(r chi.Router) {
        r.Use(requireAuth)
        r.Use(chimfa.RequireMFA(mfaManager, chimfa.Options{
            AllowRemembered: true,
        }))
        
        r.Get("/dashboard", dashboardHandler)
        r.Get("/settings", settingsHandler)
        
        // Sensitive operations (require step-up)
        r.With(chimfa.RequireStepUp(mfaManager, chimfa.StepUpOptions{
            MaxAge: 5 * time.Minute,
        })).Post("/settings/password", changePasswordHandler)
    })
    
    http.ListenAndServe(":8080", r)
}

// Login handler with MFA check
func loginHandler(mfaManager *mfa.Manager) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        // ... validate credentials ...
        
        // Check if MFA is required
        hasMFA, methods, _ := mfaManager.HasMFA(r.Context(), userID)
        if hasMFA {
            // Create MFA challenge
            challenge, _ := mfaManager.BeginVerification(r.Context(), userID, mfa.BeginOptions{})
            
            // Return challenge to client
            json.NewEncoder(w).Encode(map[string]interface{}{
                "mfa_required": true,
                "challenge_id": challenge.ID,
                "methods":      methods,
            })
            return
        }
        
        // No MFA, create session directly
        // ...
    }
}

// MFA verification handler
func mfaVerifyHandler(mfaManager *mfa.Manager) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        var req struct {
            ChallengeID string `json:"challenge_id"`
            Method      string `json:"method"`
            Code        string `json:"code,omitempty"`
            WebAuthn    json.RawMessage `json:"webauthn,omitempty"`
        }
        json.NewDecoder(r.Body).Decode(&req)
        
        result, err := mfaManager.CompleteVerification(r.Context(), req.ChallengeID, mfa.CompleteOptions{
            Method: mfa.Method(req.Method),
            Code:   req.Code,
            // ... WebAuthn response if applicable
        })
        
        if err != nil {
            // Handle error (rate limited, invalid code, etc.)
            http.Error(w, err.Error(), errors.HTTPStatus(err))
            return
        }
        
        // MFA successful, create session
        json.NewEncoder(w).Encode(map[string]interface{}{
            "success":    true,
            "session_id": result.Session.ID,
        })
    }
}
```

---

## Implementation Priority

### Phase 1: Core (MVP)
1. ✅ TOTP with replay protection
2. ✅ Backup codes with secure hashing
3. ✅ In-memory storage backend
4. ✅ Basic rate limiting
5. ✅ Core error types

### Phase 2: WebAuthn
1. WebAuthn registration/authentication ceremonies
2. Credential management
3. Passkey support (discoverable credentials)

### Phase 3: Storage & Session
1. Redis storage backend
2. PostgreSQL storage backend
3. Session management
4. Device fingerprinting

### Phase 4: Additional Methods
1. SMS OTP
2. Email OTP
3. Push notifications

### Phase 5: Advanced Features
1. State machine
2. Account recovery flows
3. Middleware for popular frameworks
4. Prometheus metrics
5. OpenTelemetry tracing

### Phase 6: Polish
1. Documentation
2. Examples
3. Test utilities
4. Security audit
5. Performance optimization

---

## API Design Principles

### 1. Consistent Naming
- `Begin*` / `Complete*` for multi-step operations
- `Get*` / `Set*` / `Delete*` for CRUD
- `List*` for collections
- `Verify*` for validation
- `Is*` / `Has*` for boolean checks

### 2. Options Pattern
```go
// All configurable methods use options pattern
manager.Verify(ctx, userID, code, VerifyOptions{
    AllowBackupCode: true,
    TrackUsage:      true,
})
```

### 3. Context-First
```go
// All methods take context as first argument
func (m *Manager) Verify(ctx context.Context, ...) error
```

### 4. Errors as Values
```go
// Sentinel errors for type checking
if errors.Is(err, mfa.ErrRateLimited) {
    // handle rate limiting
}
```

### 5. Interface Segregation
```go
// Small, focused interfaces
type TOTPVerifier interface {
    Verify(ctx context.Context, userID, code string) error
}

type TOTPEnroller interface {
    BeginEnrollment(ctx context.Context, userID string) (*Enrollment, error)
    CompleteEnrollment(ctx context.Context, userID, token, code string) error
}
```

---

## Go Module Information

```go
module github.com/yourorg/go-mfa-core

go 1.21

require (
    // Core (no external dependencies)
)

// Storage adapters (separate modules)
// github.com/yourorg/go-mfa-core/storage/redis
// github.com/yourorg/go-mfa-core/storage/postgres
// github.com/yourorg/go-mfa-core/storage/mysql
// github.com/yourorg/go-mfa-core/storage/mongodb

// Middleware (separate modules)
// github.com/yourorg/go-mfa-core/middleware/chi
// github.com/yourorg/go-mfa-core/middleware/gin
// github.com/yourorg/go-mfa-core/middleware/echo
```

---

## License

MIT License

---

## Contributing

See CONTRIBUTING.md for guidelines.

---

This document serves as the comprehensive specification for the `go-mfa-core` library. It should be used as the reference for implementation, ensuring consistency across all features and components.
