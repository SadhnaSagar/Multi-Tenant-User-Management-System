package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

type MembershipSummary struct {
	TenantID         uuid.UUID `json:"tenant_id"`
	Name             string    `json:"name"`
	Code             string    `json:"code"`
	TenantStatus     string    `json:"tenant_status" example:"active"`
	MembershipStatus string    `json:"membership_status" example:"active"`
	JoinedAt         time.Time `json:"joined_at"`
}

type RoleSummary struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	IsOwner bool      `json:"is_owner"`
}

type MeResponse struct {
	User             UserSummary         `json:"user"`
	Scope            string              `json:"scope" example:"tenant"`
	Tenant           *TenantSummary      `json:"tenant,omitempty"`
	Roles            []RoleSummary       `json:"roles"`
	Permissions      []string            `json:"permissions"`
	MFASetupRequired bool                `json:"mfa_setup_required"`
	Memberships      []MembershipSummary `json:"memberships"`
}

// Me returns the caller's profile, current tenant, roles, effective
// permissions and the list of tenants they can switch to.
func (s *Service) Me(ctx context.Context, p authz.Principal) (*MeResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	out := &MeResponse{User: userSummary(u), Scope: string(p.Scope), Permissions: p.Permissions.Codes(),
		Roles: []RoleSummary{}, MFASetupRequired: p.MFASetupPending}
	if p.Scope == authz.ScopeTenant {
		t, err := s.repo.GetTenantByID(ctx, p.TenantID)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		out.Tenant = &TenantSummary{ID: t.ID, Name: t.Name, Code: t.Code}
		roles, err := s.repo.ListUserRoles(ctx, dbgen.ListUserRolesParams{TenantID: p.TenantID, UserID: p.UserID})
		if err != nil {
			return nil, apperr.Internal(err)
		}
		for _, r := range roles {
			out.Roles = append(out.Roles, RoleSummary{ID: r.ID, Name: r.Name, IsOwner: r.IsOwner})
		}
	}
	ms, err := s.repo.ListUserTenants(ctx, p.UserID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out.Memberships = make([]MembershipSummary, 0, len(ms))
	for _, m := range ms {
		out.Memberships = append(out.Memberships, MembershipSummary{TenantID: m.ID, Name: m.Name, Code: m.Code,
			TenantStatus: m.TenantStatus, MembershipStatus: m.MembershipStatus, JoinedAt: m.JoinedAt})
	}
	return out, nil
}

// UpdateProfile lets a user change their own display name.
func (s *Service) UpdateProfile(ctx context.Context, p authz.Principal, fullName string) (*UserSummary, error) {
	var out UserSummary
	err := s.tx.WithTx(ctx, func(r Repository) error {
		before, err := r.GetUserByIDForUpdate(ctx, p.UserID)
		if err != nil {
			return err
		}
		u, err := r.UpdateUserProfile(ctx, dbgen.UpdateUserProfileParams{ID: p.UserID, FullName: strings.TrimSpace(fullName)})
		if err != nil {
			return err
		}
		out = userSummary(u)
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserUpdated,
			TargetType: "user", TargetID: p.UserID.String(),
			Metadata: map[string]any{"self": true, "changes": map[string]any{"full_name": map[string]string{"from": before.FullName, "to": u.FullName}}}})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &out, nil
}

// PasswordPolicyFor returns the effective policy for a user: the platform base
// policy merged with the strictest policy of every tenant they belong to.
func PasswordPolicyFor(ctx context.Context, repo interface {
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (dbgen.GetStrictestPasswordPolicyRow, error)
}, userID uuid.UUID) (security.PasswordPolicy, error) {
	row, err := repo.GetStrictestPasswordPolicy(ctx, userID)
	if err != nil {
		return security.PasswordPolicy{}, err
	}
	return security.BasePolicy.Merge(security.PasswordPolicy{
		MinLength: int(row.MinLength), RequireUpper: row.RequireUpper, RequireLower: row.RequireLower,
		RequireNumber: row.RequireNumber, RequireSymbol: row.RequireSymbol,
	}), nil
}

// WeakPassword builds the standard error for policy violations.
func WeakPassword(problems []string) error {
	return &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
		Message: "password does not meet the organization's password policy", Details: map[string]any{"password": problems}}
}

// ChangePassword verifies the current password, enforces the policy and
// signs out every other session.
func (s *Service) ChangePassword(ctx context.Context, p authz.Principal, current, next string) error {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return apperr.NotFound("user")
	}
	if !s.hasher.Compare(u.PasswordHash, current) {
		return apperr.Unauthenticated(apperr.CodeInvalidCredentials, "current password is incorrect")
	}
	if current == next {
		return apperr.Invalid("the new password must be different from the current one")
	}
	policy, err := PasswordPolicyFor(ctx, s.repo, u.ID)
	if err != nil {
		return apperr.Internal(err)
	}
	if problems := policy.Validate(next); len(problems) > 0 {
		return WeakPassword(problems)
	}
	hash, err := s.hasher.Hash(next)
	if err != nil {
		return apperr.Internal(err)
	}
	var revoked []uuid.UUID
	reason := "password_changed"
	err = s.tx.WithTx(ctx, func(r Repository) error {
		if err := r.UpdateUserPassword(ctx, dbgen.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		if err := r.InvalidateUserResetTokens(ctx, u.ID); err != nil {
			return err
		}
		ids, err := r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: u.ID, KeepSessionID: p.SessionID, Reason: &reason})
		if err != nil {
			return err
		}
		revoked = ids
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserPasswordChanged,
			TargetType: "user", TargetID: u.ID.String(), Metadata: map[string]any{"other_sessions_revoked": len(ids)}})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, revoked...)
	s.sendAsync("password_changed", mailer.PasswordChangedEmail(u.Email))
	return nil
}

// ---------------------------------------------------------------------------
// MFA (TOTP)
// ---------------------------------------------------------------------------

type MFASetupResponse struct {
	Secret     string `json:"secret" example:"JBSWY3DPEHPK3PXP"`
	OTPAuthURL string `json:"otpauth_url" example:"otpauth://totp/UserManagement:owner@neosofttech.test?..."`
	QRCodePNG  string `json:"qr_code_png" example:"data:image/png;base64,iVBORw0..."`
}

// SetupMFA generates a new TOTP secret (stored encrypted, not yet active).
func (s *Service) SetupMFA(ctx context.Context, p authz.Principal) (*MFASetupResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	if u.MfaEnabled {
		return nil, apperr.Conflict(apperr.CodeConflict, "two-factor authentication is already enabled")
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: s.opts.MFAIssuer, AccountName: u.Email})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	enc, err := s.enc.Encrypt(key.Secret())
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if err := s.repo.SetUserMFASecret(ctx, dbgen.SetUserMFASecretParams{ID: u.ID, MfaSecretEnc: &enc}); err != nil {
		return nil, apperr.Internal(err)
	}
	img, err := key.Image(220, 220)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, apperr.Internal(err)
	}
	return &MFASetupResponse{Secret: key.Secret(), OTPAuthURL: key.URL(),
		QRCodePNG: "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())}, nil
}

type MFAEnableResponse struct {
	BackupCodes []string `json:"backup_codes" example:"k7f3-9xqp,2mzt-c8wh"`
}

const backupCodeCount = 10

// EnableMFA activates MFA after the user proves their authenticator works and
// returns one-time backup codes (shown once).
func (s *Service) EnableMFA(ctx context.Context, p authz.Principal, code string) (*MFAEnableResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	if u.MfaEnabled {
		return nil, apperr.Conflict(apperr.CodeConflict, "two-factor authentication is already enabled")
	}
	if u.MfaSecretEnc == nil {
		return nil, apperr.Conflict(apperr.CodeConflict, "call /me/mfa/setup first")
	}
	ok, err := s.validateTOTP(ctx, u, code)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !ok {
		return nil, apperr.Invalid("invalid authentication code").WithDetails(map[string]string{"code": "does not match"})
	}
	codes := make([]string, backupCodeCount)
	hashes := make([]string, backupCodeCount)
	for i := range codes {
		codes[i] = security.BackupCode()
		h, err := bcrypt.GenerateFromPassword([]byte(codes[i]), bcrypt.DefaultCost)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		hashes[i] = string(h)
	}
	err = s.tx.WithTx(ctx, func(r Repository) error {
		if err := r.EnableUserMFA(ctx, u.ID); err != nil {
			return err
		}
		if err := r.DeleteUserBackupCodes(ctx, u.ID); err != nil {
			return err
		}
		for _, h := range hashes {
			if err := r.InsertBackupCode(ctx, dbgen.InsertBackupCodeParams{UserID: u.ID, CodeHash: h}); err != nil {
				return err
			}
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserMFAEnabled,
			TargetType: "user", TargetID: u.ID.String()})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &MFAEnableResponse{BackupCodes: codes}, nil
}

// DisableMFA turns MFA off (password + current code required). Not allowed
// while any of the user's organizations enforces MFA.
func (s *Service) DisableMFA(ctx context.Context, p authz.Principal, password, code string) error {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return apperr.NotFound("user")
	}
	if !u.MfaEnabled {
		return apperr.Conflict(apperr.CodeConflict, "two-factor authentication is not enabled")
	}
	if !s.hasher.Compare(u.PasswordHash, password) {
		return apperr.Unauthenticated(apperr.CodeInvalidCredentials, "password is incorrect")
	}
	if _, ok, err := s.verifySecondFactor(ctx, u, code); err != nil {
		return apperr.Internal(err)
	} else if !ok {
		return apperr.Invalid("invalid authentication code")
	}
	pol, err := s.repo.GetStrictestPasswordPolicy(ctx, u.ID)
	if err != nil {
		return apperr.Internal(err)
	}
	if pol.RequireMfa {
		return apperr.Forbidden("an organization you belong to requires two-factor authentication")
	}
	err = s.tx.WithTx(ctx, func(r Repository) error {
		if err := r.DisableUserMFA(ctx, u.ID); err != nil {
			return err
		}
		if err := r.DeleteUserBackupCodes(ctx, u.ID); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserMFADisabled,
			TargetType: "user", TargetID: u.ID.String()})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	return nil
}

// verifySecondFactor accepts a TOTP code or an unused backup code.
func (s *Service) verifySecondFactor(ctx context.Context, u dbgen.User, code string) (string, bool, error) {
	code = strings.TrimSpace(code)
	if len(code) == 6 && isDigits(code) {
		ok, err := s.validateTOTP(ctx, u, code)
		return "totp", ok, err
	}
	norm := security.NormalizeBackupCode(code)
	codes, err := s.repo.ListUnusedBackupCodes(ctx, u.ID)
	if err != nil {
		return "", false, err
	}
	for _, bc := range codes {
		if bcrypt.CompareHashAndPassword([]byte(bc.CodeHash), []byte(norm)) == nil {
			n, err := s.repo.UseBackupCode(ctx, bc.ID)
			if err != nil {
				return "", false, err
			}
			return "backup_code", n == 1, nil
		}
	}
	return "backup_code", false, nil
}

// validateTOTP checks a code (±1 step clock skew) and rejects replays of the
// same code within its validity window.
func (s *Service) validateTOTP(ctx context.Context, u dbgen.User, code string) (bool, error) {
	if u.MfaSecretEnc == nil {
		return false, nil
	}
	secret, err := s.enc.Decrypt(*u.MfaSecretEnc)
	if err != nil {
		return false, fmt.Errorf("decrypt mfa secret: %w", err)
	}
	// A malformed code yields an error from the library; it is simply an invalid code.
	if ok, _ := totp.ValidateCustom(code, secret, s.now().UTC(), totp.ValidateOpts{
		Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	}); !ok {
		return false, nil
	}
	fresh, err := s.rdb.SetNX(ctx, "mfa:used:"+u.ID.String()+":"+code, 1, 90*time.Second).Result()
	if err != nil {
		s.log.Warn("totp replay check unavailable", "error", err)
		return true, nil
	}
	return fresh, nil
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

type SessionDTO struct {
	ID          uuid.UUID      `json:"id"`
	Tenant      *TenantSummary `json:"tenant,omitempty"`
	UserAgent   string         `json:"user_agent" example:"Mozilla/5.0 ..."`
	IPAddress   string         `json:"ip_address" example:"203.0.113.7"`
	MFAVerified bool           `json:"mfa_verified"`
	Current     bool           `json:"current"`
	CreatedAt   time.Time      `json:"created_at"`
	LastUsedAt  time.Time      `json:"last_used_at"`
	ExpiresAt   time.Time      `json:"expires_at"`
}

func (s *Service) ListMySessions(ctx context.Context, p authz.Principal) ([]SessionDTO, error) {
	rows, err := s.repo.ListUserSessions(ctx, p.UserID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out := make([]SessionDTO, 0, len(rows))
	for _, r := range rows {
		d := SessionDTO{ID: r.ID, UserAgent: r.UserAgent, IPAddress: r.IpAddress, MFAVerified: r.MfaVerified,
			Current: r.ID == p.SessionID, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, ExpiresAt: r.ExpiresAt}
		if r.TenantID != nil && r.TenantName != nil {
			d.Tenant = &TenantSummary{ID: *r.TenantID, Name: *r.TenantName, Code: deref(r.TenantCode)}
		}
		out = append(out, d)
	}
	return out, nil
}

// RevokeMySession signs out one of the caller's own sessions (any device).
func (s *Service) RevokeMySession(ctx context.Context, p authz.Principal, sessionID uuid.UUID) error {
	reason := "revoked_by_user"
	err := s.tx.WithTx(ctx, func(r Repository) error {
		n, err := r.RevokeUserSession(ctx, dbgen.RevokeUserSessionParams{ID: sessionID, UserID: p.UserID, Reason: &reason})
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.NotFound("session")
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionSessionRevoked,
			TargetType: "session", TargetID: sessionID.String()})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, sessionID)
	return nil
}

// RevokeAllMySessions signs the user out everywhere (optionally keeping the current session).
func (s *Service) RevokeAllMySessions(ctx context.Context, p authz.Principal, keepCurrent bool) (int, error) {
	keep := uuid.Nil
	if keepCurrent {
		keep = p.SessionID
	}
	reason := "logout_everywhere"
	var ids []uuid.UUID
	err := s.tx.WithTx(ctx, func(r Repository) error {
		var err error
		ids, err = r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: p.UserID, KeepSessionID: keep, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserSessionsRevoked,
			TargetType: "user", TargetID: p.UserID.String(), Metadata: map[string]any{"count": len(ids), "self": true}})
	})
	if err != nil {
		return 0, apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, ids...)
	return len(ids), nil
}

// ListUserSessions lets an admin see a member's active sessions in this tenant.
func (s *Service) ListUserSessions(ctx context.Context, p authz.Principal, userID uuid.UUID) ([]SessionDTO, error) {
	if _, err := s.repo.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: p.TenantID, UserID: userID}); err != nil {
		if database.IsNoRows(err) {
			return nil, apperr.NotFound("user")
		}
		return nil, apperr.Internal(err)
	}
	rows, err := s.repo.ListTenantUserSessions(ctx, dbgen.ListTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out := make([]SessionDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, SessionDTO{ID: r.ID, UserAgent: r.UserAgent, IPAddress: r.IpAddress, MFAVerified: r.MfaVerified,
			Current: r.ID == p.SessionID, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, ExpiresAt: r.ExpiresAt})
	}
	return out, nil
}

// RevokeUserSessions force-logs-out a member from this tenant.
func (s *Service) RevokeUserSessions(ctx context.Context, p authz.Principal, userID uuid.UUID) (int, error) {
	reason := "revoked_by_admin"
	var ids []uuid.UUID
	err := s.tx.WithTx(ctx, func(r Repository) error {
		if _, err := r.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: p.TenantID, UserID: userID}); err != nil {
			if database.IsNoRows(err) {
				return apperr.NotFound("user")
			}
			return err
		}
		var err error
		ids, err = r.RevokeTenantUserSessions(ctx, dbgen.RevokeTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionUserSessionsRevoked,
			TargetType: "user", TargetID: userID.String(), Metadata: map[string]any{"count": len(ids)}})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return 0, err
		}
		return 0, apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, ids...)
	return len(ids), nil
}

// ---------------------------------------------------------------------------
// Forgot / reset password
// ---------------------------------------------------------------------------

// ForgotPassword always succeeds from the caller's point of view (no account
// enumeration). If the account exists, a one-time reset link is e-mailed.
func (s *Service) ForgotPassword(ctx context.Context, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	u, err := s.repo.GetUserByEmail(ctx, email)
	if database.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return apperr.Internal(err)
	}
	if u.Status != "active" {
		return nil
	}
	token := security.RandomToken(32)
	exp := s.now().Add(s.opts.PasswordResetTTL)
	err = s.tx.WithTx(ctx, func(r Repository) error {
		if err := r.InvalidateUserResetTokens(ctx, u.ID); err != nil {
			return err
		}
		if err := r.CreatePasswordResetToken(ctx, dbgen.CreatePasswordResetTokenParams{
			UserID: u.ID, TokenHash: security.HashToken(token), ExpiresAt: exp}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{Action: audit.ActionPasswordResetRequest, TargetType: "user",
			TargetID: u.ID.String(), ActorEmail: u.Email, ActorType: "anonymous"})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	link := s.opts.AppBaseURL + "/reset-password?token=" + url.QueryEscape(token)
	s.sendAsync("password_reset", mailer.PasswordResetEmail(u.Email, link, s.opts.PasswordResetTTL))
	return nil
}

// ResetPassword consumes a reset token, sets the new password, unlocks the
// account and signs out every session.
func (s *Service) ResetPassword(ctx context.Context, token, newPassword string) error {
	rt, err := s.repo.GetPasswordResetToken(ctx, security.HashToken(token))
	if database.IsNoRows(err) {
		return apperr.Invalid("this reset link is invalid or has expired")
	}
	if err != nil {
		return apperr.Internal(err)
	}
	if rt.UsedAt != nil || rt.ExpiresAt.Before(s.now()) {
		return apperr.Invalid("this reset link is invalid or has expired")
	}
	u, err := s.repo.GetUserByID(ctx, rt.UserID)
	if err != nil {
		return apperr.Invalid("this reset link is invalid or has expired")
	}
	policy, err := PasswordPolicyFor(ctx, s.repo, u.ID)
	if err != nil {
		return apperr.Internal(err)
	}
	if problems := policy.Validate(newPassword); len(problems) > 0 {
		return WeakPassword(problems)
	}
	hash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return apperr.Internal(err)
	}
	var revoked []uuid.UUID
	reason := "password_reset"
	err = s.tx.WithTx(ctx, func(r Repository) error {
		n, err := r.UsePasswordResetToken(ctx, rt.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.Invalid("this reset link is invalid or has expired")
		}
		if err := r.UpdateUserPassword(ctx, dbgen.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		revoked, err = r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: u.ID, KeepSessionID: uuid.Nil, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{Action: audit.ActionPasswordResetDone, TargetType: "user",
			TargetID: u.ID.String(), ActorID: &u.ID, ActorEmail: u.Email, ActorType: "user",
			Metadata: map[string]any{"sessions_revoked": len(revoked)}})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, revoked...)
	s.sendAsync("password_changed", mailer.PasswordChangedEmail(u.Email))
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
