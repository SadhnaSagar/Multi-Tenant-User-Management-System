package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/reqctx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the auth module's persistence port (implemented by sqlc's dbgen.Queries).
type Repository interface {
	audit.Writer
	GetUserByID(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	GetUserByIDForUpdate(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	UpdateUserProfile(ctx context.Context, arg dbgen.UpdateUserProfileParams) (dbgen.User, error)
	UpdateUserPassword(ctx context.Context, arg dbgen.UpdateUserPasswordParams) error
	RecordLoginFailure(ctx context.Context, arg dbgen.RecordLoginFailureParams) (dbgen.RecordLoginFailureRow, error)
	RecordLoginSuccess(ctx context.Context, id uuid.UUID) error
	SetUserMFASecret(ctx context.Context, arg dbgen.SetUserMFASecretParams) error
	EnableUserMFA(ctx context.Context, id uuid.UUID) error
	DisableUserMFA(ctx context.Context, id uuid.UUID) error
	InsertBackupCode(ctx context.Context, arg dbgen.InsertBackupCodeParams) error
	ListUnusedBackupCodes(ctx context.Context, userID uuid.UUID) ([]dbgen.UserBackupCode, error)
	UseBackupCode(ctx context.Context, id uuid.UUID) (int64, error)
	DeleteUserBackupCodes(ctx context.Context, userID uuid.UUID) error
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (dbgen.GetStrictestPasswordPolicyRow, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	GetTenantByCode(ctx context.Context, code string) (dbgen.Tenant, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
	ListUserTenants(ctx context.Context, userID uuid.UUID) ([]dbgen.ListUserTenantsRow, error)
	ListUserRoles(ctx context.Context, arg dbgen.ListUserRolesParams) ([]dbgen.Role, error)

	CreateSession(ctx context.Context, arg dbgen.CreateSessionParams) (dbgen.Session, error)
	GetSession(ctx context.Context, id uuid.UUID) (dbgen.Session, error)
	TouchSession(ctx context.Context, arg dbgen.TouchSessionParams) error
	RevokeSession(ctx context.Context, arg dbgen.RevokeSessionParams) (int64, error)
	RevokeUserSession(ctx context.Context, arg dbgen.RevokeUserSessionParams) (int64, error)
	RevokeUserSessions(ctx context.Context, arg dbgen.RevokeUserSessionsParams) ([]uuid.UUID, error)
	RevokeTenantUserSessions(ctx context.Context, arg dbgen.RevokeTenantUserSessionsParams) ([]uuid.UUID, error)
	ListUserSessions(ctx context.Context, userID uuid.UUID) ([]dbgen.ListUserSessionsRow, error)
	ListTenantUserSessions(ctx context.Context, arg dbgen.ListTenantUserSessionsParams) ([]dbgen.Session, error)
	CreateRefreshToken(ctx context.Context, arg dbgen.CreateRefreshTokenParams) (dbgen.RefreshToken, error)
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (dbgen.GetRefreshTokenByHashRow, error)
	MarkRefreshTokenUsed(ctx context.Context, id uuid.UUID) (int64, error)

	CreatePasswordResetToken(ctx context.Context, arg dbgen.CreatePasswordResetTokenParams) error
	GetPasswordResetToken(ctx context.Context, tokenHash string) (dbgen.PasswordResetToken, error)
	UsePasswordResetToken(ctx context.Context, id uuid.UUID) (int64, error)
	InvalidateUserResetTokens(ctx context.Context, userID uuid.UUID) error
}

// SessionStore is the subset of the authz resolver the auth service needs.
type SessionStore interface {
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
	CheckMembership(ctx context.Context, tenantID, userID uuid.UUID) error
	Permissions(ctx context.Context, tenantID, userID uuid.UUID) (authz.PermissionSet, error)
}

type Options struct {
	RefreshTTL       time.Duration
	MaxLoginAttempts int
	LockoutDuration  time.Duration
	PasswordResetTTL time.Duration
	AppBaseURL       string
	MFAIssuer        string
}

type Service struct {
	repo     Repository
	tx       database.Tx[Repository]
	tokens   *TokenManager
	hasher   *security.Hasher
	enc      *security.Encryptor
	sessions SessionStore
	rdb      *redis.Client
	mail     mailer.Sender
	audit    *audit.Recorder
	metrics  *metrics.Metrics
	log      *slog.Logger
	opts     Options
	now      func() time.Time
}

func NewService(repo Repository, tx database.Tx[Repository], tokens *TokenManager, hasher *security.Hasher,
	enc *security.Encryptor, sessions SessionStore, rdb *redis.Client, mail mailer.Sender,
	rec *audit.Recorder, m *metrics.Metrics, log *slog.Logger, opts Options) *Service {
	if opts.MFAIssuer == "" {
		opts.MFAIssuer = "UserManagement"
	}
	return &Service{repo: repo, tx: tx, tokens: tokens, hasher: hasher, enc: enc, sessions: sessions,
		rdb: rdb, mail: mail, audit: rec, metrics: m, log: log, opts: opts, now: time.Now}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type TenantSummary struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name" example:"NeoSoft Technologies"`
	Code string    `json:"code" example:"neosofttech"`
}

type UserSummary struct {
	ID              uuid.UUID `json:"id"`
	Email           string    `json:"email" example:"owner@neosofttech.test"`
	FullName        string    `json:"full_name" example:"Asha Owner"`
	MFAEnabled      bool      `json:"mfa_enabled"`
	IsPlatformAdmin bool      `json:"is_platform_admin"`
}

type TokenResponse struct {
	AccessToken      string         `json:"access_token"`
	RefreshToken     string         `json:"refresh_token"`
	TokenType        string         `json:"token_type" example:"Bearer"`
	ExpiresIn        int            `json:"expires_in" example:"900"`
	RefreshExpiresIn int            `json:"refresh_expires_in" example:"604800"`
	Scope            string         `json:"scope" example:"tenant"`
	MFASetupRequired bool           `json:"mfa_setup_required"`
	Tenant           *TenantSummary `json:"tenant,omitempty"`
	User             UserSummary    `json:"user"`
}

// LoginResponse is either a token pair or an MFA challenge.
type LoginResponse struct {
	MFARequired bool   `json:"mfa_required"`
	MFAToken    string `json:"mfa_token,omitempty"`
	*TokenResponse
}

func userSummary(u dbgen.User) UserSummary {
	return UserSummary{ID: u.ID, Email: u.Email, FullName: u.FullName, MFAEnabled: u.MfaEnabled, IsPlatformAdmin: u.IsPlatformAdmin}
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

type LoginInput struct {
	Email      string
	Password   string
	TenantCode string
}

var errInvalidCredentials = apperr.Unauthenticated(apperr.CodeInvalidCredentials, "invalid e-mail, password or organization code")

// Login verifies credentials and returns tokens scoped to one tenant (or the
// platform scope for super-admins who omit tenant_code). If the user has MFA
// enabled an MFA challenge token is returned instead.
func (s *Service) Login(ctx context.Context, in LoginInput) (*LoginResponse, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	code := strings.ToLower(strings.TrimSpace(in.TenantCode))

	user, err := s.repo.GetUserByEmail(ctx, email)
	if database.IsNoRows(err) {
		s.hasher.CompareDummy(in.Password) // equalise timing: no user enumeration
		s.loginFailed(ctx, nil, nil, email, "unknown_email")
		return nil, errInvalidCredentials
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if user.LockedUntil != nil && user.LockedUntil.After(s.now()) {
		s.loginFailed(ctx, nil, &user.ID, email, "account_locked")
		return nil, apperr.Locked("too many failed attempts; the account is temporarily locked").
			WithDetails(map[string]any{"locked_until": user.LockedUntil.UTC()})
	}
	if !s.hasher.Compare(user.PasswordHash, in.Password) {
		return nil, s.registerFailure(ctx, user, nil, "bad_password")
	}
	if user.Status != "active" {
		s.loginFailed(ctx, nil, &user.ID, email, "user_disabled")
		return nil, errInvalidCredentials
	}

	scope, tenant, err := s.resolveLoginScope(ctx, user, code)
	if err != nil {
		return nil, err
	}
	var tenantID uuid.UUID
	if tenant != nil {
		tenantID = tenant.ID
	}

	if user.MfaEnabled {
		tok, err := s.tokens.IssueMFAChallenge(user.ID, tenantID, user.Email, scope)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		s.metrics.Logins.WithLabelValues("mfa_challenge").Inc()
		return &LoginResponse{MFARequired: true, MFAToken: tok}, nil
	}

	tr, err := s.completeLogin(ctx, user, tenant, scope, false, map[string]any{"mfa": false})
	if err != nil {
		return nil, err
	}
	return &LoginResponse{TokenResponse: tr}, nil
}

// resolveLoginScope decides which tenant (if any) the session is bound to.
func (s *Service) resolveLoginScope(ctx context.Context, user dbgen.User, code string) (authz.Scope, *dbgen.Tenant, error) {
	if code == "" {
		if !user.IsPlatformAdmin {
			return "", nil, apperr.Invalid("tenant_code is required").
				WithDetails([]map[string]string{{"field": "tenant_code", "rule": "required", "message": "is required"}})
		}
		return authz.ScopePlatform, nil, nil
	}
	t, err := s.repo.GetTenantByCode(ctx, code)
	if database.IsNoRows(err) {
		s.loginFailed(ctx, nil, &user.ID, user.Email, "unknown_tenant")
		return "", nil, errInvalidCredentials
	}
	if err != nil {
		return "", nil, apperr.Internal(err)
	}
	m, err := s.repo.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: t.ID, UserID: user.ID})
	if database.IsNoRows(err) {
		s.loginFailed(ctx, &t.ID, &user.ID, user.Email, "not_a_member")
		return "", nil, errInvalidCredentials
	}
	if err != nil {
		return "", nil, apperr.Internal(err)
	}
	if t.Status != "active" {
		s.loginFailed(ctx, &t.ID, &user.ID, user.Email, "tenant_suspended")
		return "", nil, apperr.Unauthenticated(apperr.CodeTenantSuspended, "this organization is suspended")
	}
	if m.Status != "active" {
		s.loginFailed(ctx, &t.ID, &user.ID, user.Email, "membership_disabled")
		return "", nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "your access to this organization is disabled")
	}
	return authz.ScopeTenant, &t, nil
}

type MFALoginInput struct {
	MFAToken string
	Code     string
}

// LoginMFA completes a login that required a second factor (TOTP or backup code).
func (s *Service) LoginMFA(ctx context.Context, in MFALoginInput) (*TokenResponse, error) {
	claims, err := s.tokens.Parse(in.MFAToken, tokenTypeMFA)
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid or expired MFA token; log in again")
	}
	userID, tenantID, _, err := claims.ids()
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid MFA token")
	}
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid MFA token")
	}
	if user.LockedUntil != nil && user.LockedUntil.After(s.now()) {
		return nil, apperr.Locked("too many failed attempts; the account is temporarily locked").
			WithDetails(map[string]any{"locked_until": user.LockedUntil.UTC()})
	}
	method, ok, err := s.verifySecondFactor(ctx, user, in.Code)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var tp *uuid.UUID
	if tenantID != uuid.Nil {
		tp = &tenantID
	}
	if !ok {
		return nil, s.registerFailure(ctx, user, tp, "bad_mfa_code")
	}

	var tenant *dbgen.Tenant
	scope := authz.Scope(claims.Scope)
	if scope == authz.ScopeTenant {
		t, err := s.repo.GetTenantByID(ctx, tenantID)
		if err != nil {
			return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid MFA token")
		}
		if err := s.sessions.CheckMembership(ctx, t.ID, user.ID); err != nil {
			return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "your access to this organization is not active")
		}
		tenant = &t
	}
	return s.completeLogin(ctx, user, tenant, scope, true, map[string]any{"mfa": true, "mfa_method": method})
}

// completeLogin opens a session, issues tokens and records the success.
func (s *Service) completeLogin(ctx context.Context, user dbgen.User, tenant *dbgen.Tenant, scope authz.Scope,
	mfaVerified bool, md map[string]any) (*TokenResponse, error) {
	var tr *TokenResponse
	err := s.tx.WithTx(ctx, func(r Repository) error {
		var err error
		tr, err = s.issueSession(ctx, r, user, tenant, scope, mfaVerified)
		if err != nil {
			return err
		}
		if err := r.RecordLoginSuccess(ctx, user.ID); err != nil {
			return err
		}
		var tid *uuid.UUID
		if tenant != nil {
			tid = &tenant.ID
		}
		md["scope"] = string(scope)
		return s.audit.Record(ctx, r, audit.Entry{
			TenantID: tid, Action: audit.ActionLoginSucceeded, TargetType: "user", TargetID: user.ID.String(),
			ActorID: &user.ID, ActorEmail: user.Email, ActorType: string(authz.ActorUser), Metadata: md,
		})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	s.metrics.Logins.WithLabelValues("success").Inc()
	return tr, nil
}

// issueSession creates a session + refresh token and signs an access token.
func (s *Service) issueSession(ctx context.Context, r Repository, user dbgen.User, tenant *dbgen.Tenant,
	scope authz.Scope, mfaVerified bool) (*TokenResponse, error) {
	meta := reqctx.From(ctx)
	var tid *uuid.UUID
	var summary *TenantSummary
	mfaSetup := false
	if tenant != nil {
		tid = &tenant.ID
		summary = &TenantSummary{ID: tenant.ID, Name: tenant.Name, Code: tenant.Code}
		mfaSetup = tenant.RequireMfa && !user.MfaEnabled
	}
	refreshExp := s.now().Add(s.opts.RefreshTTL)
	sess, err := r.CreateSession(ctx, dbgen.CreateSessionParams{
		UserID: user.ID, TenantID: tid, UserAgent: truncate(meta.UserAgent, 512), IpAddress: meta.IP,
		MfaVerified: mfaVerified, ExpiresAt: refreshExp,
	})
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	refresh := security.RandomToken(32)
	if _, err := r.CreateRefreshToken(ctx, dbgen.CreateRefreshTokenParams{
		SessionID: sess.ID, TokenHash: security.HashToken(refresh), ExpiresAt: refreshExp,
	}); err != nil {
		return nil, fmt.Errorf("create refresh token: %w", err)
	}
	var tenantID uuid.UUID
	if tenant != nil {
		tenantID = tenant.ID
	}
	access, _, err := s.tokens.IssueAccess(AccessTokenInput{
		UserID: user.ID, Email: user.Email, TenantID: tenantID, SessionID: sess.ID, Scope: scope,
		Platform: scope == authz.ScopePlatform && user.IsPlatformAdmin, MFASetup: mfaSetup,
	})
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresIn: int(s.tokens.AccessTTL().Seconds()), RefreshExpiresIn: int(s.opts.RefreshTTL.Seconds()),
		Scope: string(scope), MFASetupRequired: mfaSetup, Tenant: summary, User: userSummary(user),
	}, nil
}

// registerFailure counts a failed attempt and locks the account at the threshold.
func (s *Service) registerFailure(ctx context.Context, user dbgen.User, tenantID *uuid.UUID, reason string) error {
	row, err := s.repo.RecordLoginFailure(ctx, dbgen.RecordLoginFailureParams{
		ID: user.ID, MaxAttempts: int32(s.opts.MaxLoginAttempts), LockSeconds: int32(s.opts.LockoutDuration.Seconds()),
	})
	if err != nil {
		return apperr.Internal(err)
	}
	action := audit.ActionLoginFailed
	if reason == "bad_mfa_code" {
		action = audit.ActionMFAFailed
	}
	s.loginFailedAction(ctx, action, tenantID, &user.ID, user.Email, reason)
	if row.LockedUntil != nil && row.LockedUntil.After(s.now()) && row.FailedLoginCount == 0 {
		s.metrics.Logins.WithLabelValues("locked").Inc()
		_ = s.audit.Record(ctx, s.repo, audit.Entry{TenantID: tenantID, Action: audit.ActionAccountLocked,
			TargetType: "user", TargetID: user.ID.String(), ActorEmail: user.Email,
			Metadata: map[string]any{"locked_until": row.LockedUntil.UTC()}})
		s.sendAsync("account_locked", mailer.AccountLockedEmail(user.Email, *row.LockedUntil))
		return apperr.Locked("too many failed attempts; the account is temporarily locked").
			WithDetails(map[string]any{"locked_until": row.LockedUntil.UTC()})
	}
	if reason == "bad_mfa_code" {
		return apperr.Unauthenticated(apperr.CodeInvalidMFACode, "invalid authentication code")
	}
	return errInvalidCredentials
}

func (s *Service) loginFailed(ctx context.Context, tenantID, userID *uuid.UUID, email, reason string) {
	s.loginFailedAction(ctx, audit.ActionLoginFailed, tenantID, userID, email, reason)
}

func (s *Service) loginFailedAction(ctx context.Context, action string, tenantID, userID *uuid.UUID, email, reason string) {
	s.metrics.Logins.WithLabelValues("failure").Inc()
	target := ""
	if userID != nil {
		target = userID.String()
	}
	if err := s.audit.Record(ctx, s.repo, audit.Entry{
		TenantID: tenantID, Action: action, TargetType: "user", TargetID: target,
		ActorEmail: email, ActorType: "anonymous", Metadata: map[string]any{"reason": reason},
	}); err != nil {
		s.log.Error("audit login failure", "error", err)
	}
}

// ---------------------------------------------------------------------------
// Refresh / logout / switch tenant
// ---------------------------------------------------------------------------

var errInvalidRefresh = apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid or expired refresh token")

// Refresh rotates the refresh token: the presented token is consumed and a new
// pair is issued. Presenting an already-used token means it was stolen (or
// replayed), so the whole session is revoked.
func (s *Service) Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	rt, err := s.repo.GetRefreshTokenByHash(ctx, security.HashToken(refreshToken))
	if database.IsNoRows(err) {
		return nil, errInvalidRefresh
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if rt.UsedAt != nil {
		s.revokeForReuse(ctx, rt)
		return nil, apperr.Unauthenticated(apperr.CodeSessionRevoked, "refresh token reuse detected; the session was revoked")
	}
	if rt.SessionRevokedAt != nil || rt.ExpiresAt.Before(s.now()) {
		return nil, errInvalidRefresh
	}

	user, err := s.repo.GetUserByID(ctx, rt.UserID)
	if err != nil || user.Status != "active" {
		return nil, errInvalidRefresh
	}
	var tenant *dbgen.Tenant
	scope := authz.ScopePlatform
	if rt.TenantID != nil {
		scope = authz.ScopeTenant
		if err := s.sessions.CheckMembership(ctx, *rt.TenantID, user.ID); err != nil {
			return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "your access to this organization is no longer active")
		}
		t, err := s.repo.GetTenantByID(ctx, *rt.TenantID)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		tenant = &t
	}

	var out *TokenResponse
	err = s.tx.WithTx(ctx, func(r Repository) error {
		n, err := r.MarkRefreshTokenUsed(ctx, rt.ID)
		if err != nil {
			return err
		}
		if n == 0 { // a concurrent request consumed it first
			return errReuse
		}
		refreshExp := s.now().Add(s.opts.RefreshTTL)
		refresh := security.RandomToken(32)
		if _, err := r.CreateRefreshToken(ctx, dbgen.CreateRefreshTokenParams{
			SessionID: rt.SessionID, TokenHash: security.HashToken(refresh), ExpiresAt: refreshExp,
		}); err != nil {
			return err
		}
		if err := r.TouchSession(ctx, dbgen.TouchSessionParams{ID: rt.SessionID, ExpiresAt: refreshExp}); err != nil {
			return err
		}
		var tenantID uuid.UUID
		mfaSetup := false
		var summary *TenantSummary
		if tenant != nil {
			tenantID = tenant.ID
			mfaSetup = tenant.RequireMfa && !user.MfaEnabled
			summary = &TenantSummary{ID: tenant.ID, Name: tenant.Name, Code: tenant.Code}
		}
		access, _, err := s.tokens.IssueAccess(AccessTokenInput{
			UserID: user.ID, Email: user.Email, TenantID: tenantID, SessionID: rt.SessionID, Scope: scope,
			Platform: scope == authz.ScopePlatform && user.IsPlatformAdmin, MFASetup: mfaSetup,
		})
		if err != nil {
			return err
		}
		out = &TokenResponse{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
			ExpiresIn: int(s.tokens.AccessTTL().Seconds()), RefreshExpiresIn: int(s.opts.RefreshTTL.Seconds()),
			Scope: string(scope), MFASetupRequired: mfaSetup, Tenant: summary, User: userSummary(user)}
		return nil
	})
	if errors.Is(err, errReuse) {
		s.revokeForReuse(ctx, rt)
		return nil, apperr.Unauthenticated(apperr.CodeSessionRevoked, "refresh token reuse detected; the session was revoked")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return out, nil
}

var errReuse = errors.New("refresh token reuse")

func (s *Service) revokeForReuse(ctx context.Context, rt dbgen.GetRefreshTokenByHashRow) {
	reason := "refresh_token_reuse"
	if _, err := s.repo.RevokeSession(ctx, dbgen.RevokeSessionParams{ID: rt.SessionID, Reason: &reason}); err != nil {
		s.log.Error("revoke session after reuse", "error", err)
	}
	s.sessions.MarkSessionsRevoked(ctx, rt.SessionID)
	_ = s.audit.Record(ctx, s.repo, audit.Entry{TenantID: rt.TenantID, Action: audit.ActionRefreshReuse,
		TargetType: "session", TargetID: rt.SessionID.String(), ActorID: &rt.UserID, ActorType: "user"})
}

// Logout revokes the caller's current session.
func (s *Service) Logout(ctx context.Context, p authz.Principal) error {
	reason := "logout"
	err := s.tx.WithTx(ctx, func(r Repository) error {
		if _, err := r.RevokeSession(ctx, dbgen.RevokeSessionParams{ID: p.SessionID, Reason: &reason}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionLogout,
			TargetType: "session", TargetID: p.SessionID.String()})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, p.SessionID)
	return nil
}

// SwitchTenant exchanges the current session for one scoped to another tenant
// the user belongs to. The old session is revoked.
func (s *Service) SwitchTenant(ctx context.Context, p authz.Principal, tenantCode string) (*TokenResponse, error) {
	user, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "user not found")
	}
	t, err := s.repo.GetTenantByCode(ctx, strings.ToLower(strings.TrimSpace(tenantCode)))
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("organization")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	m, err := s.repo.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: t.ID, UserID: user.ID})
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("organization") // not a member: indistinguishable from not existing
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if t.Status != "active" {
		return nil, apperr.ForbiddenCode(apperr.CodeTenantSuspended, "this organization is suspended")
	}
	if m.Status != "active" {
		return nil, apperr.Forbidden("your access to this organization is disabled")
	}
	sess, err := s.repo.GetSession(ctx, p.SessionID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if user.MfaEnabled && !sess.MfaVerified {
		return nil, apperr.ForbiddenCode(apperr.CodeMFARequired, "log in again with your authentication code")
	}

	var out *TokenResponse
	reason := "switched_tenant"
	err = s.tx.WithTx(ctx, func(r Repository) error {
		var err error
		out, err = s.issueSession(ctx, r, user, &t, authz.ScopeTenant, sess.MfaVerified)
		if err != nil {
			return err
		}
		if _, err := r.RevokeSession(ctx, dbgen.RevokeSessionParams{ID: p.SessionID, Reason: &reason}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionTenantSwitched,
			TargetType: "tenant", TargetID: t.ID.String(), ActorID: &user.ID, ActorEmail: user.Email,
			ActorType: "user", Metadata: map[string]any{"from_tenant_id": p.TenantID}})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, p.SessionID)
	return out, nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// sendAsync delivers an e-mail without blocking the request. (A transactional
// outbox would make delivery durable; listed as a next step in the design doc.)
func (s *Service) sendAsync(kind string, msg mailer.Message) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := s.mail.Send(ctx, msg); err != nil {
			s.metrics.EmailsSent.WithLabelValues(kind, "error").Inc()
			s.log.Error("send email failed", "type", kind, "error", err)
			return
		}
		s.metrics.EmailsSent.WithLabelValues(kind, "sent").Inc()
	}()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
