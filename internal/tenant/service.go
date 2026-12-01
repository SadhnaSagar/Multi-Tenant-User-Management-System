// Package tenant manages organizations: platform-level administration
// (create with owner, suspend/activate) and each organization's own
// settings and dashboard statistics.
package tenant

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/invitation"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the tenant module's persistence port (implemented by sqlc's dbgen.Queries).
type Repository interface {
	audit.Writer
	CreateTenant(ctx context.Context, arg dbgen.CreateTenantParams) (dbgen.Tenant, error)
	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	GetTenantByIDForUpdate(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	ListTenants(ctx context.Context, arg dbgen.ListTenantsParams) ([]dbgen.Tenant, error)
	CountTenants(ctx context.Context, arg dbgen.CountTenantsParams) (int64, error)
	UpdateTenant(ctx context.Context, arg dbgen.UpdateTenantParams) (dbgen.Tenant, error)
	UpdateTenantStatus(ctx context.Context, arg dbgen.UpdateTenantStatusParams) (dbgen.Tenant, error)
	GetTenantUserStats(ctx context.Context, tenantID uuid.UUID) (dbgen.GetTenantUserStatsRow, error)
	GetTenantObjectCounts(ctx context.Context, tenantID uuid.UUID) (dbgen.GetTenantObjectCountsRow, error)
	GetTenantDailyLogins(ctx context.Context, arg dbgen.GetTenantDailyLoginsParams) ([]dbgen.GetTenantDailyLoginsRow, error)
	RevokeTenantSessions(ctx context.Context, arg dbgen.RevokeTenantSessionsParams) ([]uuid.UUID, error)

	CreateRole(ctx context.Context, arg dbgen.CreateRoleParams) (dbgen.Role, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	CreateUser(ctx context.Context, arg dbgen.CreateUserParams) (dbgen.User, error)
	UpsertMembership(ctx context.Context, arg dbgen.UpsertMembershipParams) (dbgen.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg dbgen.RevokeOpenInvitationsForEmailParams) error
	CreateInvitation(ctx context.Context, arg dbgen.CreateInvitationParams) (dbgen.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg dbgen.AddInvitationRolesParams) error
}

type AuthzCache interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
}

type Options struct {
	InvitationTTL time.Duration
	AppBaseURL    string
}

type Service struct {
	repo   Repository
	tx     database.Tx[Repository]
	hasher *security.Hasher
	cache  AuthzCache
	mail   mailer.Sender
	audit  *audit.Recorder
	log    *slog.Logger
	opts   Options
}

func NewService(repo Repository, tx database.Tx[Repository], hasher *security.Hasher, cache AuthzCache, mail mailer.Sender,
	rec *audit.Recorder, log *slog.Logger, opts Options) *Service {
	return &Service{repo: repo, tx: tx, hasher: hasher, cache: cache, mail: mail, audit: rec, log: log, opts: opts}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type Settings struct {
	PasswordMinLength     int32 `json:"password_min_length" example:"10"`
	PasswordRequireUpper  bool  `json:"password_require_upper" example:"true"`
	PasswordRequireLower  bool  `json:"password_require_lower" example:"true"`
	PasswordRequireNumber bool  `json:"password_require_number" example:"true"`
	PasswordRequireSymbol bool  `json:"password_require_symbol" example:"false"`
	RequireMFA            bool  `json:"require_mfa" example:"false"`
}

type TenantDTO struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name" example:"NeoSoft Technologies"`
	Code      string    `json:"code" example:"neosofttech"`
	Status    string    `json:"status" example:"active"`
	Settings  Settings  `json:"settings"`
	Version   int32     `json:"version" example:"2"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toDTO(t dbgen.Tenant) TenantDTO {
	return TenantDTO{ID: t.ID, Name: t.Name, Code: t.Code, Status: t.Status, Version: t.Version,
		CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, Settings: Settings{
			PasswordMinLength: t.PasswordMinLength, PasswordRequireUpper: t.PasswordRequireUpper,
			PasswordRequireLower: t.PasswordRequireLower, PasswordRequireNumber: t.PasswordRequireNumber,
			PasswordRequireSymbol: t.PasswordRequireSymbol, RequireMFA: t.RequireMfa}}
}

// ---------------------------------------------------------------------------
// Platform administration
// ---------------------------------------------------------------------------

type OwnerInput struct {
	Email    string
	FullName string
	Password string // optional: if empty (and the person has no account) an invitation is e-mailed
}

type CreateInput struct {
	Name  string
	Code  string
	Owner OwnerInput
}

type CreateResult struct {
	Tenant      TenantDTO  `json:"tenant"`
	OwnerUserID *uuid.UUID `json:"owner_user_id,omitempty"`
	// How the owner was set up: "existing_account", "created" or "invited".
	OwnerSetup          string `json:"owner_setup" example:"invited"`
	InvitationEmailSent *bool  `json:"invitation_email_sent,omitempty"`
}

// Create provisions an organization with its protected Owner role and first
// owner, atomically. The owner is (a) an existing account added directly,
// (b) a new account with the given password, or (c) invited by e-mail.
func (s *Service) Create(ctx context.Context, p authz.Principal, in CreateInput) (*CreateResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Owner.Email))
	code := strings.ToLower(strings.TrimSpace(in.Code))

	existing, uerr := s.repo.GetUserByEmail(ctx, email)
	exists := uerr == nil
	if uerr != nil && !database.IsNoRows(uerr) {
		return nil, apperr.Internal(uerr)
	}
	var hash string
	if !exists && in.Owner.Password != "" {
		if problems := security.BasePolicy.Validate(in.Owner.Password); len(problems) > 0 {
			return nil, &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
				Message: "owner password does not meet the password policy", Details: map[string]any{"password": problems}}
		}
		var err error
		if hash, err = s.hasher.Hash(in.Owner.Password); err != nil {
			return nil, apperr.Internal(err)
		}
	}

	res := &CreateResult{}
	var inviteToken string
	var inviteExp time.Time
	err := s.tx.WithTx(ctx, func(r Repository) error {
		t, err := r.CreateTenant(ctx, dbgen.CreateTenantParams{Name: strings.TrimSpace(in.Name), Code: code})
		if err != nil {
			return err
		}
		owner, err := r.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: t.ID, Name: "Owner",
			Description: "Full access. Protected: cannot be deleted or restricted.", IsOwner: true})
		if err != nil {
			return err
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionTenantCreated, TargetType: "tenant",
			TargetID: t.ID.String(), Metadata: map[string]any{"name": t.Name, "code": t.Code, "owner_email": email}}); err != nil {
			return err
		}
		res.Tenant = toDTO(t)

		var ownerID uuid.UUID
		switch {
		case exists:
			ownerID, res.OwnerSetup = existing.ID, "existing_account"
		case hash != "":
			name := strings.TrimSpace(in.Owner.FullName)
			if name == "" {
				name = email
			}
			u, err := r.CreateUser(ctx, dbgen.CreateUserParams{Email: email, FullName: name, PasswordHash: hash})
			if err != nil {
				return err
			}
			ownerID, res.OwnerSetup = u.ID, "created"
			if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionUserCreated, TargetType: "user",
				TargetID: u.ID.String(), Metadata: map[string]any{"email": email, "as_owner": true}}); err != nil {
				return err
			}
		default:
			inv, tok, err := invitation.CreateInTx(ctx, r, s.audit, s.opts.InvitationTTL, t.ID, email, in.Owner.FullName,
				[]uuid.UUID{owner.ID}, &p.UserID)
			if err != nil {
				return err
			}
			inviteToken, inviteExp, res.OwnerSetup = tok, inv.ExpiresAt, "invited"
			return nil
		}
		if _, err := r.UpsertMembership(ctx, dbgen.UpsertMembershipParams{TenantID: t.ID, UserID: ownerID, CreatedBy: &p.UserID}); err != nil {
			return err
		}
		if err := r.AddUserRoles(ctx, dbgen.AddUserRolesParams{TenantID: t.ID, UserID: ownerID, RoleIds: []uuid.UUID{owner.ID}, AssignedBy: &p.UserID}); err != nil {
			return err
		}
		res.OwnerUserID = &ownerID
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionRoleAssignmentChanged, TargetType: "user",
			TargetID: ownerID.String(), Metadata: map[string]any{"added_role_ids": []uuid.UUID{owner.ID}, "reason": "initial_owner"}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	if inviteToken != "" {
		sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		sent := invitation.SendInvitationEmail(sendCtx, s.mail, s.opts.AppBaseURL, email, res.Tenant.Name, "The platform administrator", inviteToken, inviteExp) == nil
		res.InvitationEmailSent = &sent
	}
	return res, nil
}

type ListFilter struct {
	Status string
	Search string
	Page   httpx.PageQuery
}

func (s *Service) List(ctx context.Context, f ListFilter) ([]TenantDTO, int64, error) {
	st, q := httpx.OptString(f.Status), httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListTenants(ctx, dbgen.ListTenantsParams{Status: st, Search: q, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountTenants(ctx, dbgen.CountTenantsParams{Status: st, Search: q})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]TenantDTO, len(rows))
	for i, t := range rows {
		out[i] = toDTO(t)
	}
	return out, total, nil
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (*TenantDTO, error) {
	t, err := s.repo.GetTenantByID(ctx, id)
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("organization")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	d := toDTO(t)
	return &d, nil
}

// SetStatus suspends or re-activates an organization. Suspension revokes
// every session and blocks all tokens and API keys of the tenant immediately.
func (s *Service) SetStatus(ctx context.Context, id uuid.UUID, status string) (*TenantDTO, error) {
	var out TenantDTO
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r Repository) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if database.IsNoRows(err) {
			return apperr.NotFound("organization")
		}
		if err != nil {
			return err
		}
		if t.Status == status {
			out = toDTO(t)
			return nil
		}
		updated, err := r.UpdateTenantStatus(ctx, dbgen.UpdateTenantStatusParams{ID: id, Status: status})
		if err != nil {
			return err
		}
		action := audit.ActionTenantActivated
		if status == "suspended" {
			action = audit.ActionTenantSuspended
			reason := "tenant_suspended"
			if revoked, err = r.RevokeTenantSessions(ctx, dbgen.RevokeTenantSessionsParams{TenantID: &id, Reason: &reason}); err != nil {
				return err
			}
		}
		out = toDTO(updated)
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &id, Action: action, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"sessions_revoked": len(revoked)}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	s.cache.Invalidate(ctx, id)
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return &out, nil
}

// ---------------------------------------------------------------------------
// Updates (platform: name; tenant: name + security settings)
// ---------------------------------------------------------------------------

type UpdateInput struct {
	Name                  *string
	PasswordMinLength     *int32
	PasswordRequireUpper  *bool
	PasswordRequireLower  *bool
	PasswordRequireNumber *bool
	PasswordRequireSymbol *bool
	RequireMFA            *bool
	IfMatch               string
}

func (s *Service) Update(ctx context.Context, id uuid.UUID, in UpdateInput, platform bool) (*TenantDTO, error) {
	var out TenantDTO
	err := s.tx.WithTx(ctx, func(r Repository) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if database.IsNoRows(err) {
			return apperr.NotFound("organization")
		}
		if err != nil {
			return err
		}
		if in.IfMatch != "" && in.IfMatch != httpx.VersionTag(t.Version) {
			return apperr.VersionMismatch()
		}
		next := dbgen.UpdateTenantParams{ID: id, Name: t.Name, PasswordMinLength: t.PasswordMinLength,
			PasswordRequireUpper: t.PasswordRequireUpper, PasswordRequireLower: t.PasswordRequireLower,
			PasswordRequireNumber: t.PasswordRequireNumber, PasswordRequireSymbol: t.PasswordRequireSymbol, RequireMfa: t.RequireMfa}
		changes := map[string]any{}
		set := func(field string, from, to any) { changes[field] = map[string]any{"from": from, "to": to} }
		if in.Name != nil && strings.TrimSpace(*in.Name) != t.Name {
			next.Name = strings.TrimSpace(*in.Name)
			set("name", t.Name, next.Name)
		}
		if in.PasswordMinLength != nil && *in.PasswordMinLength != t.PasswordMinLength {
			next.PasswordMinLength = *in.PasswordMinLength
			set("password_min_length", t.PasswordMinLength, next.PasswordMinLength)
		}
		setBool := func(field string, v *bool, cur bool, dst *bool) {
			if v != nil && *v != cur {
				*dst = *v
				set(field, cur, *v)
			}
		}
		setBool("password_require_upper", in.PasswordRequireUpper, t.PasswordRequireUpper, &next.PasswordRequireUpper)
		setBool("password_require_lower", in.PasswordRequireLower, t.PasswordRequireLower, &next.PasswordRequireLower)
		setBool("password_require_number", in.PasswordRequireNumber, t.PasswordRequireNumber, &next.PasswordRequireNumber)
		setBool("password_require_symbol", in.PasswordRequireSymbol, t.PasswordRequireSymbol, &next.PasswordRequireSymbol)
		setBool("require_mfa", in.RequireMFA, t.RequireMfa, &next.RequireMfa)
		if len(changes) == 0 {
			out = toDTO(t)
			return nil
		}
		updated, err := r.UpdateTenant(ctx, next)
		if err != nil {
			return err
		}
		out = toDTO(updated)
		action := audit.ActionTenantSettingsUpdated
		if platform {
			action = audit.ActionTenantUpdated
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &id, Action: action, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"changes": changes}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	return &out, nil
}

// ---------------------------------------------------------------------------
// Dashboard statistics
// ---------------------------------------------------------------------------

type DailyLogins struct {
	Day       string `json:"day" example:"2026-11-30"`
	Succeeded int32  `json:"succeeded" example:"42"`
	Failed    int32  `json:"failed" example:"3"`
}

type Stats struct {
	Users struct {
		Total      int32 `json:"total" example:"57"`
		Active     int32 `json:"active" example:"52"`
		Disabled   int32 `json:"disabled" example:"5"`
		MFAEnabled int32 `json:"mfa_enabled" example:"20"`
		Locked     int32 `json:"locked" example:"1"`
	} `json:"users"`
	Roles              int32         `json:"roles" example:"6"`
	ActiveSessions     int32         `json:"active_sessions" example:"31"`
	PendingInvitations int32         `json:"pending_invitations" example:"4"`
	ActiveAPIKeys      int32         `json:"active_api_keys" example:"2"`
	Logins             []DailyLogins `json:"logins_last_30_days"`
}

func (s *Service) Stats(ctx context.Context, tenantID uuid.UUID) (*Stats, error) {
	us, err := s.repo.GetTenantUserStats(ctx, tenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	oc, err := s.repo.GetTenantObjectCounts(ctx, tenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	days, err := s.repo.GetTenantDailyLogins(ctx, dbgen.GetTenantDailyLoginsParams{TenantID: &tenantID, Days: 30})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	st := &Stats{Roles: oc.Roles, ActiveSessions: oc.ActiveSessions, PendingInvitations: oc.PendingInvitations,
		ActiveAPIKeys: oc.ActiveApiKeys, Logins: make([]DailyLogins, 0, len(days))}
	st.Users.Total, st.Users.Active, st.Users.Disabled = us.TotalUsers, us.ActiveUsers, us.DisabledUsers
	st.Users.MFAEnabled, st.Users.Locked = us.MfaEnabledUsers, us.LockedUsers
	for _, d := range days {
		st.Logins = append(st.Logins, DailyLogins{Day: d.Day.Format("2006-01-02"), Succeeded: d.Succeeded, Failed: d.Failed})
	}
	return st, nil
}

func mapErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if database.IsUniqueViolation(err, "tenants_code_key") {
		return apperr.Conflict("TENANT_CODE_TAKEN", "an organization with this code already exists")
	}
	return apperr.Internal(err)
}
