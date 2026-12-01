// Package invitation implements e-mail invitations: an admin invites a person
// by e-mail with pre-selected roles; the person accepts via a one-time link
// (creating an account if they don't have one). Also provides bulk CSV import.
package invitation

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the invitation module's persistence port (implemented by sqlc's dbgen.Queries).
type Repository interface {
	audit.Writer
	CreateInvitation(ctx context.Context, arg dbgen.CreateInvitationParams) (dbgen.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg dbgen.AddInvitationRolesParams) error
	ListInvitationRoles(ctx context.Context, arg dbgen.ListInvitationRolesParams) ([]dbgen.ListInvitationRolesRow, error)
	GetInvitation(ctx context.Context, arg dbgen.GetInvitationParams) (dbgen.Invitation, error)
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (dbgen.GetInvitationByTokenHashRow, error)
	ListInvitations(ctx context.Context, arg dbgen.ListInvitationsParams) ([]dbgen.Invitation, error)
	CountInvitations(ctx context.Context, arg dbgen.CountInvitationsParams) (int64, error)
	RevokeInvitation(ctx context.Context, arg dbgen.RevokeInvitationParams) (int64, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg dbgen.RevokeOpenInvitationsForEmailParams) error
	RenewInvitationToken(ctx context.Context, arg dbgen.RenewInvitationTokenParams) (dbgen.Invitation, error)
	AcceptInvitation(ctx context.Context, id uuid.UUID) (int64, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	CreateUser(ctx context.Context, arg dbgen.CreateUserParams) (dbgen.User, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
	UpsertMembership(ctx context.Context, arg dbgen.UpsertMembershipParams) (dbgen.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
	GetRoleByName(ctx context.Context, arg dbgen.GetRoleByNameParams) (dbgen.Role, error)
}

type RoleGuard interface {
	EnsureCanAssignRoles(ctx context.Context, p authz.Principal, roleIDs []uuid.UUID) error
}

type Invalidator interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
}

type Options struct {
	TTL        time.Duration
	AppBaseURL string
}

type Service struct {
	repo    Repository
	tx      database.Tx[Repository]
	roles   RoleGuard
	cache   Invalidator
	hasher  *security.Hasher
	mail    mailer.Sender
	audit   *audit.Recorder
	metrics *metrics.Metrics
	log     *slog.Logger
	opts    Options
}

func NewService(repo Repository, tx database.Tx[Repository], roles RoleGuard, cache Invalidator, hasher *security.Hasher,
	mail mailer.Sender, rec *audit.Recorder, m *metrics.Metrics, log *slog.Logger, opts Options) *Service {
	return &Service{repo: repo, tx: tx, roles: roles, cache: cache, hasher: hasher, mail: mail, audit: rec, metrics: m, log: log, opts: opts}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type InvitationRole struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

type InvitationDTO struct {
	ID         uuid.UUID        `json:"id"`
	Email      string           `json:"email" example:"new.hire@example.com"`
	FullName   string           `json:"full_name" example:"New Hire"`
	Status     string           `json:"status" example:"pending"`
	Roles      []InvitationRole `json:"roles"`
	InvitedBy  *uuid.UUID       `json:"invited_by,omitempty"`
	ExpiresAt  time.Time        `json:"expires_at"`
	AcceptedAt *time.Time       `json:"accepted_at,omitempty"`
	RevokedAt  *time.Time       `json:"revoked_at,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	EmailSent  *bool            `json:"email_sent,omitempty"`
}

func status(i dbgen.Invitation) string {
	switch {
	case i.AcceptedAt != nil:
		return "accepted"
	case i.RevokedAt != nil:
		return "revoked"
	case i.ExpiresAt.Before(time.Now()):
		return "expired"
	default:
		return "pending"
	}
}

func (s *Service) toDTO(ctx context.Context, r Repository, i dbgen.Invitation) (InvitationDTO, error) {
	roles, err := r.ListInvitationRoles(ctx, dbgen.ListInvitationRolesParams{TenantID: i.TenantID, InvitationID: i.ID})
	if err != nil {
		return InvitationDTO{}, err
	}
	refs := make([]InvitationRole, len(roles))
	for j, ro := range roles {
		refs[j] = InvitationRole{ID: ro.ID, Name: ro.Name}
	}
	return InvitationDTO{ID: i.ID, Email: i.Email, FullName: i.FullName, Status: status(i), Roles: refs, InvitedBy: i.InvitedBy,
		ExpiresAt: i.ExpiresAt, AcceptedAt: i.AcceptedAt, RevokedAt: i.RevokedAt, CreatedAt: i.CreatedAt}, nil
}

// ---------------------------------------------------------------------------
// Create / list / revoke / resend
// ---------------------------------------------------------------------------

type CreateInput struct {
	Email    string
	FullName string
	RoleIDs  []uuid.UUID
}

// Create invites a person to the caller's tenant and e-mails them a link.
func (s *Service) Create(ctx context.Context, p authz.Principal, in CreateInput) (*InvitationDTO, error) {
	return s.create(ctx, p, in, false)
}

func (s *Service) create(ctx context.Context, p authz.Principal, in CreateInput, async bool) (*InvitationDTO, error) {
	if err := s.roles.EnsureCanAssignRoles(ctx, p, in.RoleIDs); err != nil {
		return nil, err
	}
	var out InvitationDTO
	var token string
	err := s.tx.WithTx(ctx, func(r Repository) error {
		inv, tok, err := CreateInTx(ctx, r, s.audit, s.opts.TTL, p.TenantID, in.Email, in.FullName, in.RoleIDs, actorPtr(p))
		if err != nil {
			return err
		}
		token = tok
		out, err = s.toDTO(ctx, r, inv)
		return err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	if async {
		go s.sendInvitation(context.WithoutCancel(ctx), p, out.Email, token, out.ExpiresAt)
		return &out, nil
	}
	sent := s.sendInvitation(ctx, p, out.Email, token, out.ExpiresAt)
	out.EmailSent = &sent
	return &out, nil
}

// CreateInTx creates an invitation inside an existing transaction. It is
// also used by the tenant module to invite a new organization's owner.
func CreateInTx(ctx context.Context, r interface {
	audit.Writer
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg dbgen.RevokeOpenInvitationsForEmailParams) error
	CreateInvitation(ctx context.Context, arg dbgen.CreateInvitationParams) (dbgen.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg dbgen.AddInvitationRolesParams) error
}, rec *audit.Recorder, ttl time.Duration, tenantID uuid.UUID, email, fullName string, roleIDs []uuid.UUID, invitedBy *uuid.UUID,
) (dbgen.Invitation, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if u, err := r.GetUserByEmail(ctx, email); err == nil {
		if _, err := r.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: tenantID, UserID: u.ID}); err == nil {
			return dbgen.Invitation{}, "", apperr.Conflict("ALREADY_MEMBER", "this person is already a member of the organization")
		} else if !database.IsNoRows(err) {
			return dbgen.Invitation{}, "", err
		}
	} else if !database.IsNoRows(err) {
		return dbgen.Invitation{}, "", err
	}
	if err := r.RevokeOpenInvitationsForEmail(ctx, dbgen.RevokeOpenInvitationsForEmailParams{TenantID: tenantID, Email: email}); err != nil {
		return dbgen.Invitation{}, "", err
	}
	token := security.RandomToken(32)
	inv, err := r.CreateInvitation(ctx, dbgen.CreateInvitationParams{
		TenantID: tenantID, Email: email, FullName: strings.TrimSpace(fullName), TokenHash: security.HashToken(token),
		InvitedBy: invitedBy, ExpiresAt: time.Now().Add(ttl),
	})
	if err != nil {
		return dbgen.Invitation{}, "", err
	}
	if len(roleIDs) > 0 {
		if err := r.AddInvitationRoles(ctx, dbgen.AddInvitationRolesParams{TenantID: tenantID, InvitationID: inv.ID, RoleIds: roleIDs}); err != nil {
			return dbgen.Invitation{}, "", err
		}
	}
	err = rec.Record(ctx, r, audit.Entry{TenantID: &tenantID, Action: audit.ActionInvitationCreated, TargetType: "invitation",
		TargetID: inv.ID.String(), Metadata: map[string]any{"email": email, "role_ids": roleIDs}})
	return inv, token, err
}

// SendInvitationEmail renders and delivers an invitation e-mail.
func SendInvitationEmail(ctx context.Context, m mailer.Sender, baseURL, to, tenantName, inviter, token string, expires time.Time) error {
	link := baseURL + "/accept-invite?token=" + url.QueryEscape(token)
	return m.Send(ctx, mailer.InvitationEmail(to, tenantName, inviter, link, expires))
}

func (s *Service) sendInvitation(ctx context.Context, p authz.Principal, to, token string, expires time.Time) bool {
	t, err := s.repo.GetTenantByID(ctx, p.TenantID)
	if err != nil {
		s.log.Error("load tenant for invitation", "error", err)
		return false
	}
	inviter := p.Email
	if p.IsUser() {
		if u, err := s.repo.GetUserByID(ctx, p.UserID); err == nil {
			inviter = u.FullName
		}
	}
	sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := SendInvitationEmail(sendCtx, s.mail, s.opts.AppBaseURL, to, t.Name, inviter, token, expires); err != nil {
		s.metrics.EmailsSent.WithLabelValues("invitation", "error").Inc()
		s.log.Error("send invitation email", "error", err)
		return false
	}
	s.metrics.EmailsSent.WithLabelValues("invitation", "sent").Inc()
	return true
}

type ListFilter struct {
	Status string
	Search string
	Page   httpx.PageQuery
}

func (s *Service) List(ctx context.Context, tenantID uuid.UUID, f ListFilter) ([]InvitationDTO, int64, error) {
	st, q := httpx.OptString(f.Status), httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListInvitations(ctx, dbgen.ListInvitationsParams{TenantID: tenantID, Status: st, Search: q, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountInvitations(ctx, dbgen.CountInvitationsParams{TenantID: tenantID, Status: st, Search: q})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]InvitationDTO, len(rows))
	for i, r := range rows {
		if out[i], err = s.toDTO(ctx, s.repo, r); err != nil {
			return nil, 0, apperr.Internal(err)
		}
	}
	return out, total, nil
}

func (s *Service) Revoke(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	err := s.tx.WithTx(ctx, func(r Repository) error {
		inv, err := r.GetInvitation(ctx, dbgen.GetInvitationParams{TenantID: p.TenantID, ID: id})
		if database.IsNoRows(err) {
			return apperr.NotFound("invitation")
		}
		if err != nil {
			return err
		}
		n, err := r.RevokeInvitation(ctx, dbgen.RevokeInvitationParams{TenantID: p.TenantID, ID: id})
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.Conflict(apperr.CodeConflict, "invitation is already "+status(inv))
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionInvitationRevoked,
			TargetType: "invitation", TargetID: id.String(), Metadata: map[string]any{"email": inv.Email}})
	})
	return mapErr(err)
}

// Resend issues a fresh link (the old one stops working) and extends expiry.
func (s *Service) Resend(ctx context.Context, p authz.Principal, id uuid.UUID) (*InvitationDTO, error) {
	token := security.RandomToken(32)
	var out InvitationDTO
	err := s.tx.WithTx(ctx, func(r Repository) error {
		inv, err := r.RenewInvitationToken(ctx, dbgen.RenewInvitationTokenParams{TenantID: p.TenantID, ID: id,
			TokenHash: security.HashToken(token), ExpiresAt: time.Now().Add(s.opts.TTL)})
		if database.IsNoRows(err) {
			return apperr.NotFound("open invitation")
		}
		if err != nil {
			return err
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionInvitationResent,
			TargetType: "invitation", TargetID: id.String(), Metadata: map[string]any{"email": inv.Email}}); err != nil {
			return err
		}
		out, err = s.toDTO(ctx, r, inv)
		return err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	sent := s.sendInvitation(ctx, p, out.Email, token, out.ExpiresAt)
	out.EmailSent = &sent
	return &out, nil
}

// ---------------------------------------------------------------------------
// Public: preview & accept
// ---------------------------------------------------------------------------

type PreviewDTO struct {
	Email         string    `json:"email"`
	FullName      string    `json:"full_name"`
	TenantName    string    `json:"tenant_name" example:"NeoSoft Technologies"`
	TenantCode    string    `json:"tenant_code" example:"neosofttech"`
	AccountExists bool      `json:"account_exists"`
	ExpiresAt     time.Time `json:"expires_at"`
}

var errInvalidInvite = apperr.Invalid("this invitation link is invalid, expired or already used")

func (s *Service) loadOpen(ctx context.Context, token string) (dbgen.GetInvitationByTokenHashRow, error) {
	inv, err := s.repo.GetInvitationByTokenHash(ctx, security.HashToken(token))
	if database.IsNoRows(err) {
		return inv, errInvalidInvite
	}
	if err != nil {
		return inv, apperr.Internal(err)
	}
	if inv.AcceptedAt != nil || inv.RevokedAt != nil || inv.ExpiresAt.Before(time.Now()) || inv.TenantStatus != "active" {
		return inv, errInvalidInvite
	}
	return inv, nil
}

// Preview lets the accept page show who invited the person to what.
func (s *Service) Preview(ctx context.Context, token string) (*PreviewDTO, error) {
	inv, err := s.loadOpen(ctx, token)
	if err != nil {
		return nil, err
	}
	_, uerr := s.repo.GetUserByEmail(ctx, inv.Email)
	return &PreviewDTO{Email: inv.Email, FullName: inv.FullName, TenantName: inv.TenantName, TenantCode: inv.TenantCode,
		AccountExists: uerr == nil, ExpiresAt: inv.ExpiresAt}, nil
}

type AcceptInput struct {
	Token    string
	FullName string
	Password string
}

type AcceptResult struct {
	TenantCode string `json:"tenant_code" example:"neosofttech"`
	Email      string `json:"email"`
	NewAccount bool   `json:"new_account"`
}

// Accept joins the tenant. Possession of the e-mailed link proves control of
// the e-mail address; a new account needs a name and a password that meets
// the tenant's policy.
func (s *Service) Accept(ctx context.Context, in AcceptInput) (*AcceptResult, error) {
	inv, err := s.loadOpen(ctx, in.Token)
	if err != nil {
		return nil, err
	}
	existing, uerr := s.repo.GetUserByEmail(ctx, inv.Email)
	newAccount := database.IsNoRows(uerr)
	if uerr != nil && !newAccount {
		return nil, apperr.Internal(uerr)
	}
	var hash string
	name := strings.TrimSpace(in.FullName)
	if newAccount {
		if name == "" {
			name = inv.FullName
		}
		if name == "" {
			return nil, apperr.Invalid("full_name is required to create your account")
		}
		t, err := s.repo.GetTenantByID(ctx, inv.TenantID)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		policy := security.BasePolicy.Merge(security.PasswordPolicy{MinLength: int(t.PasswordMinLength), RequireUpper: t.PasswordRequireUpper,
			RequireLower: t.PasswordRequireLower, RequireNumber: t.PasswordRequireNumber, RequireSymbol: t.PasswordRequireSymbol})
		if problems := policy.Validate(in.Password); len(problems) > 0 {
			return nil, &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
				Message: "password does not meet the organization's password policy", Details: map[string]any{"password": problems}}
		}
		if hash, err = s.hasher.Hash(in.Password); err != nil {
			return nil, apperr.Internal(err)
		}
	}
	err = s.tx.WithTx(ctx, func(r Repository) error {
		n, err := r.AcceptInvitation(ctx, inv.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return errInvalidInvite
		}
		u := existing
		if newAccount {
			if u, err = r.CreateUser(ctx, dbgen.CreateUserParams{Email: inv.Email, FullName: name, PasswordHash: hash}); err != nil {
				return err
			}
		}
		if _, err := r.UpsertMembership(ctx, dbgen.UpsertMembershipParams{TenantID: inv.TenantID, UserID: u.ID, CreatedBy: inv.InvitedBy}); err != nil {
			return err
		}
		roles, err := r.ListInvitationRoles(ctx, dbgen.ListInvitationRolesParams{TenantID: inv.TenantID, InvitationID: inv.ID})
		if err != nil {
			return err
		}
		if len(roles) > 0 {
			ids := make([]uuid.UUID, len(roles))
			for i, ro := range roles {
				ids[i] = ro.ID
			}
			if err := r.AddUserRoles(ctx, dbgen.AddUserRolesParams{TenantID: inv.TenantID, UserID: u.ID, RoleIds: ids, AssignedBy: inv.InvitedBy}); err != nil {
				return err
			}
		}
		actor := authz.Principal{Type: authz.ActorUser, UserID: u.ID, Email: u.Email, TenantID: inv.TenantID}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &inv.TenantID, Action: audit.ActionInvitationAccepted, Actor: &actor,
			TargetType: "invitation", TargetID: inv.ID.String(), Metadata: map[string]any{"new_account": newAccount, "user_id": u.ID}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	s.cache.Invalidate(ctx, inv.TenantID)
	return &AcceptResult{TenantCode: inv.TenantCode, Email: inv.Email, NewAccount: newAccount}, nil
}

// ---------------------------------------------------------------------------
// Bulk CSV import
// ---------------------------------------------------------------------------

const MaxImportRows = 1000

type ImportRow struct {
	Line   int    `json:"line" example:"3"`
	Email  string `json:"email" example:"ravi@example.com"`
	Status string `json:"status" example:"invited"` // invited | skipped | failed
	Error  string `json:"error,omitempty" example:"unknown role: Sales"`
}

type ImportReport struct {
	Total   int         `json:"total" example:"25"`
	Invited int         `json:"invited" example:"22"`
	Skipped int         `json:"skipped" example:"2"`
	Failed  int         `json:"failed" example:"1"`
	Rows    []ImportRow `json:"rows"`
}

// Import reads a CSV with header "email,full_name,roles" (roles = role names
// separated by ';') and sends an invitation per row. Each row is processed
// independently, so one bad row never blocks the rest; the report says
// exactly what happened to every line.
func (s *Service) Import(ctx context.Context, p authz.Principal, src io.Reader) (*ImportReport, error) {
	cr := csv.NewReader(src)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, apperr.Invalid("the CSV file is empty")
	}
	if err != nil {
		return nil, apperr.Invalid("could not read CSV header: " + err.Error())
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF")))] = i
	}
	if _, ok := col["email"]; !ok {
		return nil, apperr.Invalid(`the CSV header must contain an "email" column (optional: full_name, roles)`)
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}

	report := &ImportReport{Rows: []ImportRow{}}
	roleCache := map[string]uuid.UUID{}
	seen := map[string]bool{}
	line := 1
	for {
		rec, err := cr.Read()
		line++
		if errors.Is(err, io.EOF) {
			break
		}
		if report.Total >= MaxImportRows {
			return nil, apperr.Invalid(fmt.Sprintf("too many rows; the maximum is %d per file", MaxImportRows))
		}
		report.Total++
		row := ImportRow{Line: line}
		fail := func(msg string) {
			row.Status, row.Error = "failed", msg
			report.Failed++
			report.Rows = append(report.Rows, row)
		}
		if err != nil {
			fail("malformed CSV line: " + err.Error())
			continue
		}
		row.Email = strings.ToLower(get(rec, "email"))
		if _, err := mail.ParseAddress(row.Email); err != nil || row.Email == "" {
			fail("invalid e-mail address")
			continue
		}
		if seen[row.Email] {
			row.Status, row.Error = "skipped", "duplicate e-mail in file"
			report.Skipped++
			report.Rows = append(report.Rows, row)
			continue
		}
		seen[row.Email] = true

		var roleIDs []uuid.UUID
		var roleErr string
		for _, name := range strings.Split(get(rec, "roles"), ";") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			id, ok := roleCache[key]
			if !ok {
				ro, err := s.repo.GetRoleByName(ctx, dbgen.GetRoleByNameParams{TenantID: p.TenantID, Name: name})
				if err != nil {
					roleErr = "unknown role: " + name
					break
				}
				id = ro.ID
				roleCache[key] = id
			}
			roleIDs = append(roleIDs, id)
		}
		if roleErr != "" {
			fail(roleErr)
			continue
		}
		_, err = s.create(ctx, p, CreateInput{Email: row.Email, FullName: get(rec, "full_name"), RoleIDs: roleIDs}, true)
		if err != nil {
			if ae, ok := apperr.As(err); ok && ae.Code == "ALREADY_MEMBER" {
				row.Status, row.Error = "skipped", "already a member"
				report.Skipped++
				report.Rows = append(report.Rows, row)
				continue
			}
			if ae, ok := apperr.As(err); ok && ae.Kind != apperr.KindInternal {
				fail(ae.Message)
				continue
			}
			fail("internal error")
			continue
		}
		row.Status = "invited"
		report.Invited++
		report.Rows = append(report.Rows, row)
	}
	_ = s.audit.Record(ctx, s.repo, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionInvitationImport, TargetType: "tenant",
		TargetID: p.TenantID.String(), Metadata: map[string]any{"total": report.Total, "invited": report.Invited,
			"skipped": report.Skipped, "failed": report.Failed}})
	return report, nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := apperr.As(err); ok {
		return err
	}
	if database.IsUniqueViolation(err, "invitations_tenant_email_open_key") {
		return apperr.Conflict("INVITATION_EXISTS", "an open invitation for this e-mail already exists; resend it instead")
	}
	if database.IsUniqueViolation(err, "users_email_active_key") {
		return apperr.Conflict("EMAIL_TAKEN", "an account with this e-mail was created meanwhile; open the link again")
	}
	return apperr.Internal(err)
}

func actorPtr(p authz.Principal) *uuid.UUID {
	if p.Type != authz.ActorUser {
		return nil
	}
	id := p.UserID
	return &id
}
