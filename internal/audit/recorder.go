// Package audit records and serves the audit trail. Entries are written with
// the same transaction (Querier) as the change they describe, so a change can
// never be committed without its audit record, or vice versa.
package audit

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/reqctx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Audit actions. Naming: <resource>.<event>.
const (
	ActionLoginSucceeded       = "auth.login.succeeded"
	ActionLoginFailed          = "auth.login.failed"
	ActionAccountLocked        = "auth.account.locked"
	ActionMFAFailed            = "auth.mfa.failed"
	ActionLogout               = "auth.logout"
	ActionTenantSwitched       = "auth.tenant_switched"
	ActionRefreshReuse         = "auth.refresh_token.reuse_detected"
	ActionSessionRevoked       = "auth.session.revoked"
	ActionPasswordResetRequest = "auth.password_reset.requested"
	ActionPasswordResetDone    = "auth.password_reset.completed"

	ActionUserCreated         = "user.created"
	ActionUserUpdated         = "user.updated"
	ActionUserDeleted         = "user.deleted"
	ActionUserPasswordChanged = "user.password_changed"
	ActionUserMFAEnabled      = "user.mfa_enabled"
	ActionUserMFADisabled     = "user.mfa_disabled"
	ActionUserSessionsRevoked = "user.sessions_revoked"
	ActionUserUnlocked        = "user.unlocked"
	ActionUserGlobalDeleted   = "user.global_deleted"

	ActionRoleCreated            = "role.created"
	ActionRoleUpdated            = "role.updated"
	ActionRoleDeleted            = "role.deleted"
	ActionRoleCloned             = "role.cloned"
	ActionRolePermissionsChanged = "role.permissions_changed"
	ActionRoleAssignmentChanged  = "role.assignment_changed"

	ActionTenantCreated         = "tenant.created"
	ActionTenantUpdated         = "tenant.updated"
	ActionTenantSuspended       = "tenant.suspended"
	ActionTenantActivated       = "tenant.activated"
	ActionTenantSettingsUpdated = "tenant.settings_updated"

	ActionInvitationCreated  = "invitation.created"
	ActionInvitationResent   = "invitation.resent"
	ActionInvitationRevoked  = "invitation.revoked"
	ActionInvitationAccepted = "invitation.accepted"
	ActionInvitationImport   = "invitation.bulk_import"

	ActionAPIKeyCreated = "apikey.created"
	ActionAPIKeyRevoked = "apikey.revoked"
)

// Entry describes one auditable event.
type Entry struct {
	TenantID   *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Metadata   map[string]any

	// Actor overrides. When nil the actor is taken from the principal in the
	// context; anonymous events (failed login) set ActorEmail only.
	Actor      *authz.Principal
	ActorID    *uuid.UUID
	ActorEmail string
	ActorType  string
}

// Writer is the persistence port the recorder needs; every domain
// repository includes it so audit rows join the domain's transaction.
type Writer interface {
	InsertAuditLog(ctx context.Context, arg dbgen.InsertAuditLogParams) error
}

// Recorder writes audit entries.
type Recorder struct{}

func NewRecorder() *Recorder { return &Recorder{} }

// Record inserts an entry using q, which should be the transaction of the
// change being audited.
func (r *Recorder) Record(ctx context.Context, q Writer, e Entry) error {
	meta := reqctx.From(ctx)
	md := e.Metadata
	if md == nil {
		md = map[string]any{}
	}
	raw, err := json.Marshal(md)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}

	actorType, actorID, actorEmail := "anonymous", e.ActorID, e.ActorEmail
	p := e.Actor
	if p == nil {
		if cp, ok := authz.PrincipalFrom(ctx); ok {
			p = &cp
		}
	}
	if p != nil {
		actorType = string(p.Type)
		id := p.ActorID()
		actorID = &id
		actorEmail = p.Email
	}
	if e.ActorType != "" {
		actorType = e.ActorType
	}
	if actorID != nil && *actorID == uuid.Nil {
		actorID = nil
	}

	return q.InsertAuditLog(ctx, dbgen.InsertAuditLogParams{
		TenantID:   e.TenantID,
		ActorType:  actorType,
		ActorID:    actorID,
		ActorEmail: actorEmail,
		Action:     e.Action,
		TargetType: e.TargetType,
		TargetID:   e.TargetID,
		Metadata:   raw,
		IpAddress:  meta.IP,
		UserAgent:  truncate(meta.UserAgent, 512),
		RequestID:  meta.RequestID,
	})
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// TenantPtr is a helper for the common case of a tenant-scoped entry.
func TenantPtr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}
