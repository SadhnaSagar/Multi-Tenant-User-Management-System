// Package apperr defines transport-agnostic application errors. Services
// return these; the HTTP layer maps each Kind to a status code, so business
// logic never depends on HTTP.
package apperr

import (
	"errors"
	"fmt"
)

type Kind int

const (
	KindInternal Kind = iota
	KindInvalid
	KindUnauthenticated
	KindForbidden
	KindNotFound
	KindConflict
	KindPreconditionFailed
	KindLocked
	KindRateLimited
)

// Stable, machine-readable error codes returned to clients.
const (
	CodeValidation          = "VALIDATION_ERROR"
	CodeBadRequest          = "BAD_REQUEST"
	CodeUnauthorized        = "UNAUTHORIZED"
	CodeInvalidCredentials  = "INVALID_CREDENTIALS" //nolint:gosec // an error code, not a credential
	CodeTokenExpired        = "TOKEN_EXPIRED"
	CodeSessionRevoked      = "SESSION_REVOKED"
	CodeTenantSuspended     = "TENANT_SUSPENDED"
	CodeMFARequired         = "MFA_REQUIRED"
	CodeMFASetupRequired    = "MFA_SETUP_REQUIRED"
	CodeInvalidMFACode      = "INVALID_MFA_CODE"
	CodeForbidden           = "FORBIDDEN"
	CodeNotFound            = "NOT_FOUND"
	CodeConflict            = "CONFLICT"
	CodeVersionMismatch     = "VERSION_MISMATCH"
	CodeAccountLocked       = "ACCOUNT_LOCKED"
	CodeRateLimited         = "RATE_LIMITED"
	CodeIdempotencyReuse    = "IDEMPOTENCY_KEY_REUSED"
	CodeIdempotencyBusy     = "IDEMPOTENCY_REQUEST_IN_PROGRESS"
	CodeLastOwner           = "LAST_OWNER"
	CodeOwnerRoleProtected  = "OWNER_ROLE_PROTECTED"
	CodePrivilegeEscalation = "PRIVILEGE_ESCALATION"
	CodeWeakPassword        = "WEAK_PASSWORD"
	CodeInternal            = "INTERNAL_ERROR"
)

type Error struct {
	Kind    Kind
	Code    string
	Message string
	Details any
	Err     error // wrapped cause, never shown to clients
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return e.Code + ": " + e.Message
}

func (e *Error) Unwrap() error { return e.Err }

// WithDetails returns a copy with structured details attached.
func (e *Error) WithDetails(d any) *Error {
	cp := *e
	cp.Details = d
	return &cp
}

// As extracts an *Error from any error chain.
func As(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// IsKind reports whether err is an application error of the given kind.
func IsKind(err error, k Kind) bool {
	e, ok := As(err)
	return ok && e.Kind == k
}

func Invalid(msg string) *Error { return &Error{Kind: KindInvalid, Code: CodeValidation, Message: msg} }
func BadRequest(msg string) *Error {
	return &Error{Kind: KindInvalid, Code: CodeBadRequest, Message: msg}
}
func Unauthenticated(code, msg string) *Error {
	return &Error{Kind: KindUnauthenticated, Code: code, Message: msg}
}
func Forbidden(msg string) *Error {
	return &Error{Kind: KindForbidden, Code: CodeForbidden, Message: msg}
}
func ForbiddenCode(code, msg string) *Error {
	return &Error{Kind: KindForbidden, Code: code, Message: msg}
}
func NotFound(resource string) *Error {
	return &Error{Kind: KindNotFound, Code: CodeNotFound, Message: resource + " not found"}
}
func Conflict(code, msg string) *Error { return &Error{Kind: KindConflict, Code: code, Message: msg} }
func VersionMismatch() *Error {
	return &Error{Kind: KindPreconditionFailed, Code: CodeVersionMismatch,
		Message: "the resource was modified by someone else; reload it and try again"}
}
func Locked(msg string) *Error {
	return &Error{Kind: KindLocked, Code: CodeAccountLocked, Message: msg}
}
func RateLimited(msg string) *Error {
	return &Error{Kind: KindRateLimited, Code: CodeRateLimited, Message: msg}
}
func Internal(err error) *Error {
	return &Error{Kind: KindInternal, Code: CodeInternal, Message: "an unexpected error occurred", Err: err}
}
