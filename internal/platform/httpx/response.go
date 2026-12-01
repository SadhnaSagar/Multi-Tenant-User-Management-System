// Package httpx contains HTTP helpers shared by all handlers: consistent
// error envelopes, request binding/validation, pagination and ETags.
package httpx

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/logger"
)

// ErrorBody is the single error envelope used by every endpoint.
type ErrorBody struct {
	Error ErrorPayload `json:"error"`
}

type ErrorPayload struct {
	Code      string `json:"code" example:"VALIDATION_ERROR"`
	Message   string `json:"message" example:"request validation failed"`
	Details   any    `json:"details,omitempty"`
	RequestID string `json:"request_id,omitempty" example:"6f1c2a9e-..."`
}

// MessageResponse is a simple acknowledgement body.
type MessageResponse struct {
	Message string `json:"message" example:"ok"`
}

// DataResponse wraps a single resource.
type DataResponse[T any] struct {
	Data T `json:"data"`
}

func StatusFor(k apperr.Kind) int {
	switch k {
	case apperr.KindInvalid:
		return http.StatusBadRequest
	case apperr.KindUnauthenticated:
		return http.StatusUnauthorized
	case apperr.KindForbidden:
		return http.StatusForbidden
	case apperr.KindNotFound:
		return http.StatusNotFound
	case apperr.KindConflict:
		return http.StatusConflict
	case apperr.KindPreconditionFailed:
		return http.StatusPreconditionFailed
	case apperr.KindLocked:
		return http.StatusLocked
	case apperr.KindRateLimited:
		return http.StatusTooManyRequests
	default:
		return http.StatusInternalServerError
	}
}

// Fail writes err as the standard error envelope and aborts the chain.
func Fail(c *gin.Context, err error) {
	ae, ok := apperr.As(err)
	if !ok {
		ae = apperr.Internal(err)
	}
	status := StatusFor(ae.Kind)
	if status >= 500 {
		logger.FromContext(c.Request.Context()).Error("request failed", "error", err)
	} else if ae.Err != nil {
		logger.FromContext(c.Request.Context()).Debug("request rejected", "error", err)
	}
	_ = c.Error(err)
	c.AbortWithStatusJSON(status, ErrorBody{Error: ErrorPayload{
		Code:      ae.Code,
		Message:   ae.Message,
		Details:   ae.Details,
		RequestID: c.GetString(RequestIDKey),
	}})
}

// OK writes {"data": v}.
func OK(c *gin.Context, v any) { c.JSON(http.StatusOK, gin.H{"data": v}) }

// Created writes 201 {"data": v}.
func Created(c *gin.Context, v any) { c.JSON(http.StatusCreated, gin.H{"data": v}) }

// NoContent writes 204.
func NoContent(c *gin.Context) { c.Status(http.StatusNoContent) }

// RequestIDKey is the gin context key holding the request id.
const RequestIDKey = "request_id"
