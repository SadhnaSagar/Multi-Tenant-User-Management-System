// Package reqctx carries request metadata (request id, client IP, user agent)
// through context.Context so lower layers (e.g. the audit recorder) can use it
// without depending on HTTP types.
package reqctx

import "context"

type Meta struct {
	RequestID string
	IP        string
	UserAgent string
}

type key struct{}

func With(ctx context.Context, m Meta) context.Context { return context.WithValue(ctx, key{}, m) }

func From(ctx context.Context) Meta {
	m, _ := ctx.Value(key{}).(Meta)
	return m
}
