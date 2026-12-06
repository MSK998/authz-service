// Package tenancy carries the authenticated caller through a request.
//
// The caller is set by the authentication middleware from the API key and is
// never read from a path or request body.
package tenancy

import "context"

// RootTenantID is the well-known ID of the platform operator's tenant. Only
// principles in this tenant can create other tenants.
const RootTenantID = "root"

// Caller is the authenticated principle making a request.
type Caller struct {
	TenantID string
	Subject  string
	KeyID    string
}

type ctxKey struct{}

// WithCaller returns a context carrying the authenticated caller.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// CallerFromContext returns the caller set by WithCaller.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(ctxKey{}).(Caller)
	return c, ok && c.TenantID != ""
}

// WithTenant returns a context carrying only a tenant ID. Intended for tests
// of tenant-scoped code that do not care who the caller is.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	return WithCaller(ctx, Caller{TenantID: tenantID})
}

// FromContext returns the caller's tenant ID.
func FromContext(ctx context.Context) (string, bool) {
	c, ok := CallerFromContext(ctx)
	return c.TenantID, ok
}
