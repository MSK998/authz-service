package access

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/MSK998/authz-service/internal/tenancy"
)

// PermissionSource returns the permission names held by a principle in a tenant.
type PermissionSource interface {
	GetPermissions(ctx context.Context, tenantID, subject string) ([]string, error)
}

// Authorizer guards routes with a required permission.
type Authorizer struct {
	src PermissionSource
}

func New(src PermissionSource) *Authorizer { return &Authorizer{src: src} }

// Require allows a request only if the authenticated caller holds perm in its
// own tenant. It runs before any resource lookup, so a 403 never reveals
// whether a resource exists. With no authenticated caller it returns 401.
func (a *Authorizer) Require(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, ok := tenancy.CallerFromContext(r.Context())
			if !ok {
				write(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			perms, err := a.src.GetPermissions(r.Context(), c.TenantID, c.Subject)
			if err != nil {
				write(w, http.StatusInternalServerError, "internal error")
				return
			}
			for _, p := range perms {
				if p == perm {
					next.ServeHTTP(w, r)
					return
				}
			}
			write(w, http.StatusForbidden, "forbidden")
		})
	}
}

func write(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"message": msg})
}
