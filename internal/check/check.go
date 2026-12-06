// Package check answers the service's core question: does this subject hold
// this permission?
package check

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/httpx"
	"github.com/MSK998/authz-service/internal/telemetry"
	"github.com/MSK998/authz-service/internal/tenancy"
)

const (
	maxBody  = 16 << 10 // 16 KiB: check is the hot path and its input is tiny
	maxField = 256
)

// Checker answers permission questions within a tenant.
type Checker interface {
	HasPermission(ctx context.Context, tenantID, subject, permission string) (bool, error)
}

type Request struct {
	Subject    string `json:"subject"`
	Permission string `json:"permission"`
}

type Response struct {
	Allowed bool `json:"allowed"`
}

type Handler struct {
	Checker Checker
	Access  *access.Authorizer
}

func (h *Handler) Routes(mux *http.ServeMux) {
	if h.Access == nil {
		panic("check: Handler.Access is required")
	}
	mux.Handle("POST /check", h.Access.Require(access.Check)(http.HandlerFunc(h.check)))
}

// check always answers within the caller's own tenant. The answer is "allowed"
// only when a grant exists; an unknown subject or permission is a plain deny
// and a storage error is a 500, so a failure can never read as an allow.
func (h *Handler) check(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if req.Subject == "" || req.Permission == "" {
		httpx.Error(w, http.StatusBadRequest, "subject and permission are required")
		return
	}
	if len(req.Subject) > maxField || len(req.Permission) > maxField {
		httpx.Error(w, http.StatusBadRequest, "subject or permission too long")
		return
	}

	allowed, err := h.Checker.HasPermission(r.Context(), caller.TenantID, req.Subject, req.Permission)
	if err != nil {
		httpx.Internal(w)
		return
	}
	telemetry.RecordCheck(r.Context(), allowed)
	// Decisions must never be cached by intermediaries: grants can change at any time.
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, Response{Allowed: allowed})
}
