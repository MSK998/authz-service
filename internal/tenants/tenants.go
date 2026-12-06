// Package tenants serves the platform plane: creating customer tenants.
// Only principles in the root tenant holding platform:tenants:write may use it.
package tenants

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/auth"
	"github.com/MSK998/authz-service/internal/httpx"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/tenancy"
)

const (
	maxName      = 128
	maxSubject   = 256
	defaultAdmin = "admin"
)

type Creator interface {
	CreateWithAdmin(ctx context.Context, n store.NewTenant) (time.Time, error)
}

type Handler struct {
	Creator Creator
	Access  *access.Authorizer
}

type createRequest struct {
	Name         string `json:"name"`
	AdminSubject string `json:"admin_subject"`
}

type createResponse struct {
	Tenant struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		CreatedAt time.Time `json:"created_at"`
	} `json:"tenant"`
	Admin struct {
		Subject string `json:"subject"`
		KeyID   string `json:"key_id"`
		Key     string `json:"key"` // the full API key; returned only here
	} `json:"admin"`
}

func (h *Handler) Routes(mux *http.ServeMux) {
	if h.Access == nil {
		panic("tenants: Handler.Access is required")
	}
	mux.Handle("POST /tenants", h.Access.Require(access.TenantsWrite)(http.HandlerFunc(h.create)))
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// platform:* is only ever seeded into the root tenant; this is a second lock.
	if caller.TenantID != tenancy.RootTenantID {
		httpx.Error(w, http.StatusForbidden, "forbidden")
		return
	}

	var req createRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "malformed request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.AdminSubject == "" {
		req.AdminSubject = defaultAdmin
	}
	if req.Name == "" || len(req.Name) > maxName {
		httpx.Error(w, http.StatusBadRequest, "name is required (max 128 characters)")
		return
	}
	if len(req.AdminSubject) > maxSubject {
		httpx.Error(w, http.StatusBadRequest, "admin_subject too long")
		return
	}

	id, err := newTenantID()
	if err != nil {
		httpx.Internal(w)
		return
	}
	key, err := auth.GenerateKey()
	if err != nil {
		httpx.Internal(w)
		return
	}
	createdAt, err := h.Creator.CreateWithAdmin(r.Context(), store.NewTenant{
		ID: id, Name: req.Name, AdminSubject: req.AdminSubject,
		AdminKeyID: key.ID, AdminKeyHash: key.SecretHash,
	})
	if err != nil {
		httpx.Internal(w)
		return
	}

	var resp createResponse
	resp.Tenant.ID, resp.Tenant.Name, resp.Tenant.CreatedAt = id, req.Name, createdAt
	resp.Admin.Subject, resp.Admin.KeyID, resp.Admin.Key = req.AdminSubject, key.ID, key.Full
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusCreated, resp)
}

func newTenantID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tn_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)), nil
}
