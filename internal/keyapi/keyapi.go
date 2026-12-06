// Package keyapi serves the API-key management endpoints.
//
// It is separate from package keys because auth imports keys, and minting a
// key needs auth.GenerateKey: putting these handlers in keys would be an
// import cycle.
package keyapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/httpx"
	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type Handler struct {
	Service *Service
	Access  *access.Authorizer
}

type createRequest struct {
	Subject string `json:"subject"`
}

// route registers a handler behind a required permission. Every route goes
// through here so none can be added unguarded.
func (h *Handler) route(mux *http.ServeMux, pattern, perm string, fn http.HandlerFunc) {
	mux.Handle(pattern, h.Access.Require(perm)(fn))
}

func (h *Handler) Routes(mux *http.ServeMux) {
	if h.Access == nil {
		panic("keyapi: Handler.Access is required")
	}
	h.route(mux, "POST /keys", access.KeysWrite, h.create)
	h.route(mux, "DELETE /keys/{id}", access.KeysWrite, h.revoke)
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req createRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "malformed request body")
		return
	}
	k, err := h.Service.Create(r.Context(), caller, req.Subject)
	if err != nil {
		writeError(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, k)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := h.Service.Revoke(r.Context(), caller, r.PathValue("id")); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		httpx.Error(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, keys.ErrNotFound), errors.Is(err, keys.ErrPrincipleNotFound):
		httpx.Error(w, http.StatusNotFound, err.Error())
	case errors.Is(err, access.ErrForbidden):
		httpx.Error(w, http.StatusForbidden, err.Error())
	default:
		httpx.Internal(w)
	}
}
