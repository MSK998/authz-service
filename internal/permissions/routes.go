package permissions

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/httpx"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type Handler struct {
	Service *Service
	Access  *access.Authorizer
}

func (h *Handler) route(mux *http.ServeMux, pattern, perm string, fn http.HandlerFunc) {
	mux.Handle(pattern, h.Access.Require(perm)(fn))
}

func (h *Handler) Routes(mux *http.ServeMux) {
	if h.Access == nil {
		panic("permissions: Handler.Access is required")
	}
	h.route(mux, "GET /permissions", access.PermissionsRead, h.list)
	h.route(mux, "POST /permissions", access.PermissionsWrite, h.create)
	h.route(mux, "DELETE /permissions/{name}", access.PermissionsWrite, h.delete)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	c, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	p, err := h.Service.List(r.Context(), c.TenantID)
	if err != nil {
		httpx.Internal(w)
		return
	}
	httpx.JSON(w, http.StatusOK, p)
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	c, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req CreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "malformed request body")
		return
	}
	p, err := h.Service.Create(r.Context(), c.TenantID, req.Name)
	switch {
	case err == nil:
		httpx.JSON(w, http.StatusCreated, p)
	case errors.Is(err, ErrInvalid):
		httpx.Error(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrReserved):
		httpx.Error(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrAlreadyExists):
		httpx.Error(w, http.StatusConflict, err.Error())
	default:
		httpx.Internal(w)
	}
}

func (h *Handler) delete(w http.ResponseWriter, r *http.Request) {
	c, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	err := h.Service.Delete(r.Context(), c.TenantID, r.PathValue("name"))
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrReserved):
		httpx.Error(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrNotFound):
		httpx.Error(w, http.StatusNotFound, err.Error())
	default:
		httpx.Internal(w)
	}
}
