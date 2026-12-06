package principles

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/httpx"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type Handler struct {
	Service *PrincipleService
	Access  *access.Authorizer
}

// route registers a handler behind a required permission. Every route goes
// through here so none can be added unguarded.
func (h *Handler) route(mux *http.ServeMux, pattern, perm string, fn http.HandlerFunc) {
	mux.Handle(pattern, h.Access.Require(perm)(fn))
}

func (h *Handler) Routes(mux *http.ServeMux) {
	if h.Access == nil {
		panic("principles: Handler.Access is required")
	}
	h.route(mux, "GET /principles", access.PrinciplesRead, h.getPrinciples)
	h.route(mux, "GET /principles/{subject}", access.PrinciplesRead, h.getPrincipleBySubject)
	h.route(mux, "POST /principles", access.PrinciplesWrite, h.createPrinciple)
	h.route(mux, "PUT /principles/{subject}", access.PrinciplesWrite, h.updatePrinciple)
	h.route(mux, "DELETE /principles/{subject}", access.PrinciplesWrite, h.deletePrinciple)
}

// tenantID returns the caller's tenant from the request context. If there is
// none it writes a 401 and returns false, so a missing auth middleware fails
// closed instead of leaking data.
func tenantID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id, ok := tenancy.FromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
	}
	return id, ok
}

func (h *Handler) getPrinciples(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantID(w, r)
	if !ok {
		return
	}
	p, err := h.Service.GetPrinciples(r.Context(), tid)
	if err != nil {
		httpx.Internal(w)
		return
	}

	httpx.JSON(w, http.StatusOK, p)
}

func (h *Handler) getPrincipleBySubject(w http.ResponseWriter, r *http.Request) {
	tid, ok := tenantID(w, r)
	if !ok {
		return
	}
	p, err := h.Service.GetPrincipleBySubject(r.Context(), tid, r.PathValue("subject"))
	if errors.Is(err, ErrNotFound) {
		httpx.Error(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		httpx.Internal(w)
		return
	}
	httpx.JSON(w, http.StatusOK, p)
}

func (h *Handler) createPrinciple(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req CreatePrincipleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "malformed request body")
		return
	}

	permissions := make([]Permission, len(req.Permissions))
	for i, p := range req.Permissions {
		permissions[i] = Permission(p)
	}
	pd := &Principle{Subject: req.Subject, Permissions: permissions}

	if err := h.Service.CreatePrincipleWithPermissions(r.Context(), caller, pd); err != nil {
		h.writeError(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, pd)
}

func (h *Handler) updatePrinciple(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req UpdatePrincipleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "malformed request body")
		return
	}
	perms := make([]Permission, len(req.Permissions))
	for i, p := range req.Permissions {
		perms[i] = Permission(p)
	}

	pd, err := h.Service.UpdatePrinciplePermissions(r.Context(), caller, r.PathValue("subject"), perms)
	if err == nil {
		httpx.JSON(w, http.StatusOK, pd)
		return
	}
	h.writeError(w, err)
}

func (h *Handler) deletePrinciple(w http.ResponseWriter, r *http.Request) {
	caller, ok := tenancy.CallerFromContext(r.Context())
	if !ok {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := h.Service.DeletePrinciple(r.Context(), caller, r.PathValue("subject")); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var unknown *UnknownPermissionError
	switch {
	case errors.Is(err, ErrInvalid), errors.As(err, &unknown):
		httpx.Error(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrForbidden):
		httpx.Error(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrNotFound):
		httpx.Error(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrAlreadyExists):
		httpx.Error(w, http.StatusConflict, err.Error())
	default:
		httpx.Internal(w)
	}
}
