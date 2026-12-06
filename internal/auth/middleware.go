package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/tenancy"
)

// Header is the request header carrying the API key.
const Header = "X-API-Key"

// dummyHash is compared against when the key ID is unknown, so that unknown
// IDs and wrong secrets take about the same time.
var dummyHash = HashSecret("no-such-key")

// Middleware authenticates each request by its API key and stores the caller
// (tenant, subject, key ID) in the request context. Every authentication
// failure produces the same 401 so callers cannot tell why it failed. A
// storage error produces a 500 and never lets the request through.
// KeyLookup is the one store method authentication needs.
type KeyLookup interface {
	GetForAuth(ctx context.Context, id string) (*keys.AuthRecord, error)
}

func Middleware(repo KeyLookup) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, secret, err := ParseKey(r.Header.Get(Header))
			if err != nil {
				unauthorized(w)
				return
			}

			rec, err := repo.GetForAuth(r.Context(), id)
			switch {
			case errors.Is(err, keys.ErrNotFound):
				SecretMatches(secret, dummyHash)
				unauthorized(w)
				return
			case err != nil:
				writeJSON(w, http.StatusInternalServerError, "internal error")
				return
			}

			if !SecretMatches(secret, rec.SecretHash) || rec.Revoked {
				unauthorized(w)
				return
			}

			ctx := tenancy.WithCaller(r.Context(), tenancy.Caller{
				TenantID: rec.TenantID,
				Subject:  rec.Subject,
				KeyID:    rec.ID,
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func unauthorized(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, "unauthorized")
}

func writeJSON(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"message": msg})
}
