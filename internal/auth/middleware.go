package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/telemetry"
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
				telemetry.RecordAuthFailure(r.Context(), telemetry.AuthMalformed)
				unauthorized(w)
				return
			}

			rec, err := repo.GetForAuth(r.Context(), id)
			switch {
			case errors.Is(err, keys.ErrNotFound):
				SecretMatches(secret, dummyHash)
				telemetry.RecordAuthFailure(r.Context(), telemetry.AuthUnknownKey)
				unauthorized(w)
				return
			case err != nil:
				telemetry.RecordAuthFailure(r.Context(), telemetry.AuthError)
				slog.ErrorContext(r.Context(), "api key lookup failed", "error", err)
				writeJSON(w, http.StatusInternalServerError, "internal error")
				return
			}

			// The secret is always compared, revoked or not, so timing does
			// not reveal revocation. The reason is recorded for operators
			// only; the caller sees the same 401 either way.
			if !SecretMatches(secret, rec.SecretHash) {
				telemetry.RecordAuthFailure(r.Context(), telemetry.AuthBadSecret)
				unauthorized(w)
				return
			}
			if rec.Revoked {
				telemetry.RecordAuthFailure(r.Context(), telemetry.AuthRevoked)
				unauthorized(w)
				return
			}
			telemetry.AnnotateCaller(r.Context(), rec.TenantID, rec.ID)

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
