// Package server assembles the HTTP application so that main and the
// end-to-end tests run exactly the same thing.
package server

import (
	"net/http"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/auth"
	"github.com/MSK998/authz-service/internal/check"
	"github.com/MSK998/authz-service/internal/keyapi"
	"github.com/MSK998/authz-service/internal/permissions"
	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/telemetry"
	"github.com/MSK998/authz-service/internal/tenants"
)

// Handler returns the full API. Every route sits behind API-key
// authentication, and each route additionally requires its own permission.
// Telemetry wraps everything, so rejected requests are traced and measured
// too; it exports nothing unless telemetry.Setup enabled it.
func Handler(db *store.Database) http.Handler {
	ps := store.NewPrincipleStore(db)
	ks := store.NewKeyStore(db)
	authorizer := access.New(ps)

	mux := http.NewServeMux()
	(&principles.Handler{Service: &principles.PrincipleService{Repo: ps}, Access: authorizer}).Routes(mux)
	(&permissions.Handler{Service: &permissions.Service{Repo: store.NewPermissionStore(db)}, Access: authorizer}).Routes(mux)
	(&keyapi.Handler{Service: &keyapi.Service{Keys: ks}, Access: authorizer}).Routes(mux)
	(&check.Handler{Checker: ps, Access: authorizer}).Routes(mux)
	(&tenants.Handler{Creator: store.NewTenantStore(db), Access: authorizer}).Routes(mux)

	return telemetry.HTTPHandler(auth.Middleware(ks)(telemetry.Routes(mux)))
}
