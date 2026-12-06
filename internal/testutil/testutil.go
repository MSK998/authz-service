// Package testutil provides a migrated temporary database and request helpers
// for tests that exercise the real store.
package testutil

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

func DB(t testing.TB) *store.Database {
	t.Helper()
	db, err := store.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	return db
}

func Tenant(t testing.TB, db *store.Database, id string, root bool) {
	t.Helper()
	if err := store.NewTenantStore(db).Create(context.Background(), id, id, root); err != nil {
		t.Fatal(err)
	}
}

// Principle creates a principle and grants it perms directly, bypassing policy.
func Principle(t testing.TB, db *store.Database, tenant, subject string, perms ...string) {
	t.Helper()
	ctx := context.Background()
	err := store.NewPrincipleStore(db).CreatePrinciple(ctx, tenancy.Caller{TenantID: tenant}, &principles.Principle{Subject: subject}, allowAll)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range perms {
		if err := db.Queries.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: tenant, Subject: subject, Permission: p}); err != nil {
			t.Fatal(err)
		}
	}
}

// Define creates a tenant-defined permission directly.
func Define(t testing.TB, db *store.Database, tenant, name string) {
	t.Helper()
	if err := db.Queries.CreatePermission(context.Background(), dql.CreatePermissionParams{TenantID: tenant, Name: name, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

// Do sends a request to h as an already-authenticated caller.
func Do(h http.Handler, tenant, subject, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(tenancy.WithCaller(req.Context(), tenancy.Caller{TenantID: tenant, Subject: subject}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// allowAll authorizes every write: for setting up state, not exercising policy.
func allowAll(_, _ []string) error { return nil }
