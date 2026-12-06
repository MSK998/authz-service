package principles_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type env struct {
	t   *testing.T
	db  *store.Database
	ps  *store.PrincipleStore
	mux *http.ServeMux
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := store.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	ps := store.NewPrincipleStore(db)
	mux := http.NewServeMux()
	(&principles.Handler{Service: &principles.PrincipleService{Repo: ps}, Access: access.New(ps)}).Routes(mux)
	return &env{t: t, db: db, ps: ps, mux: mux}
}

func (e *env) tenant(id string, root bool) {
	if err := store.NewTenantStore(e.db).Create(context.Background(), id, id, root); err != nil {
		e.t.Fatal(err)
	}
}

// principle creates a principle and grants it perms directly, bypassing policy.
func (e *env) principle(tenant, subject string, perms ...string) {
	ctx := context.Background()
	if err := e.ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: tenant}, &principles.Principle{Subject: subject}, allowAll); err != nil {
		e.t.Fatal(err)
	}
	for _, p := range perms {
		if err := e.db.Queries.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: tenant, Subject: subject, Permission: p}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) definePermission(tenant, name string) {
	if err := e.db.Queries.CreatePermission(context.Background(), dql.CreatePermissionParams{TenantID: tenant, Name: name, CreatedAt: time.Now()}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) do(tenant, subject, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(tenancy.WithCaller(req.Context(), tenancy.Caller{TenantID: tenant, Subject: subject}))
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *env) exists(tenant, subject string) bool {
	_, err := e.ps.GetPrincipleBySubject(context.Background(), tenant, subject)
	return err == nil
}

func TestRoutesRequirePermission(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.principle("x", "nobody")
	e.principle("x", "writer-only", access.PrinciplesWrite)
	e.principle("x", "reader-only", access.PrinciplesRead)

	// 403 comes before any lookup, so it is identical whether or not the target exists.
	if c := e.do("x", "nobody", "GET", "/principles", "").Code; c != 403 {
		t.Errorf("list without permission = %d, want 403", c)
	}
	if c := e.do("x", "nobody", "GET", "/principles/nobody", "").Code; c != 403 {
		t.Errorf("get existing without permission = %d, want 403", c)
	}
	if c := e.do("x", "nobody", "GET", "/principles/ghost", "").Code; c != 403 {
		t.Errorf("get missing without permission = %d, want 403 (must not reveal existence)", c)
	}
	if c := e.do("x", "reader-only", "POST", "/principles", `{"subject":"p"}`).Code; c != 403 {
		t.Errorf("create with read-only = %d, want 403", c)
	}
	if c := e.do("x", "writer-only", "GET", "/principles", "").Code; c != 403 {
		t.Errorf("list with write-only = %d, want 403", c)
	}
	if c := e.do("x", "reader-only", "GET", "/principles", "").Code; c != 200 {
		t.Errorf("list with read = %d, want 200", c)
	}
}

func TestAdminGrantsCustomButNotReservedPermissions(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.definePermission("x", "statements:read")
	e.principle("x", "admin", access.PrinciplesWrite) // does NOT hold statements:read

	// Granting a tenant-defined permission the admin doesn't itself hold works.
	rec := e.do("x", "admin", "POST", "/principles", `{"subject":"alice","permissions":["statements:read"]}`)
	if rec.Code != 201 {
		t.Fatalf("grant custom = %d (%s), want 201", rec.Code, rec.Body)
	}
	d, err := e.ps.GetPrincipleBySubject(context.Background(), "x", "alice")
	if err != nil || len(d.Permissions) != 1 || d.Permissions[0] != "statements:read" {
		t.Fatalf("alice not persisted with grant: %+v, %v", d, err)
	}

	// Granting a reserved permission it does not hold is refused, and nothing is created.
	for _, perm := range []string{access.KeysWrite, access.PermissionsWrite, access.TenantsWrite} {
		rec = e.do("x", "admin", "POST", "/principles", `{"subject":"mallory","permissions":["`+perm+`"]}`)
		if rec.Code != 403 {
			t.Errorf("grant %s = %d, want 403", perm, rec.Code)
		}
		if e.exists("x", "mallory") {
			t.Errorf("principle created despite refused grant of %s", perm)
		}
	}

	// Granting a reserved permission it does hold is allowed.
	rec = e.do("x", "admin", "POST", "/principles", `{"subject":"admin2","permissions":["`+access.PrinciplesWrite+`"]}`)
	if rec.Code != 201 {
		t.Errorf("grant held reserved = %d (%s), want 201", rec.Code, rec.Body)
	}
}

func TestCreateValidationAndAtomicity(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.definePermission("x", "statements:read")
	e.principle("x", "admin", access.PrinciplesWrite)

	// Unknown permission: 400 naming it, and nothing is stored (rolled back).
	rec := e.do("x", "admin", "POST", "/principles", `{"subject":"bob","permissions":["statements:read","typo:perm"]}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "typo:perm") {
		t.Fatalf("unknown permission = %d %s, want 400 naming it", rec.Code, rec.Body)
	}
	if e.exists("x", "bob") {
		t.Fatal("principle persisted despite failed permission validation")
	}

	// Duplicate subject: 409.
	e.do("x", "admin", "POST", "/principles", `{"subject":"carol"}`)
	if c := e.do("x", "admin", "POST", "/principles", `{"subject":"carol"}`).Code; c != 409 {
		t.Errorf("duplicate = %d, want 409", c)
	}
	// Missing subject and malformed body: 400.
	if c := e.do("x", "admin", "POST", "/principles", `{}`).Code; c != 400 {
		t.Errorf("empty subject = %d, want 400", c)
	}
	if c := e.do("x", "admin", "POST", "/principles", `not json`).Code; c != 400 {
		t.Errorf("malformed body = %d, want 400", c)
	}
	// Repeated permissions are de-duplicated rather than failing.
	if c := e.do("x", "admin", "POST", "/principles", `{"subject":"dave","permissions":["statements:read","statements:read"]}`).Code; c != 201 {
		t.Errorf("duplicate permissions = %d, want 201", c)
	}
}

func TestPermissionVocabularyIsPerTenant(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.tenant("y", false)
	e.definePermission("x", "statements:read") // exists in x only
	e.principle("y", "admin", access.PrinciplesWrite)

	rec := e.do("y", "admin", "POST", "/principles", `{"subject":"alice","permissions":["statements:read"]}`)
	if rec.Code != 400 {
		t.Fatalf("y using x's permission = %d, want 400", rec.Code)
	}
}

func TestPlatformPermissionsExistOnlyInRootTenant(t *testing.T) {
	e := newEnv(t)
	e.tenant("root", true)
	e.tenant("x", false)

	count := func(tenant string) int {
		var n int
		err := e.db.Db.QueryRow(`SELECT COUNT(*) FROM permission WHERE tenant_id = ? AND name LIKE 'platform:%'`, tenant).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("root") != 1 || count("x") != 0 {
		t.Fatalf("platform perms: root=%d x=%d, want 1 and 0", count("root"), count("x"))
	}

	// Even a tenant admin holding every authz:* permission cannot be granted platform:*.
	e.principle("x", "owner", access.SeededPermissions(false)...)
	if c := e.do("x", "owner", "POST", "/principles", `{"subject":"p","permissions":["platform:tenants:write"]}`).Code; c != 403 {
		t.Errorf("tenant owner granting platform:* = %d, want 403", c)
	}
}

func TestUpdateReplacesPermissionsUnderManageRule(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.definePermission("x", "statements:read")
	e.definePermission("x", "statements:write")
	e.principle("x", "admin", access.PrinciplesWrite)
	e.principle("x", "senior", access.PrinciplesWrite, access.KeysWrite)
	e.principle("x", "alice", "statements:read")
	e.principle("x", "nobody")

	perms := func(s string) []principles.Permission {
		d, err := e.ps.GetPrincipleBySubject(context.Background(), "x", s)
		if err != nil {
			t.Fatal(err)
		}
		return d.Permissions
	}

	// Guard.
	if c := e.do("x", "nobody", "PUT", "/principles/alice", `{"permissions":[]}`).Code; c != 403 {
		t.Errorf("PUT without permission = %d, want 403", c)
	}
	// Replace a plain principle's set.
	rec := e.do("x", "admin", "PUT", "/principles/alice", `{"permissions":["statements:write"]}`)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	if p := perms("alice"); len(p) != 1 || p[0] != "statements:write" {
		t.Fatalf("alice = %v, want [statements:write]", p)
	}
	// Unknown permission: 400 and the previous set is intact.
	if c := e.do("x", "admin", "PUT", "/principles/alice", `{"permissions":["statements:read","typo"]}`).Code; c != 400 {
		t.Errorf("unknown permission = %d, want 400", c)
	}
	if p := perms("alice"); len(p) != 1 || p[0] != "statements:write" {
		t.Fatalf("failed PUT changed alice to %v", p)
	}
	// Missing principle.
	if c := e.do("x", "admin", "PUT", "/principles/ghost", `{"permissions":[]}`).Code; c != 404 {
		t.Errorf("PUT missing = %d, want 404", c)
	}

	// Manage rule: cannot touch a principle holding reserved permissions the caller lacks.
	if c := e.do("x", "admin", "PUT", "/principles/senior", `{"permissions":[]}`).Code; c != 403 {
		t.Errorf("strip senior = %d, want 403", c)
	}
	if len(perms("senior")) != 2 {
		t.Fatalf("senior was modified: %v", perms("senior"))
	}
	// Grant rule: cannot self-escalate or grant reserved perms it lacks.
	if c := e.do("x", "admin", "PUT", "/principles/admin", `{"permissions":["authz:principles:write","authz:keys:write"]}`).Code; c != 403 {
		t.Errorf("self-escalation = %d, want 403", c)
	}
	if c := e.do("x", "admin", "PUT", "/principles/alice", `{"permissions":["authz:keys:write"]}`).Code; c != 403 {
		t.Errorf("grant unheld reserved = %d, want 403", c)
	}
	// A peer with equal reserved power can manage a principle and keep its reserved grant.
	if c := e.do("x", "senior", "PUT", "/principles/admin", `{"permissions":["authz:principles:write","statements:read"]}`).Code; c != 200 {
		t.Errorf("senior managing admin = %d, want 200", c)
	}
}

func TestDeleteUnderManageRule(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.tenant("y", false)
	e.principle("x", "admin", access.PrinciplesWrite)
	e.principle("x", "senior", access.PrinciplesWrite, access.KeysWrite)
	e.principle("x", "alice")
	e.principle("y", "alice")
	e.principle("x", "nobody")

	if c := e.do("x", "nobody", "DELETE", "/principles/alice", "").Code; c != 403 {
		t.Errorf("DELETE without permission = %d, want 403", c)
	}
	if c := e.do("x", "admin", "DELETE", "/principles/senior", "").Code; c != 403 {
		t.Errorf("delete senior = %d, want 403", c)
	}
	if !e.exists("x", "senior") {
		t.Fatal("senior was deleted despite 403")
	}
	if c := e.do("x", "admin", "DELETE", "/principles/ghost", "").Code; c != 404 {
		t.Errorf("delete missing = %d, want 404", c)
	}
	if c := e.do("x", "admin", "DELETE", "/principles/alice", "").Code; c != 204 {
		t.Errorf("delete alice = %d, want 204", c)
	}
	if e.exists("x", "alice") {
		t.Error("x/alice still exists")
	}
	if !e.exists("y", "alice") {
		t.Error("deleting x/alice removed y/alice")
	}
}

// allowAll authorizes every write: for setting up state, not exercising policy.
func allowAll(_, _ []string) error { return nil }

// The service enforces authz:principles:write itself, inside the write's
// transaction, so a caller who lost it after the route check is still refused.
func TestServiceRequiresPrinciplesWriteWithoutTheRouteCheck(t *testing.T) {
	e := newEnv(t)
	e.tenant("x", false)
	e.definePermission("x", "statements:read")
	e.principle("x", "reader", access.PrinciplesRead)
	e.principle("x", "target")
	svc := &principles.PrincipleService{Repo: e.ps}
	ctx := context.Background()
	reader := tenancy.Caller{TenantID: "x", Subject: "reader"}

	if err := svc.CreatePrincipleWithPermissions(ctx, reader, &principles.Principle{Subject: "new"}); !errors.Is(err, principles.ErrForbidden) {
		t.Errorf("create: err = %v, want ErrForbidden", err)
	}
	if _, err := e.ps.GetPrincipleBySubject(ctx, "x", "new"); !errors.Is(err, principles.ErrNotFound) {
		t.Error("refused create stored the principle")
	}
	if _, err := svc.UpdatePrinciplePermissions(ctx, reader, "target", []principles.Permission{"statements:read"}); !errors.Is(err, principles.ErrForbidden) {
		t.Errorf("update: err = %v, want ErrForbidden", err)
	}
	if err := svc.DeletePrinciple(ctx, reader, "target"); !errors.Is(err, principles.ErrForbidden) {
		t.Errorf("delete: err = %v, want ErrForbidden", err)
	}
	if p, err := e.ps.GetPrincipleBySubject(ctx, "x", "target"); err != nil || len(p.Permissions) != 0 {
		t.Errorf("target changed by refused writes: %+v, %v", p, err)
	}
}
