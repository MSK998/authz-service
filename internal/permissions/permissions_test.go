package permissions_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/permissions"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/testutil"
)

func setup(t *testing.T) (*store.Database, http.Handler) {
	db := testutil.DB(t)
	mux := http.NewServeMux()
	(&permissions.Handler{
		Service: &permissions.Service{Repo: store.NewPermissionStore(db)},
		Access:  access.New(store.NewPrincipleStore(db)),
	}).Routes(mux)
	return db, mux
}

func TestGuards(t *testing.T) {
	db, h := setup(t)
	testutil.Tenant(t, db, "x", false)
	testutil.Principle(t, db, "x", "nobody")
	testutil.Principle(t, db, "x", "reader", access.PermissionsRead)

	for _, tc := range []struct {
		who, method, path, body string
		want                    int
	}{
		{"nobody", "GET", "/permissions", "", 403},
		{"nobody", "POST", "/permissions", `{"name":"a"}`, 403},
		{"nobody", "DELETE", "/permissions/a", "", 403},
		{"reader", "POST", "/permissions", `{"name":"a"}`, 403},
		{"reader", "GET", "/permissions", "", 200},
	} {
		if c := testutil.Do(h, "x", tc.who, tc.method, tc.path, tc.body).Code; c != tc.want {
			t.Errorf("%s %s as %s = %d, want %d", tc.method, tc.path, tc.who, c, tc.want)
		}
	}
}

func TestCreateListDelete(t *testing.T) {
	db, h := setup(t)
	testutil.Tenant(t, db, "x", false)
	testutil.Tenant(t, db, "y", false)
	owner := []string{access.PermissionsRead, access.PermissionsWrite}
	testutil.Principle(t, db, "x", "admin", owner...)
	testutil.Principle(t, db, "y", "admin", owner...)

	if c := testutil.Do(h, "x", "admin", "POST", "/permissions", `{"name":"statements:read"}`).Code; c != 201 {
		t.Fatalf("create = %d, want 201", c)
	}
	if c := testutil.Do(h, "x", "admin", "POST", "/permissions", `{"name":"statements:read"}`).Code; c != 409 {
		t.Errorf("duplicate = %d, want 409", c)
	}
	// Same name in another tenant is independent.
	if c := testutil.Do(h, "y", "admin", "POST", "/permissions", `{"name":"statements:read"}`).Code; c != 201 {
		t.Errorf("same name in other tenant = %d, want 201", c)
	}

	// Reserved and invalid names.
	for _, n := range []string{"authz:keys:write", "authz:new", "platform:tenants:write", "platform:x"} {
		if c := testutil.Do(h, "x", "admin", "POST", "/permissions", `{"name":"`+n+`"}`).Code; c != 403 {
			t.Errorf("create reserved %q = %d, want 403", n, c)
		}
	}
	for _, body := range []string{`{"name":""}`, `{"name":"a b"}`, `{"name":"a/b"}`, `{}`, `nope`} {
		if c := testutil.Do(h, "x", "admin", "POST", "/permissions", body).Code; c != 400 {
			t.Errorf("create %s = %d, want 400", body, c)
		}
	}

	// List is tenant-scoped and includes the seeded reserved permissions.
	rec := testutil.Do(h, "x", "admin", "GET", "/permissions", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "statements:read") || !strings.Contains(rec.Body.String(), "authz:check") {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}

	// Another tenant cannot delete x's permission: from y's view it is unknown... but y has its own.
	testutil.Do(h, "x", "admin", "POST", "/permissions", `{"name":"x:only"}`)
	if c := testutil.Do(h, "y", "admin", "DELETE", "/permissions/x:only", "").Code; c != 404 {
		t.Errorf("cross-tenant delete = %d, want 404", c)
	}
	if c := testutil.Do(h, "x", "admin", "DELETE", "/permissions/nope", "").Code; c != 404 {
		t.Errorf("delete unknown = %d, want 404", c)
	}
	// Reserved permissions cannot be deleted.
	if c := testutil.Do(h, "x", "admin", "DELETE", "/permissions/authz:check", "").Code; c != 403 {
		t.Errorf("delete reserved = %d, want 403", c)
	}
}

func TestDeleteRevokesGrants(t *testing.T) {
	db, h := setup(t)
	testutil.Tenant(t, db, "x", false)
	testutil.Principle(t, db, "x", "admin", access.PermissionsWrite)
	testutil.Define(t, db, "x", "statements:read")
	testutil.Principle(t, db, "x", "alice", "statements:read")

	if c := testutil.Do(h, "x", "admin", "DELETE", "/permissions/statements:read", "").Code; c != 204 {
		t.Fatalf("delete = %d, want 204", c)
	}
	d, err := store.NewPrincipleStore(db).GetPrincipleBySubject(context.Background(), "x", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Permissions) != 0 {
		t.Fatalf("alice still holds %v after the permission was deleted", d.Permissions)
	}
}
