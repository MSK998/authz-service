package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

func newTestDB(t *testing.T) *Database {
	t.Helper()
	db, err := New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	return db
}

func seedTenant(t *testing.T, db *Database, id string) {
	t.Helper()
	if err := NewTenantStore(db).Create(context.Background(), id, id, false); err != nil {
		t.Fatal(err)
	}
}

func TestForeignKeysEnforcedOnEveryConnection(t *testing.T) {
	db := newTestDB(t)
	// Force several pooled connections to be opened.
	db.Db.SetMaxOpenConns(4)
	for i := 0; i < 4; i++ {
		var on int
		if err := db.Db.QueryRow("PRAGMA foreign_keys").Scan(&on); err != nil || on != 1 {
			t.Fatalf("foreign_keys = %d, err = %v", on, err)
		}
	}
}

func TestPrincipleIsolationBetweenTenants(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedTenant(t, db, "tenant-y")
	ps := NewPrincipleStore(db)

	// The same subject can exist independently in both tenants.
	for _, tid := range []string{"tenant-x", "tenant-y"} {
		if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: tid}, &principles.Principle{Subject: "alice"}, allowAll); err != nil {
			t.Fatalf("create alice in %s: %v", tid, err)
		}
	}
	// A principle that exists only in x.
	if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: "tenant-x"}, &principles.Principle{Subject: "bob"}, allowAll); err != nil {
		t.Fatal(err)
	}

	// Duplicate within a tenant is still rejected.
	if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: "tenant-x"}, &principles.Principle{Subject: "alice"}, allowAll); err == nil {
		t.Fatal("expected duplicate subject within a tenant to fail")
	}

	// Y cannot see bob: not in its list, and a direct lookup is "not found".
	list, err := ps.GetPrinciples(ctx, "tenant-y")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Subject != "alice" {
		t.Fatalf("tenant-y list = %+v, want only alice", list)
	}
	if _, err := ps.GetPrincipleBySubject(ctx, "tenant-y", "bob"); !errors.Is(err, principles.ErrNotFound) {
		t.Fatalf("tenant-y get bob: err = %v, want ErrNotFound", err)
	}

	// X sees both.
	list, err = ps.GetPrinciples(ctx, "tenant-x")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("tenant-x list = %+v, want 2", list)
	}
}

func TestPermissionsDoNotLeakAcrossTenants(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedTenant(t, db, "tenant-y")
	ps := NewPrincipleStore(db)
	q := db.Queries

	for _, tid := range []string{"tenant-x", "tenant-y"} {
		if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: tid}, &principles.Principle{Subject: "alice"}, allowAll); err != nil {
			t.Fatal(err)
		}
		// Identical permission name in both tenants.
		if err := q.CreatePermission(ctx, dql.CreatePermissionParams{TenantID: tid, Name: "statements:read", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	// Only x's alice is granted it.
	if err := q.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: "tenant-x", Subject: "alice", Permission: "statements:read"}); err != nil {
		t.Fatal(err)
	}

	x, err := ps.GetPrincipleBySubject(ctx, "tenant-x", "alice")
	if err != nil || len(x.Permissions) != 1 {
		t.Fatalf("x alice: %+v, err %v", x, err)
	}
	y, err := ps.GetPrincipleBySubject(ctx, "tenant-y", "alice")
	if err != nil || len(y.Permissions) != 0 {
		t.Fatalf("y alice should have no permissions: %+v, err %v", y, err)
	}
}

func TestCompositeFKsRejectCrossTenantLinks(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedTenant(t, db, "tenant-y")
	ps := NewPrincipleStore(db)
	q := db.Queries

	if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: "tenant-x"}, &principles.Principle{Subject: "alice"}, allowAll); err != nil {
		t.Fatal(err)
	}
	// This permission exists only in tenant-y.
	if err := q.CreatePermission(ctx, dql.CreatePermissionParams{TenantID: "tenant-y", Name: "y:only", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	// Granting y's permission to x's principle must fail at the database level.
	err := q.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: "tenant-x", Subject: "alice", Permission: "y:only"})
	if err == nil {
		t.Fatal("expected FK violation granting another tenant's permission")
	}

	// A principle cannot be created under a tenant that doesn't exist.
	if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: "no-such-tenant"}, &principles.Principle{Subject: "eve"}, allowAll); err == nil {
		t.Fatal("expected FK violation for unknown tenant")
	}
}

// The list joins grants onto principles; a grant in another tenant for a
// principle with the same subject must not appear.
func TestListGroupsPermissionsPerTenant(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	ps := NewPrincipleStore(db)
	q := db.Queries
	for _, tid := range []string{"tenant-x", "tenant-y"} {
		seedTenant(t, db, tid)
		for _, s := range []string{"alice", "bob"} {
			if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: tid}, &principles.Principle{Subject: s}, allowAll); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range []string{"a:read", "b:read"} {
			if err := q.CreatePermission(ctx, dql.CreatePermissionParams{TenantID: tid, Name: p, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, p := range []string{"b:read", "a:read"} {
		if err := q.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: "tenant-x", Subject: "alice", Permission: p}); err != nil {
			t.Fatal(err)
		}
	}

	x, err := ps.GetPrinciples(ctx, "tenant-x")
	if err != nil {
		t.Fatal(err)
	}
	if len(x) != 2 || x[0].Subject != "alice" || len(x[0].Permissions) != 2 ||
		x[0].Permissions[0] != "a:read" || x[0].Permissions[1] != "b:read" ||
		x[1].Subject != "bob" || x[1].Permissions == nil || len(x[1].Permissions) != 0 {
		t.Fatalf("tenant-x list = %+v", x)
	}

	y, err := ps.GetPrinciples(ctx, "tenant-y")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range y {
		if p.Permissions == nil || len(p.Permissions) != 0 {
			t.Fatalf("tenant-y %s picked up grants: %+v", p.Subject, p.Permissions)
		}
	}

	empty, err := ps.GetPrinciples(ctx, "no-such-tenant")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty tenant list = %#v, %v; want empty non-nil", empty, err)
	}
}
