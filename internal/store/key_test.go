package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

func seedPrinciple(t *testing.T, db *Database, tenant, subject string) {
	t.Helper()
	err := NewPrincipleStore(db).CreatePrinciple(context.Background(), tenancy.Caller{TenantID: tenant}, &principles.Principle{Subject: subject}, allowAll)
	if err != nil {
		t.Fatal(err)
	}
}

func TestKeyAuthLookupResolvesTenantAndSubject(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedPrinciple(t, db, "tenant-x", "billing")
	ks := NewKeyStore(db)

	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "key1", "billing", []byte("hash"), allowAll); err != nil {
		t.Fatal(err)
	}
	rec, err := ks.GetForAuth(ctx, "key1")
	if err != nil {
		t.Fatal(err)
	}
	if rec.TenantID != "tenant-x" || rec.Subject != "billing" || string(rec.SecretHash) != "hash" || rec.Revoked {
		t.Fatalf("unexpected record: %+v", rec)
	}
	if _, err := ks.GetForAuth(ctx, "nope"); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("unknown key: err = %v, want ErrNotFound", err)
	}
}

func TestKeyCannotBelongToAnotherTenantsPrinciple(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedTenant(t, db, "tenant-y")
	seedPrinciple(t, db, "tenant-x", "billing")
	ks := NewKeyStore(db)

	// "billing" exists in x only; y cannot mint a key for it. (The composite
	// FK on api_key would also refuse it; the store reports it first.)
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-y"}, "key1", "billing", []byte("h"), allowAll); !errors.Is(err, keys.ErrPrincipleNotFound) {
		t.Fatalf("key for another tenant's principle: err = %v, want ErrPrincipleNotFound", err)
	}
	// And a key for a principle that does not exist at all fails.
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "key2", "ghost", []byte("h"), allowAll); !errors.Is(err, keys.ErrPrincipleNotFound) {
		t.Fatalf("key for unknown principle: err = %v, want ErrPrincipleNotFound", err)
	}
}

func TestRevokeAndListAreTenantScoped(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedTenant(t, db, "tenant-y")
	// Same subject name in both tenants.
	seedPrinciple(t, db, "tenant-x", "billing")
	seedPrinciple(t, db, "tenant-y", "billing")
	ks := NewKeyStore(db)
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "kx", "billing", []byte("h"), allowAll); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-y"}, "ky", "billing", []byte("h"), allowAll); err != nil {
		t.Fatal(err)
	}

	// y cannot revoke x's key, and x's key is untouched.
	if err := ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-y"}, "kx", allowAll); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("cross-tenant revoke: err = %v, want ErrNotFound", err)
	}
	if rec, _ := ks.GetForAuth(ctx, "kx"); rec.Revoked {
		t.Fatal("x's key was revoked by tenant y")
	}

	// y's list only shows y's key.
	l, err := ks.ListBySubject(ctx, "tenant-y", "billing")
	if err != nil || len(l) != 1 || l[0].ID != "ky" {
		t.Fatalf("tenant-y list = %+v, err %v", l, err)
	}

	// x can revoke its own key once; a second revoke is not found.
	if err := ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-x"}, "kx", allowAll); err != nil {
		t.Fatal(err)
	}
	if rec, _ := ks.GetForAuth(ctx, "kx"); !rec.Revoked {
		t.Fatal("key should be revoked")
	}
	if err := ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-x"}, "kx", allowAll); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("double revoke: err = %v, want ErrNotFound", err)
	}
	l, _ = ks.ListBySubject(ctx, "tenant-x", "billing")
	if len(l) != 1 || l[0].RevokedAt == nil {
		t.Fatalf("revoked key should list with revoked_at: %+v", l)
	}
}

func TestDeletingTenantRemovesItsKeys(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedPrinciple(t, db, "tenant-x", "billing")
	ks := NewKeyStore(db)
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "k", "billing", []byte("h"), allowAll); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Db.Exec("DELETE FROM tenant WHERE id = 'tenant-x'"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.GetForAuth(ctx, "k"); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("key should be gone with its tenant, err = %v", err)
	}
}

// allowAll authorizes every key write: these tests are about storage and
// authentication, not the manage rule.
func allowAll(_, _ []string) error { return nil }

// The manage rule for keys is only sound if the permissions authorize sees
// cannot change before the write lands. These tests start a concurrent grant
// to the target while authorize is running and require that it cannot
// complete until the key write's transaction has finished.
func TestKeyWritesHoldTheWriteLockAcrossAuthorize(t *testing.T) {
	for _, op := range []string{"create", "revoke"} {
		t.Run(op, func(t *testing.T) {
			ctx := context.Background()
			db := newTestDB(t)
			seedTenant(t, db, "tenant-x")
			seedPrinciple(t, db, "tenant-x", "ops")
			ks := NewKeyStore(db)
			if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "existing", "ops", []byte("h"), allowAll); err != nil {
				t.Fatal(err)
			}

			var seen []string
			grantDone := make(chan error, 1)
			authorize := func(_, perms []string) error {
				seen = perms
				go func() {
					grantDone <- db.Queries.GrantPermission(ctx, dql.GrantPermissionParams{
						TenantID: "tenant-x", Subject: "ops", Permission: access.KeysWrite,
					})
				}()
				select {
				case err := <-grantDone:
					t.Errorf("concurrent grant completed during authorize (err %v): check and write are not atomic", err)
				case <-time.After(200 * time.Millisecond):
				}
				return nil
			}

			var err error
			if op == "create" {
				_, err = ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "new", "ops", []byte("h"), authorize)
			} else {
				err = ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-x"}, "existing", authorize)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(seen) != 0 {
				t.Fatalf("authorize saw %v, want ops's permissions before the grant (none)", seen)
			}
			select {
			case err := <-grantDone:
				if err != nil {
					t.Fatalf("grant after the key write: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("grant never completed after the key write committed")
			}
		})
	}
}

func TestKeyWritesRefusedByAuthorizeChangeNothing(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedTenant(t, db, "tenant-x")
	seedPrinciple(t, db, "tenant-x", "ops")
	if err := db.Queries.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: "tenant-x", Subject: "ops", Permission: access.KeysWrite}); err != nil {
		t.Fatal(err)
	}
	ks := NewKeyStore(db)
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "existing", "ops", []byte("h"), allowAll); err != nil {
		t.Fatal(err)
	}
	refuse := errors.New("refused")
	var seen []string
	deny := func(_, perms []string) error { seen = perms; return refuse }

	// authorize gets the target's current permissions, and its error aborts the write.
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "new", "ops", []byte("h"), deny); !errors.Is(err, refuse) {
		t.Fatalf("create: err = %v, want the authorize error", err)
	}
	if len(seen) != 1 || seen[0] != access.KeysWrite {
		t.Fatalf("authorize saw %v, want [%s]", seen, access.KeysWrite)
	}
	if _, err := ks.GetForAuth(ctx, "new"); !errors.Is(err, keys.ErrNotFound) {
		t.Fatal("refused create still stored a key")
	}
	if err := ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-x"}, "existing", deny); !errors.Is(err, refuse) {
		t.Fatalf("revoke: err = %v, want the authorize error", err)
	}
	if r, _ := ks.GetForAuth(ctx, "existing"); r.Revoked {
		t.Fatal("refused revoke still revoked the key")
	}

	// A missing check fails closed instead of meaning "allow".
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "nil", "ops", []byte("h"), nil); !errors.Is(err, keys.ErrNoAuthorize) {
		t.Fatalf("create with nil authorize: err = %v", err)
	}
	if err := ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-x"}, "existing", nil); !errors.Is(err, keys.ErrNoAuthorize) {
		t.Fatalf("revoke with nil authorize: err = %v", err)
	}
	if r, _ := ks.GetForAuth(ctx, "existing"); r.Revoked {
		t.Fatal("revoke with nil authorize revoked the key")
	}
}
