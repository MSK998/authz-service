package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

// Every policy-checked write must read the caller's permissions inside its own
// transaction and hold the write lock until it commits. Here a concurrent
// demotion of the caller starts while each write's rule is running; it must
// not complete until the write has finished, and the rule must have seen the
// caller's permissions as stored.
type policyWrite func(ctx context.Context, db *Database, c tenancy.Caller, rule access.Rule) error

// policyWrites is every store write that takes a policy rule.
var policyWrites = map[string]policyWrite{
	"create principle": func(ctx context.Context, db *Database, c tenancy.Caller, rule access.Rule) error {
		return NewPrincipleStore(db).CreatePrinciple(ctx, c, &principles.Principle{Subject: "new"}, rule)
	},
	"update principle": func(ctx context.Context, db *Database, c tenancy.Caller, rule access.Rule) error {
		_, err := NewPrincipleStore(db).UpdatePermissions(ctx, c, "target", nil, rule)
		return err
	},
	"delete principle": func(ctx context.Context, db *Database, c tenancy.Caller, rule access.Rule) error {
		return NewPrincipleStore(db).DeletePrinciple(ctx, c, "target", rule)
	},
	"create key": func(ctx context.Context, db *Database, c tenancy.Caller, rule access.Rule) error {
		_, err := NewKeyStore(db).Create(ctx, c, "new-key", "target", []byte("h"), rule)
		return err
	},
	"revoke key": func(ctx context.Context, db *Database, c tenancy.Caller, rule access.Rule) error {
		return NewKeyStore(db).Revoke(ctx, c, "target-key", rule)
	},
}

// seedPolicyState creates tenant-x with an "admin" caller holding perms and a
// "target" principle with one key, "target-key".
func seedPolicyState(t *testing.T, db *Database, perms ...string) {
	t.Helper()
	ctx := context.Background()
	seedTenant(t, db, "tenant-x")
	seedPrinciple(t, db, "tenant-x", "admin")
	seedPrinciple(t, db, "tenant-x", "target")
	for _, p := range perms {
		if err := db.Queries.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: "tenant-x", Subject: "admin", Permission: p}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewKeyStore(db).Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, "target-key", "target", []byte("h"), allowAll); err != nil {
		t.Fatal(err)
	}
}

func TestWritesReadCallerPermissionsUnderTheWriteLock(t *testing.T) {
	for name, write := range policyWrites {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := newTestDB(t)
			callerPerms := []string{access.KeysWrite, access.PrinciplesWrite}
			seedPolicyState(t, db, callerPerms...)

			var seen []string
			demoted := make(chan error, 1)
			rule := func(caller, _ []string) error {
				seen = caller
				go func() {
					_, err := db.Db.ExecContext(ctx, `DELETE FROM principle_permission WHERE tenant_id = 'tenant-x' AND subject = 'admin'`)
					demoted <- err
				}()
				select {
				case err := <-demoted:
					t.Errorf("caller was demoted while the rule ran (err %v): check and write are not atomic", err)
				case <-time.After(200 * time.Millisecond):
				}
				return nil
			}

			if err := write(ctx, db, tenancy.Caller{TenantID: "tenant-x", Subject: "admin"}, rule); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(seen, callerPerms) {
				t.Fatalf("rule saw caller permissions %v, want %v", seen, callerPerms)
			}
			select {
			case err := <-demoted:
				if err != nil {
					t.Fatalf("demotion after the write: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("demotion never completed after the write committed")
			}
		})
	}
}

// A caller's permissions must be read inside the write's transaction, not
// before it starts. Here a demotion of the caller holds the write lock when
// each write is called and commits while the write waits for the lock. Reading
// the caller's permissions before taking the lock would still see the old
// ones (readers are not blocked); reading them inside the transaction sees the
// demotion.
func TestWritesSeeACallerDemotionThatCommitsWhileTheyWait(t *testing.T) {
	for name, write := range policyWrites {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := newTestDB(t)
			seedPolicyState(t, db, access.KeysWrite, access.PrinciplesWrite)

			demotion, err := db.Db.BeginTx(ctx, nil) // immediate: takes the write lock now
			if err != nil {
				t.Fatal(err)
			}
			if _, err := demotion.ExecContext(ctx, `DELETE FROM principle_permission WHERE tenant_id = 'tenant-x' AND subject = 'admin'`); err != nil {
				t.Fatal(err)
			}

			var seen []string
			done := make(chan error, 1)
			go func() {
				done <- write(ctx, db, tenancy.Caller{TenantID: "tenant-x", Subject: "admin"}, func(caller, _ []string) error {
					seen = caller
					return access.Holds(access.KeysWrite)(caller, nil)
				})
			}()
			time.Sleep(200 * time.Millisecond) // let the write start and wait for the lock
			if err := demotion.Commit(); err != nil {
				t.Fatal(err)
			}

			select {
			case err := <-done:
				if !errors.Is(err, access.ErrForbidden) {
					t.Fatalf("write by a just-demoted caller: err = %v, want ErrForbidden (rule saw %v)", err, seen)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("write never completed")
			}
			if len(seen) != 0 {
				t.Fatalf("rule saw caller permissions %v from before the demotion", seen)
			}
		})
	}
}

// The same for the target: a promotion of the target that commits while the
// write waits for the lock must be what the rule sees. (Create principle has
// no existing target and is not included.)
func TestWritesSeeATargetPromotionThatCommitsWhileTheyWait(t *testing.T) {
	for name, write := range policyWrites {
		if name == "create principle" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := newTestDB(t)
			seedPolicyState(t, db, access.KeysWrite, access.PrinciplesWrite)

			promotion, err := db.Db.BeginTx(ctx, nil) // immediate: takes the write lock now
			if err != nil {
				t.Fatal(err)
			}
			if _, err := promotion.ExecContext(ctx, `INSERT INTO principle_permission(tenant_id, subject, permission) VALUES ('tenant-x', 'target', ?)`, access.PermissionsWrite); err != nil {
				t.Fatal(err)
			}

			var seen []string
			done := make(chan error, 1)
			go func() {
				done <- write(ctx, db, tenancy.Caller{TenantID: "tenant-x", Subject: "admin"}, func(caller, target []string) error {
					seen = target
					return access.Manage(caller, target)
				})
			}()
			time.Sleep(200 * time.Millisecond) // let the write start and wait for the lock
			if err := promotion.Commit(); err != nil {
				t.Fatal(err)
			}

			select {
			case err := <-done:
				if !errors.Is(err, access.ErrForbidden) {
					t.Fatalf("write on a just-promoted target: err = %v, want ErrForbidden (rule saw %v)", err, seen)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("write never completed")
			}
		})
	}
}
