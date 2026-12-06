package check_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/check"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/tenancy"
	"github.com/MSK998/authz-service/internal/testutil"
)

type env struct {
	t  *testing.T
	db *store.Database
	ps *store.PrincipleStore
	h  http.Handler
}

func setup(t *testing.T) *env {
	db := testutil.DB(t)
	ps := store.NewPrincipleStore(db)
	mux := http.NewServeMux()
	(&check.Handler{Checker: ps, Access: access.New(ps)}).Routes(mux)
	testutil.Tenant(t, db, "x", false)
	testutil.Tenant(t, db, "y", false)
	return &env{t, db, ps, mux}
}

// allowed asks the service and fails the test on anything but a clean 200.
func (e *env) allowed(tenant, caller, subject, perm string) bool {
	e.t.Helper()
	rec := testutil.Do(e.h, tenant, caller, "POST", "/check", `{"subject":"`+subject+`","permission":"`+perm+`"}`)
	if rec.Code != 200 {
		e.t.Fatalf("check = %d %s", rec.Code, rec.Body)
	}
	switch strings.TrimSpace(rec.Body.String()) {
	case `{"allowed":true}`:
		return true
	case `{"allowed":false}`:
		return false
	}
	e.t.Fatalf("unexpected body %q", rec.Body)
	return false
}

func TestRequiresCheckPermission(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "nobody")
	testutil.Principle(t, e.db, "x", "writer", access.PrinciplesWrite, access.PrinciplesRead)
	for _, who := range []string{"nobody", "writer"} {
		if c := testutil.Do(e.h, "x", who, "POST", "/check", `{"subject":"a","permission":"p"}`).Code; c != 403 {
			t.Errorf("%s calling /check = %d, want 403", who, c)
		}
	}
}

func TestAllowedOnlyWhenGranted(t *testing.T) {
	e := setup(t)
	testutil.Define(t, e.db, "x", "statements:read")
	testutil.Define(t, e.db, "x", "statements:write")
	testutil.Principle(t, e.db, "x", "billing", access.Check)
	testutil.Principle(t, e.db, "x", "alice", "statements:read")

	if !e.allowed("x", "billing", "alice", "statements:read") {
		t.Error("alice should hold statements:read")
	}
	if e.allowed("x", "billing", "alice", "statements:write") {
		t.Error("alice must not hold statements:write (defined but not granted)")
	}
	if e.allowed("x", "billing", "alice", "never:defined") {
		t.Error("an undefined permission must deny")
	}
	if e.allowed("x", "billing", "ghost", "statements:read") {
		t.Error("an unknown subject must deny")
	}
	// Exact match only: no prefix or case folding.
	for _, p := range []string{"statements", "statements:", "Statements:read", "statements:read "} {
		if e.allowed("x", "billing", "alice", p) {
			t.Errorf("%q must not match statements:read", p)
		}
	}
	// Reserved permissions are ordinary data for the tenant's own subjects.
	if !e.allowed("x", "billing", "billing", access.Check) {
		t.Error("billing holds authz:check")
	}
}

func TestChecksNeverCrossTenants(t *testing.T) {
	e := setup(t)
	for _, tid := range []string{"x", "y"} {
		testutil.Define(t, e.db, tid, "statements:read")
		testutil.Principle(t, e.db, tid, "checker", access.Check)
	}
	// alice is granted in x only; y's alice (same name) has nothing.
	testutil.Principle(t, e.db, "x", "alice", "statements:read")
	testutil.Principle(t, e.db, "y", "alice")
	// bob exists only in x.
	testutil.Principle(t, e.db, "x", "bob", "statements:read")

	if !e.allowed("x", "checker", "alice", "statements:read") {
		t.Error("x/alice should be allowed")
	}
	if e.allowed("y", "checker", "alice", "statements:read") {
		t.Error("y/alice must not inherit x/alice's grant")
	}
	if e.allowed("y", "checker", "bob", "statements:read") {
		t.Error("y must not see x/bob at all")
	}
}

func TestDecisionsTrackChanges(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	testutil.Define(t, e.db, "x", "statements:read")
	testutil.Principle(t, e.db, "x", "checker", access.Check)
	testutil.Principle(t, e.db, "x", "alice", "statements:read")
	testutil.Principle(t, e.db, "x", "carol", "statements:read")

	if !e.allowed("x", "checker", "alice", "statements:read") {
		t.Fatal("precondition: alice allowed")
	}
	// Replacing the set revokes immediately.
	if _, err := e.ps.UpdatePermissions(ctx, tenancy.Caller{TenantID: "x"}, "alice", nil, allowAll); err != nil {
		t.Fatal(err)
	}
	if e.allowed("x", "checker", "alice", "statements:read") {
		t.Error("alice should be denied after her permissions were replaced")
	}
	// Deleting the principle revokes immediately.
	if err := e.ps.DeletePrinciple(ctx, tenancy.Caller{TenantID: "x"}, "carol", allowAll); err != nil {
		t.Fatal(err)
	}
	if e.allowed("x", "checker", "carol", "statements:read") {
		t.Error("carol should be denied after deletion")
	}
}

func TestResponseIsNotCacheableAndInputIsValidated(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "checker", access.Check)

	rec := testutil.Do(e.h, "x", "checker", "POST", "/check", `{"subject":"a","permission":"p"}`)
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Errorf("headers = %v", rec.Header())
	}
	long := strings.Repeat("a", 257)
	for name, body := range map[string]string{
		"empty":           `{}`,
		"no subject":      `{"permission":"p"}`,
		"no permission":   `{"subject":"a"}`,
		"malformed":       `nope`,
		"long subject":    `{"subject":"` + long + `","permission":"p"}`,
		"long permission": `{"subject":"a","permission":"` + long + `"}`,
		"oversized body":  `{"subject":"a","permission":"p","pad":"` + strings.Repeat("x", 20<<10) + `"}`,
	} {
		if c := testutil.Do(e.h, "x", "checker", "POST", "/check", body).Code; c != 400 {
			t.Errorf("%s = %d, want 400", name, c)
		}
	}
	// Only POST is routed.
	if c := testutil.Do(e.h, "x", "checker", "GET", "/check", "").Code; c != 405 {
		t.Errorf("GET /check = %d, want 405", c)
	}
}

type failingChecker struct{}

func (failingChecker) HasPermission(context.Context, string, string, string) (bool, error) {
	return true, errors.New("db down") // even if it claims true, an error must not allow
}

func TestStorageErrorNeverAllows(t *testing.T) {
	db := testutil.DB(t)
	testutil.Tenant(t, db, "x", false)
	testutil.Principle(t, db, "x", "checker", access.Check)
	mux := http.NewServeMux()
	(&check.Handler{Checker: failingChecker{}, Access: access.New(store.NewPrincipleStore(db))}).Routes(mux)

	rec := testutil.Do(mux, "x", "checker", "POST", "/check", `{"subject":"a","permission":"p"}`)
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "true") {
		t.Fatalf("storage error = %d %s, want 500 with no allow", rec.Code, rec.Body)
	}
}

// allowAll authorizes every write: for setting up state, not exercising policy.
func allowAll(_, _ []string) error { return nil }
