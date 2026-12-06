package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/MSK998/authz-service/internal/bootstrap"
	"github.com/MSK998/authz-service/internal/server"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/tenancy"
	"github.com/MSK998/authz-service/internal/testutil"
)

type app struct {
	t   *testing.T
	db  *store.Database
	srv *httptest.Server
}

func newApp(t *testing.T) *app {
	db := testutil.DB(t)
	srv := httptest.NewServer(server.Handler(db))
	t.Cleanup(srv.Close)
	return &app{t, db, srv}
}

// call makes a real HTTP request with the given API key.
func (a *app) call(key, method, path, body string) (int, string) {
	a.t.Helper()
	req, _ := http.NewRequest(method, a.srv.URL+path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (a *app) rootKey() string {
	k, err := bootstrap.CreateRoot(context.Background(), a.db)
	if err != nil {
		a.t.Fatal(err)
	}
	return k
}

type tenantResp struct {
	Tenant struct{ ID, Name string }
	Admin  struct{ Subject, Key string }
}

func (a *app) createTenant(rootKey, name string) tenantResp {
	a.t.Helper()
	code, body := a.call(rootKey, "POST", "/tenants", `{"name":"`+name+`"}`)
	if code != 201 {
		a.t.Fatalf("create tenant %s = %d %s", name, code, body)
	}
	var out struct {
		Tenant struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"tenant"`
		Admin struct {
			Subject string `json:"subject"`
			Key     string `json:"key"`
		} `json:"admin"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		a.t.Fatal(err)
	}
	return tenantResp{Tenant: struct{ ID, Name string }{out.Tenant.ID, out.Tenant.Name}, Admin: struct{ Subject, Key string }{out.Admin.Subject, out.Admin.Key}}
}

func TestNothingWorksWithoutAKey(t *testing.T) {
	a := newApp(t)
	for _, tc := range [][2]string{
		{"GET", "/principles"}, {"POST", "/principles"}, {"GET", "/permissions"},
		{"POST", "/keys"}, {"POST", "/check"}, {"POST", "/tenants"},
	} {
		if c, _ := a.call("", tc[0], tc[1], `{}`); c != 401 {
			t.Errorf("%s %s without key = %d, want 401", tc[0], tc[1], c)
		}
		if c, _ := a.call("az_bogus_key", tc[0], tc[1], `{}`); c != 401 {
			t.Errorf("%s %s with bogus key = %d, want 401", tc[0], tc[1], c)
		}
	}
}

func TestBootstrapThenOnboardTenantsAndIsolation(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()

	// The root key can call the platform API.
	acme := a.createTenant(root, "Acme")
	globex := a.createTenant(root, "Globex")
	if acme.Tenant.ID == globex.Tenant.ID || acme.Admin.Subject != "admin" {
		t.Fatalf("unexpected tenants: %+v %+v", acme, globex)
	}

	// Acme's admin sets up its own world: a permission, a billing service, a key, a user grant.
	if c, b := a.call(acme.Admin.Key, "POST", "/permissions", `{"name":"statements:read"}`); c != 201 {
		t.Fatalf("define permission = %d %s", c, b)
	}
	if c, b := a.call(acme.Admin.Key, "POST", "/principles", `{"subject":"billing","permissions":["authz:check"]}`); c != 201 {
		t.Fatalf("create billing = %d %s", c, b)
	}
	if c, b := a.call(acme.Admin.Key, "POST", "/principles", `{"subject":"alice","permissions":["statements:read"]}`); c != 201 {
		t.Fatalf("create alice = %d %s", c, b)
	}
	c, b := a.call(acme.Admin.Key, "POST", "/keys", `{"subject":"billing"}`)
	if c != 201 {
		t.Fatalf("mint billing key = %d %s", c, b)
	}
	var k struct {
		Key string `json:"key"`
	}
	json.Unmarshal([]byte(b), &k)

	// The billing service (service-to-service) asks the headline question.
	if c, b := a.call(k.Key, "POST", "/check", `{"subject":"alice","permission":"statements:read"}`); c != 200 || !strings.Contains(b, `"allowed":true`) {
		t.Fatalf("check = %d %s, want allowed", c, b)
	}
	if c, b := a.call(k.Key, "POST", "/check", `{"subject":"alice","permission":"statements:write"}`); c != 200 || !strings.Contains(b, `"allowed":false`) {
		t.Fatalf("check = %d %s, want denied", c, b)
	}
	// ...but billing is only a checker: it cannot manage anything.
	if c, _ := a.call(k.Key, "GET", "/principles", ""); c != 403 {
		t.Errorf("billing listing principles = %d, want 403", c)
	}

	// Globex sees none of it.
	if c, b := a.call(globex.Admin.Key, "GET", "/principles/alice", ""); c != 404 {
		t.Errorf("globex GET acme's alice = %d %s, want 404", c, b)
	}
	if c, b := a.call(globex.Admin.Key, "GET", "/principles", ""); c != 200 || strings.Contains(b, "alice") || strings.Contains(b, "billing") {
		t.Errorf("globex list = %d %s, must not include acme principles", c, b)
	}
	if c, b := a.call(globex.Admin.Key, "GET", "/permissions", ""); c != 200 || strings.Contains(b, "statements:read") {
		t.Errorf("globex permissions = %d %s, must not include acme's", c, b)
	}
	// Globex's admin has no check-able alice, even though it holds authz:check itself.
	if c, b := a.call(globex.Admin.Key, "POST", "/check", `{"subject":"alice","permission":"statements:read"}`); c != 200 || !strings.Contains(b, `"allowed":false`) {
		t.Errorf("globex check of acme's alice = %d %s, want denied", c, b)
	}
}

func TestOnlyRootCanCreateTenants(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	acme := a.createTenant(root, "Acme")

	// A customer admin holds every authz:* permission but no platform:*.
	if c, _ := a.call(acme.Admin.Key, "POST", "/tenants", `{"name":"Sneaky"}`); c != 403 {
		t.Errorf("customer admin creating a tenant = %d, want 403", c)
	}
	// It cannot define or be granted platform:* either.
	if c, _ := a.call(acme.Admin.Key, "POST", "/permissions", `{"name":"platform:tenants:write"}`); c != 403 {
		t.Errorf("defining platform:* = %d, want 403", c)
	}
	if c, _ := a.call(acme.Admin.Key, "POST", "/principles", `{"subject":"p","permissions":["platform:tenants:write"]}`); c != 403 {
		t.Errorf("granting platform:* = %d, want 403", c)
	}
	// A root principle without platform:tenants:write cannot either.
	if c, b := a.call(root, "POST", "/principles", `{"subject":"ops","permissions":["authz:keys:write"]}`); c != 201 {
		t.Fatalf("create ops = %d %s", c, b)
	}
	c, b := a.call(root, "POST", "/keys", `{"subject":"ops"}`)
	var k struct {
		Key string `json:"key"`
	}
	json.Unmarshal([]byte(b), &k)
	if c != 201 {
		t.Fatalf("mint ops key = %d %s", c, b)
	}
	if c, _ := a.call(k.Key, "POST", "/tenants", `{"name":"X"}`); c != 403 {
		t.Errorf("root principle lacking platform perm = %d, want 403", c)
	}
	// Validation.
	for _, body := range []string{`{}`, `{"name":"   "}`, `nope`, `{"name":"` + strings.Repeat("a", 129) + `"}`} {
		if c, _ := a.call(root, "POST", "/tenants", body); c != 400 {
			t.Errorf("create tenant %s = %d, want 400", body, c)
		}
	}
	// Custom first admin subject.
	if c, b := a.call(root, "POST", "/tenants", `{"name":"Initech","admin_subject":"owner@initech"}`); c != 201 || !strings.Contains(b, `"owner@initech"`) {
		t.Errorf("custom admin = %d %s", c, b)
	}
}

func TestBootstrapIsSafeToRerunAndRecoverable(t *testing.T) {
	a := newApp(t)
	ctx := context.Background()

	if _, err := bootstrap.NewRootKey(ctx, a.db); err != bootstrap.ErrNoRoot {
		t.Fatalf("new-key before bootstrap = %v, want ErrNoRoot", err)
	}
	first := a.rootKey()
	if _, err := bootstrap.CreateRoot(ctx, a.db); err != bootstrap.ErrRootExists {
		t.Fatalf("second bootstrap = %v, want ErrRootExists", err)
	}
	// Failed re-run must not have created anything or disturbed the first key.
	if c, _ := a.call(first, "GET", "/principles", ""); c != 200 {
		t.Fatalf("first key stopped working: %d", c)
	}

	second, err := bootstrap.NewRootKey(ctx, a.db)
	if err != nil || second == first {
		t.Fatalf("new key: %v (same=%v)", err, second == first)
	}
	if c, _ := a.call(second, "GET", "/principles", ""); c != 200 {
		t.Errorf("recovery key = %d, want 200", c)
	}
	if c, b := a.call(second, "GET", "/principles/root-admin", ""); c != 200 || !strings.Contains(b, "platform:tenants:write") {
		t.Errorf("root admin = %d %s, want platform:tenants:write held", c, b)
	}
}

func TestFailedTenantCreationLeavesNothingBehind(t *testing.T) {
	db := testutil.DB(t)
	ts := store.NewTenantStore(db)
	ctx := context.Background()

	// Duplicate key ID makes the final insert fail after tenant/principle rows were written.
	testutil.Tenant(t, db, "existing", false)
	testutil.Principle(t, db, "existing", "p")
	if _, err := store.NewKeyStore(db).Create(ctx, tenancy.Caller{TenantID: "existing"}, "dupkey", "p", []byte("h"), allowAll); err != nil {
		t.Fatal(err)
	}
	_, err := ts.CreateWithAdmin(ctx, store.NewTenant{ID: "new", Name: "New", AdminSubject: "admin", AdminKeyID: "dupkey", AdminKeyHash: []byte("h")})
	if err == nil {
		t.Fatal("expected failure on duplicate key id")
	}
	if _, err := db.Queries.GetTenant(ctx, "new"); err == nil {
		t.Fatal("tenant 'new' persisted despite the failed transaction")
	}
	var n int
	db.Db.QueryRow(`SELECT COUNT(*) FROM permission WHERE tenant_id = 'new'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d permission rows leaked from the failed transaction", n)
	}
}

// Defence in depth: even if platform:tenants:write were somehow granted inside a
// customer tenant (here by writing to the database directly), only the root
// tenant may create tenants.
func TestPlatformPermissionInACustomerTenantIsStillRefused(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	acme := a.createTenant(root, "Acme")
	ctx := context.Background()

	testutil.Define(t, a.db, acme.Tenant.ID, "platform:tenants:write")
	if _, err := a.db.Db.ExecContext(ctx,
		`INSERT INTO principle_permission(tenant_id, subject, permission) VALUES (?, 'admin', 'platform:tenants:write')`,
		acme.Tenant.ID); err != nil {
		t.Fatal(err)
	}
	if c, b := a.call(acme.Admin.Key, "POST", "/tenants", `{"name":"Sneaky"}`); c != 403 {
		t.Fatalf("customer tenant with a planted platform grant created a tenant: %d %s", c, b)
	}
}

func urlEscape(s string) string { return url.PathEscape(s) }

func httpNewRequest(a *app, method, path, body, key string, hdr map[string]string) (int, error) {
	req, _ := http.NewRequest(method, a.srv.URL+path, strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// allowAll authorizes every key write: these tests are about storage and
// authentication, not the manage rule.
func allowAll(_, _ []string) error { return nil }
