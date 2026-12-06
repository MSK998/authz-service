package server_test

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/MSK998/authz-service/internal/store"
)

// jsonBody builds a request body, escaping hostile strings properly.
func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// must performs a call and requires the given status.
func (a *app) must(want int, key, method, path, body string) string {
	a.t.Helper()
	code, out := a.call(key, method, path, body)
	if code != want {
		a.t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

func (a *app) mintKey(adminKey, subject string) (id, key string) {
	a.t.Helper()
	out := a.must(201, adminKey, "POST", "/keys", jsonBody(a.t, map[string]string{"subject": subject}))
	var r struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		a.t.Fatal(err)
	}
	return r.ID, r.Key
}

// snapshot dumps everything a tenant owns, in a stable order, straight from the database.
func snapshot(t *testing.T, db *store.Database, tenant string) string {
	t.Helper()
	var lines []string
	collect := func(prefix, query string, cols int) {
		rows, err := db.Db.Query(query, tenant)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			vals := make([]any, cols)
			ptrs := make([]any, cols)
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, prefix+fmt.Sprint(vals...))
		}
	}
	collect("principle ", `SELECT subject, created_at FROM principle WHERE tenant_id = ?`, 2)
	collect("permission ", `SELECT name, created_at FROM permission WHERE tenant_id = ?`, 2)
	collect("grant ", `SELECT subject, permission FROM principle_permission WHERE tenant_id = ?`, 2)
	collect("key ", `SELECT id, subject, hex(secret_hash), revoked_at FROM api_key WHERE tenant_id = ?`, 4)
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// assertInvariants checks properties that must hold whatever the API did.
func assertInvariants(t *testing.T, db *store.Database) {
	t.Helper()
	rows, err := db.Db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Error("foreign_key_check reported a violation")
	}
	rows.Close()

	var n int
	db.Db.QueryRow(`SELECT COUNT(*) FROM permission WHERE name LIKE 'platform:%' AND tenant_id != 'root'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d platform:* permission rows exist outside the root tenant", n)
	}
	// Every key, grant and permission must belong to a principle/tenant that exists.
	db.Db.QueryRow(`SELECT COUNT(*) FROM api_key k LEFT JOIN principle p ON p.tenant_id=k.tenant_id AND p.subject=k.subject WHERE p.subject IS NULL`).Scan(&n)
	if n != 0 {
		t.Errorf("%d api_key rows point at a missing principle", n)
	}
}

// Two tenants whose data collides on every name: same subjects, same
// permission names, same key subjects. Tenant B then attacks A's names through
// every endpoint that takes an identifier, and A's data must not change.
func TestCrossTenantBatteryWithOverlappingNames(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	A := a.createTenant(root, "A")
	B := a.createTenant(root, "B")

	seed := func(admin string, alicePerm string, extra ...string) {
		a.must(201, admin, "POST", "/permissions", `{"name":"statements:read"}`)
		a.must(201, admin, "POST", "/permissions", `{"name":"statements:write"}`)
		a.must(201, admin, "POST", "/principles", jsonBody(t, map[string]any{"subject": "alice", "permissions": []string{alicePerm}}))
		a.must(201, admin, "POST", "/principles", `{"subject":"billing","permissions":["authz:check"]}`)
		for _, e := range extra {
			a.must(201, admin, "POST", "/principles", jsonBody(t, map[string]any{"subject": e}))
		}
	}
	seed(A.Admin.Key, "statements:read", "secretA")                           // secretA exists only in A
	a.must(201, A.Admin.Key, "POST", "/permissions", `{"name":"onlyA:perm"}`) // exists only in A
	seed(B.Admin.Key, "statements:write")                                     // B's alice is a different person
	aKeyID, aKey := a.mintKey(A.Admin.Key, "billing")
	_, bKey := a.mintKey(B.Admin.Key, "billing")

	// Sanity: each billing service sees only its own tenant's alice.
	chk := func(key, subj, perm string) string {
		return a.must(200, key, "POST", "/check", jsonBody(t, map[string]string{"subject": subj, "permission": perm}))
	}
	if !strings.Contains(chk(aKey, "alice", "statements:read"), "true") || !strings.Contains(chk(aKey, "alice", "statements:write"), "false") {
		t.Fatal("A's alice has the wrong grants")
	}
	if !strings.Contains(chk(bKey, "alice", "statements:write"), "true") || !strings.Contains(chk(bKey, "alice", "statements:read"), "false") {
		t.Fatal("B's alice has the wrong grants")
	}

	before := snapshot(t, a.db, A.Tenant.ID)

	// --- B attacks A, using A's identifiers. None of these may touch A. ---

	// Checks: A-only subject is invisible to B; A's grants don't transfer to B's alice.
	if !strings.Contains(chk(bKey, "secretA", "statements:read"), "false") {
		t.Error("B can see A-only subject secretA")
	}
	if !strings.Contains(chk(bKey, "alice", "statements:read"), "false") {
		t.Error("B's alice picked up A's alice's grant")
	}

	// Reads.
	a.must(404, B.Admin.Key, "GET", "/principles/secretA", "")
	if out := a.must(200, B.Admin.Key, "GET", "/principles", ""); strings.Contains(out, "secretA") {
		t.Error("B's principle list leaks A's secretA")
	}
	if out := a.must(200, B.Admin.Key, "GET", "/permissions", ""); strings.Contains(out, "onlyA:perm") {
		t.Error("B's permission list leaks onlyA:perm")
	}
	if out := a.must(200, B.Admin.Key, "GET", "/principles/alice", ""); !strings.Contains(out, "statements:write") || strings.Contains(out, "statements:read") {
		t.Errorf("B's GET alice = %s, want B's own grants only", out)
	}

	// Creating names that exist only in A must succeed for B: a 409 would reveal A's data.
	a.must(201, B.Admin.Key, "POST", "/principles", `{"subject":"secretA"}`)
	a.must(201, B.Admin.Key, "POST", "/permissions", `{"name":"onlyA:perm"}`)
	// Creating a name B already has conflicts, as it should.
	a.must(409, B.Admin.Key, "POST", "/principles", `{"subject":"alice"}`)
	a.must(409, B.Admin.Key, "POST", "/permissions", `{"name":"statements:read"}`)

	// Keys: A's key ID is just "not found" to B; B minting for an A-only subject is 404.
	a.must(404, B.Admin.Key, "DELETE", "/keys/"+aKeyID, "")
	a.must(404, B.Admin.Key, "POST", "/keys", `{"subject":"nonexistent-everywhere"}`)
	if !strings.Contains(chk(aKey, "alice", "statements:read"), "true") {
		t.Error("A's key stopped working after B tried to revoke it")
	}

	// Writes to names A also has: only B's rows change.
	a.must(200, B.Admin.Key, "PUT", "/principles/alice", `{"permissions":["statements:read"]}`)
	a.must(204, B.Admin.Key, "DELETE", "/permissions/statements:write", "") // B's own, cascades B's grants only
	a.must(204, B.Admin.Key, "DELETE", "/permissions/onlyA:perm", "")
	a.must(204, B.Admin.Key, "DELETE", "/principles/secretA", "") // B's own secretA
	a.must(204, B.Admin.Key, "DELETE", "/principles/billing", "") // B's billing + B's key
	a.must(401, bKey, "POST", "/check", `{"subject":"alice","permission":"statements:read"}`)

	// --- A must be byte-for-byte unchanged, and still fully functional. ---
	if after := snapshot(t, a.db, A.Tenant.ID); after != before {
		t.Fatalf("tenant A changed while B was operating:\n--- before ---\n%s\n--- after ---\n%s", before, after)
	}
	if !strings.Contains(chk(aKey, "alice", "statements:read"), "true") {
		t.Error("A's alice lost her grant")
	}
	a.must(200, A.Admin.Key, "GET", "/principles/secretA", "")
	assertInvariants(t, a.db)
}

// The tenant comes from the key and nothing else.
func TestTenantCannotBeNamedByTheCaller(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	A := a.createTenant(root, "A")
	B := a.createTenant(root, "B")
	before := snapshot(t, a.db, A.Tenant.ID)

	body := jsonBody(t, map[string]any{
		"subject": "intruder", "permissions": []string{},
		"tenant_id": A.Tenant.ID, "tenant": A.Tenant.ID, "TenantID": A.Tenant.ID,
	})
	req := func(method, path, body string, hdr map[string]string) int {
		r, _ := httpNewRequest(a, method, path, body, B.Admin.Key, hdr)
		return r
	}
	for _, path := range []string{"/principles", "/principles?tenant_id=" + A.Tenant.ID, "/principles?tenant=" + A.Tenant.ID} {
		if c := req("POST", path, body, map[string]string{
			"X-Tenant-ID": A.Tenant.ID, "X-Tenant": A.Tenant.ID, "Tenant-ID": A.Tenant.ID,
		}); c != 201 && c != 409 {
			t.Fatalf("POST %s = %d", path, c)
		}
	}
	if after := snapshot(t, a.db, A.Tenant.ID); after != before {
		t.Fatal("tenant A changed when B named it in the body, query and headers")
	}
	a.must(200, B.Admin.Key, "GET", "/principles/intruder", "")
	a.must(404, A.Admin.Key, "GET", "/principles/intruder", "")

	// POST /tenants ignores a caller-supplied id, so the root tenant cannot be overwritten.
	a.must(201, root, "POST", "/tenants", `{"name":"evil","id":"root","tenant_id":"root"}`)
	a.must(200, root, "GET", "/principles/root-admin", "")
	assertInvariants(t, a.db)
}

// Hostile identifiers are plain data: no injection, wildcards, or case folding.
func TestHostileIdentifiersAreInert(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	A := a.createTenant(root, "A")
	B := a.createTenant(root, "B")
	a.must(201, A.Admin.Key, "POST", "/permissions", `{"name":"statements:read"}`)
	a.must(201, A.Admin.Key, "POST", "/principles", `{"subject":"alice","permissions":["statements:read"]}`)
	a.must(201, B.Admin.Key, "POST", "/permissions", `{"name":"statements:read"}`)
	a.must(201, B.Admin.Key, "POST", "/principles", `{"subject":"bob","permissions":["statements:read"]}`)
	before := snapshot(t, a.db, A.Tenant.ID)

	hostile := []string{
		"' OR '1'='1", "alice' --", "alice'; DROP TABLE principle; --", `"; DROP TABLE tenant; --`,
		"%", "al%", "a_ice", "alice%", "ALICE", "Alice", " alice", "alice ", "alice\x00", "../alice", "alice/../bob", "*", "",
	}
	for _, s := range hostile {
		for _, key := range []string{A.Admin.Key, B.Admin.Key} {
			code, out := a.call(key, "POST", "/check", jsonBody(t, map[string]string{"subject": s, "permission": "statements:read"}))
			if s == "" {
				if code != 400 {
					t.Errorf("empty subject = %d, want 400", code)
				}
				continue
			}
			if code != 200 || !strings.Contains(out, `"allowed":false`) {
				t.Errorf("check subject %q = %d %s, want denied", s, code, out)
			}
		}
		// Hostile permission names are likewise just non-matching strings.
		code, out := a.call(A.Admin.Key, "POST", "/check", jsonBody(t, map[string]string{"subject": "alice", "permission": s}))
		if s != "" && (code != 200 || !strings.Contains(out, `"allowed":false`)) {
			t.Errorf("check permission %q = %d %s, want denied", s, code, out)
		}
		// Hostile names in the path.
		if c, _ := a.call(A.Admin.Key, "GET", "/principles/"+urlEscape(s), ""); c == 200 && s != "alice" {
			t.Errorf("GET /principles/%q = 200, want not found", s)
		}
	}
	if after := snapshot(t, a.db, A.Tenant.ID); after != before {
		t.Fatal("hostile strings changed tenant A")
	}
	// The schema is intact and the legitimate answer is still right.
	if out := a.must(200, A.Admin.Key, "POST", "/check", `{"subject":"alice","permission":"statements:read"}`); !strings.Contains(out, "true") {
		t.Fatal("legitimate check broke after hostile input")
	}
	assertInvariants(t, a.db)
}

// A key dies with its principle and must not come back if the name is reused.
func TestDeletedPrinciplesKeysDoNotResurrect(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	A := a.createTenant(root, "A")
	a.must(201, A.Admin.Key, "POST", "/principles", `{"subject":"temp"}`)
	_, key := a.mintKey(A.Admin.Key, "temp")
	a.must(403, key, "GET", "/principles", "") // 403, not 401: it authenticates but holds nothing

	a.must(204, A.Admin.Key, "DELETE", "/principles/temp", "")
	a.must(401, key, "GET", "/principles", "")
	a.must(201, A.Admin.Key, "POST", "/principles", `{"subject":"temp","permissions":["authz:principles:read"]}`)
	a.must(401, key, "GET", "/principles", "") // old key must not inherit the new principle's powers
	assertInvariants(t, a.db)
}

// Concurrent writers never produce a 5xx or a duplicate.
func TestConcurrentCreatesAreClean(t *testing.T) {
	a := newApp(t)
	root := a.rootKey()
	A := a.createTenant(root, "A")

	const n = 12
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = a.call(A.Admin.Key, "POST", "/principles", `{"subject":"racer"}`)
		}(i)
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		switch c {
		case 201:
			created++
		case 409:
		default:
			t.Errorf("concurrent create returned %d, want 201 or 409", c)
		}
	}
	if created != 1 {
		t.Errorf("%d concurrent creates succeeded, want exactly 1", created)
	}
	assertInvariants(t, a.db)
}

var routeRe = regexp.MustCompile(`^  (/\S*):\s*$`)
var methodRe = regexp.MustCompile(`^    (get|post|put|delete|patch):\s*$`)
var statusRe = regexp.MustCompile(`x-implementation-status:\s*(\w+)`)

// Every operation in openapi.yaml must exist and demand a permission. A caller
// with a valid key but no permissions must get 403 everywhere: a 404 means the
// spec and the code have drifted, a 200 means a route was left unguarded.
func TestEveryDocumentedRouteExistsAndIsGuarded(t *testing.T) {
	spec, err := os.ReadFile("../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type op struct{ method, path, status string }
	var ops []op
	var path string
	for _, line := range strings.Split(string(spec), "\n") {
		if m := routeRe.FindStringSubmatch(line); m != nil {
			path = m[1]
		} else if m := methodRe.FindStringSubmatch(line); m != nil && path != "" {
			ops = append(ops, op{strings.ToUpper(m[1]), path, ""})
		} else if m := statusRe.FindStringSubmatch(line); m != nil && len(ops) > 0 {
			ops[len(ops)-1].status = m[1]
		}
	}
	t.Logf("openapi.yaml: %d operations parsed", len(ops))
	if len(ops) < 12 {
		t.Fatalf("parsed only %d operations from openapi.yaml; the parser is broken", len(ops))
	}

	a := newApp(t)
	root := a.rootKey()
	A := a.createTenant(root, "A")
	a.must(201, A.Admin.Key, "POST", "/principles", `{"subject":"nobody"}`)
	_, nobody := a.mintKey(A.Admin.Key, "nobody")

	param := regexp.MustCompile(`\{[^}]+\}`)
	for _, o := range ops {
		if o.status == "planned" {
			continue
		}
		p := param.ReplaceAllString(o.path, "x")
		if c, _ := a.call(nobody, o.method, p, `{}`); c != 403 {
			t.Errorf("%s %s with a permissionless key = %d, want 403 (404: not implemented; 2xx/4xx other: unguarded)", o.method, o.path, c)
		}
		if c, _ := a.call("", o.method, p, `{}`); c != 401 {
			t.Errorf("%s %s without a key = %d, want 401", o.method, o.path, c)
		}
	}
	// Unknown routes reveal nothing without a key.
	if c, _ := a.call("", "GET", "/no/such/route", ""); c != 401 {
		t.Errorf("unknown route without key = %d, want 401", c)
	}
	if c, _ := a.call(A.Admin.Key, "GET", "/no/such/route", ""); c != 404 {
		t.Errorf("unknown route with key = %d, want 404", c)
	}
}
