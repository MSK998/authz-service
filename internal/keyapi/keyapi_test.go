package keyapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/auth"
	"github.com/MSK998/authz-service/internal/keyapi"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/tenancy"
	"github.com/MSK998/authz-service/internal/testutil"
)

type env struct {
	t  *testing.T
	db *store.Database
	ks *store.KeyStore
	h  http.Handler
}

func setup(t *testing.T) *env {
	db := testutil.DB(t)
	ps := store.NewPrincipleStore(db)
	ks := store.NewKeyStore(db)
	mux := http.NewServeMux()
	(&keyapi.Handler{Service: &keyapi.Service{Keys: ks}, Access: access.New(ps)}).Routes(mux)
	testutil.Tenant(t, db, "x", false)
	testutil.Tenant(t, db, "y", false)
	return &env{t, db, ks, mux}
}

func (e *env) do(tenant, who, method, path, body string) *httptest.ResponseRecorder {
	return testutil.Do(e.h, tenant, who, method, path, body)
}

func (e *env) mint(tenant, who, subject string) string {
	rec := e.do(tenant, who, "POST", "/keys", `{"subject":"`+subject+`"}`)
	if rec.Code != 201 {
		e.t.Fatalf("mint for %s = %d %s", subject, rec.Code, rec.Body)
	}
	var out struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	return out.ID
}

func (e *env) keyCount(tenant, subject string) int {
	l, err := e.ks.ListBySubject(context.Background(), tenant, subject)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(l)
}

func TestMintedKeyAuthenticatesAsItsPrinciple(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "admin", access.KeysWrite)
	testutil.Principle(t, e.db, "x", "billing")

	rec := e.do("x", "admin", "POST", "/keys", `{"subject":"billing"}`)
	if rec.Code != 201 {
		t.Fatalf("mint = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
		Key     string `json:"key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Key == "" || out.Subject != "billing" {
		t.Fatalf("response = %s, err %v", rec.Body, err)
	}

	// The returned key works through the real auth middleware, as x/billing.
	var got tenancy.Caller
	protected := auth.Middleware(e.ks)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = tenancy.CallerFromContext(r.Context())
	}))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set(auth.Header, out.Key)
	r := httptest.NewRecorder()
	protected.ServeHTTP(r, req)
	if r.Code != 200 || got.TenantID != "x" || got.Subject != "billing" {
		t.Fatalf("auth with minted key: code %d caller %+v", r.Code, got)
	}

	// Only the hash is stored; the secret is not.
	rec2, _ := e.ks.GetForAuth(context.Background(), out.ID)
	if strings.Contains(out.Key, string(rec2.SecretHash)) || len(rec2.SecretHash) != 32 {
		t.Fatal("stored secret should be a 32-byte hash")
	}
}

func TestMintRules(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "nobody")
	testutil.Principle(t, e.db, "x", "keyadmin", access.KeysWrite)
	testutil.Principle(t, e.db, "x", "senior", access.KeysWrite, access.PermissionsWrite)
	testutil.Principle(t, e.db, "x", "plain")
	testutil.Principle(t, e.db, "y", "other")

	if c := e.do("x", "nobody", "POST", "/keys", `{"subject":"plain"}`).Code; c != 403 {
		t.Errorf("mint without authz:keys:write = %d, want 403", c)
	}
	if c := e.do("x", "keyadmin", "POST", "/keys", `{"subject":"plain"}`).Code; c != 201 {
		t.Errorf("mint for plain principle = %d, want 201", c)
	}
	if c := e.do("x", "keyadmin", "POST", "/keys", `{"subject":"keyadmin"}`).Code; c != 201 {
		t.Errorf("mint for self = %d, want 201", c)
	}
	// Takeover attempt: key for a principle holding reserved perms the caller lacks.
	if c := e.do("x", "keyadmin", "POST", "/keys", `{"subject":"senior"}`).Code; c != 403 {
		t.Errorf("mint for senior = %d, want 403", c)
	}
	if n := e.keyCount("x", "senior"); n != 0 {
		t.Fatalf("a key was minted for senior despite 403 (%d)", n)
	}
	// Missing principle, and a principle that exists only in another tenant.
	if c := e.do("x", "keyadmin", "POST", "/keys", `{"subject":"ghost"}`).Code; c != 404 {
		t.Errorf("mint for ghost = %d, want 404", c)
	}
	if c := e.do("x", "keyadmin", "POST", "/keys", `{"subject":"other"}`).Code; c != 404 {
		t.Errorf("mint for other tenant's principle = %d, want 404", c)
	}
	for _, body := range []string{`{}`, `{"subject":""}`, `nope`} {
		if c := e.do("x", "keyadmin", "POST", "/keys", body).Code; c != 400 {
			t.Errorf("mint %s = %d, want 400", body, c)
		}
	}
}

func TestRevokeRules(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "nobody")
	testutil.Principle(t, e.db, "x", "keyadmin", access.KeysWrite)
	testutil.Principle(t, e.db, "x", "senior", access.KeysWrite, access.PermissionsWrite)
	testutil.Principle(t, e.db, "x", "plain")
	testutil.Principle(t, e.db, "y", "keyadmin", access.KeysWrite)
	testutil.Principle(t, e.db, "y", "plain")

	plainKey := e.mint("x", "keyadmin", "plain")
	seniorKey := e.mint("x", "senior", "senior")
	yKey := e.mint("y", "keyadmin", "plain")

	if c := e.do("x", "nobody", "DELETE", "/keys/"+plainKey, "").Code; c != 403 {
		t.Errorf("revoke without permission = %d, want 403", c)
	}
	// Cannot revoke a more privileged principle's key.
	if c := e.do("x", "keyadmin", "DELETE", "/keys/"+seniorKey, "").Code; c != 403 {
		t.Errorf("revoke senior's key = %d, want 403", c)
	}
	if r, _ := e.ks.GetForAuth(context.Background(), seniorKey); r.Revoked {
		t.Fatal("senior's key was revoked despite 403")
	}
	// Another tenant's key looks like it does not exist.
	if c := e.do("x", "keyadmin", "DELETE", "/keys/"+yKey, "").Code; c != 404 {
		t.Errorf("revoke other tenant's key = %d, want 404", c)
	}
	if r, _ := e.ks.GetForAuth(context.Background(), yKey); r.Revoked {
		t.Fatal("y's key was revoked by tenant x")
	}
	if c := e.do("x", "keyadmin", "DELETE", "/keys/nope", "").Code; c != 404 {
		t.Errorf("revoke unknown = %d, want 404", c)
	}
	// Valid revoke, then repeating it is a 404.
	if c := e.do("x", "keyadmin", "DELETE", "/keys/"+plainKey, "").Code; c != 204 {
		t.Errorf("revoke plain's key = %d, want 204", c)
	}
	if r, _ := e.ks.GetForAuth(context.Background(), plainKey); !r.Revoked {
		t.Error("key should be revoked")
	}
	if c := e.do("x", "keyadmin", "DELETE", "/keys/"+plainKey, "").Code; c != 404 {
		t.Errorf("double revoke = %d, want 404", c)
	}
}

// Another tenant's key must look exactly like a missing one (404), even when a
// same-named principle in the caller's own tenant is more privileged than the
// caller. A 403 there would confirm that the key ID exists somewhere else.
func TestRevokeOfOtherTenantsKeyIsIndistinguishableFromMissing(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "keyadmin", access.KeysWrite)
	testutil.Principle(t, e.db, "x", "senior", access.KeysWrite, access.PermissionsWrite) // privileged in x
	testutil.Principle(t, e.db, "y", "keyadmin", access.KeysWrite)
	testutil.Principle(t, e.db, "y", "senior") // same name, unprivileged in y
	yKey := e.mint("y", "keyadmin", "senior")

	got := e.do("x", "keyadmin", "DELETE", "/keys/"+yKey, "")
	missing := e.do("x", "keyadmin", "DELETE", "/keys/does-not-exist", "")
	if got.Code != 404 || got.Body.String() != missing.Body.String() {
		t.Fatalf("other tenant's key = %d %s; missing key = %d %s; want identical 404s",
			got.Code, got.Body, missing.Code, missing.Body)
	}
	if r, _ := e.ks.GetForAuth(context.Background(), yKey); r.Revoked {
		t.Fatal("y's key was revoked by tenant x")
	}
}

// The service enforces authz:keys:write itself, inside the write's
// transaction, so a caller who lost it after the route check (or code that
// calls the service without the route middleware) is still refused.
func TestServiceRequiresKeysWriteWithoutTheRouteCheck(t *testing.T) {
	e := setup(t)
	testutil.Principle(t, e.db, "x", "nobody")
	testutil.Principle(t, e.db, "x", "plain")
	testutil.Principle(t, e.db, "x", "keyadmin", access.KeysWrite)
	id := e.mint("x", "keyadmin", "plain")
	svc := &keyapi.Service{Keys: e.ks}
	nobody := tenancy.Caller{TenantID: "x", Subject: "nobody"}

	if _, err := svc.Create(context.Background(), nobody, "plain"); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("create without authz:keys:write: err = %v, want ErrForbidden", err)
	}
	if n := e.keyCount("x", "plain"); n != 1 {
		t.Errorf("plain has %d keys, want 1", n)
	}
	if err := svc.Revoke(context.Background(), nobody, id); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("revoke without authz:keys:write: err = %v, want ErrForbidden", err)
	}
	if r, _ := e.ks.GetForAuth(context.Background(), id); r.Revoked {
		t.Error("key revoked by a caller without authz:keys:write")
	}
}
