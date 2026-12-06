package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

func TestGenerateAndParseRoundTrip(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id, secret, err := ParseKey(k.Full)
	if err != nil {
		t.Fatal(err)
	}
	if id != k.ID {
		t.Fatalf("id = %q, want %q", id, k.ID)
	}
	if !SecretMatches(secret, k.SecretHash) {
		t.Fatal("generated secret does not match its hash")
	}
	if SecretMatches(secret+"x", k.SecretHash) {
		t.Fatal("altered secret matched")
	}
	k2, _ := GenerateKey()
	if k.Full == k2.Full || k.ID == k2.ID {
		t.Fatal("keys are not unique")
	}
	if strings.Contains(k.ID, "_") || strings.Contains(secret, "_") {
		t.Fatal("id/secret must not contain the separator")
	}
}

func TestParseKeyRejectsMalformed(t *testing.T) {
	for _, s := range []string{
		"", "az", "az_", "az__", "az_id_", "az__secret", "xx_id_secret",
		"az_id_secret_extra", "id_secret", strings.Repeat("a", maxKeyLen+1),
	} {
		if _, _, err := ParseKey(s); !errors.Is(err, ErrMalformedKey) {
			t.Errorf("ParseKey(%q) err = %v, want ErrMalformedKey", s, err)
		}
	}
}

type fakeRepo struct {
	rec *keys.AuthRecord
	err error
}

func (f *fakeRepo) GetForAuth(context.Context, string) (*keys.AuthRecord, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.rec == nil {
		return nil, keys.ErrNotFound
	}
	return f.rec, nil
}

func serve(repo KeyLookup, header string) (code int, called bool, caller tenancy.Caller) {
	h := Middleware(repo)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		caller, _ = tenancy.CallerFromContext(r.Context())
	}))
	req := httptest.NewRequest("GET", "/principles", nil)
	if header != "" {
		req.Header.Set(Header, header)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, called, caller
}

func TestMiddleware(t *testing.T) {
	k, _ := GenerateKey()
	good := &keys.AuthRecord{ID: k.ID, TenantID: "tenant-x", Subject: "billing", SecretHash: k.SecretHash}
	revoked := *good
	revoked.Revoked = true
	otherSecret, _ := GenerateKey()
	_, otherSec, _ := ParseKey(otherSecret.Full)

	tests := []struct {
		name     string
		repo     *fakeRepo
		header   string
		wantCode int
		wantCall bool
	}{
		{"valid key", &fakeRepo{rec: good}, k.Full, 200, true},
		{"missing header", &fakeRepo{rec: good}, "", 401, false},
		{"malformed", &fakeRepo{rec: good}, "garbage", 401, false},
		{"unknown id", &fakeRepo{}, k.Full, 401, false},
		{"wrong secret", &fakeRepo{rec: good}, "az_" + k.ID + "_" + otherSec, 401, false},
		{"revoked", &fakeRepo{rec: &revoked}, k.Full, 401, false},
		{"storage error fails closed", &fakeRepo{err: errors.New("db down")}, k.Full, 500, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, called, caller := serve(tc.repo, tc.header)
			if code != tc.wantCode || called != tc.wantCall {
				t.Fatalf("code=%d called=%v, want code=%d called=%v", code, called, tc.wantCode, tc.wantCall)
			}
			if tc.wantCall && (caller.TenantID != "tenant-x" || caller.Subject != "billing" || caller.KeyID != k.ID) {
				t.Fatalf("caller = %+v", caller)
			}
		})
	}
}

// End to end against a real database: a key only ever authenticates as its
// own tenant, even when another tenant has an identically named principle.
func TestMiddlewareWithRealStore(t *testing.T) {
	ctx := context.Background()
	db, err := store.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	ps := store.NewPrincipleStore(db)
	ks := store.NewKeyStore(db)
	for _, tid := range []string{"tenant-x", "tenant-y"} {
		if err := db.Queries.CreateTenant(ctx, dql.CreateTenantParams{ID: tid, Name: tid, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := ps.CreatePrinciple(ctx, tenancy.Caller{TenantID: tid}, &principles.Principle{Subject: "billing"}, allowAll); err != nil {
			t.Fatal(err)
		}
	}
	kx, _ := GenerateKey()
	if _, err := ks.Create(ctx, tenancy.Caller{TenantID: "tenant-x"}, kx.ID, "billing", kx.SecretHash, allowAll); err != nil {
		t.Fatal(err)
	}

	code, called, caller := serve(ks, kx.Full)
	if code != 200 || !called || caller.TenantID != "tenant-x" || caller.Subject != "billing" {
		t.Fatalf("code=%d called=%v caller=%+v", code, called, caller)
	}

	if err := ks.Revoke(ctx, tenancy.Caller{TenantID: "tenant-x"}, kx.ID, allowAll); err != nil {
		t.Fatal(err)
	}
	if code, called, _ := serve(ks, kx.Full); code != 401 || called {
		t.Fatalf("revoked key: code=%d called=%v", code, called)
	}
}

// allowAll authorizes every key write: these tests are about storage and
// authentication, not the manage rule.
func allowAll(_, _ []string) error { return nil }
