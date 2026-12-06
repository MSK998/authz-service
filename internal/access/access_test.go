package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MSK998/authz-service/internal/tenancy"
)

func TestIsReservedAndValidateDefinable(t *testing.T) {
	for _, n := range []string{"authz:keys:write", "authz:anything", "platform:tenants:write", "platform:x"} {
		if !IsReserved(n) {
			t.Errorf("%q should be reserved", n)
		}
		if err := ValidateDefinable(n); !errors.Is(err, ErrReservedNamespace) {
			t.Errorf("ValidateDefinable(%q) = %v, want ErrReservedNamespace", n, err)
		}
	}
	for _, n := range []string{"statements:read", "authzfoo", "my:authz:thing", "Authz:x"} {
		if IsReserved(n) {
			t.Errorf("%q should not be reserved", n)
		}
		if err := ValidateDefinable(n); err != nil {
			t.Errorf("ValidateDefinable(%q) = %v, want nil", n, err)
		}
	}
	for _, n := range []string{"", " x", "x ", "   ", "a b", "a/b", "a\tb", "a\nb"} {
		if err := ValidateDefinable(n); !errors.Is(err, ErrInvalidName) {
			t.Errorf("ValidateDefinable(%q) = %v, want ErrInvalidName", n, err)
		}
	}
}

func TestSeededPermissions(t *testing.T) {
	has := func(l []string, p string) bool {
		for _, x := range l {
			if x == p {
				return true
			}
		}
		return false
	}
	if has(SeededPermissions(false), TenantsWrite) {
		t.Error("non-root tenant must not be seeded with platform:*")
	}
	if !has(SeededPermissions(true), TenantsWrite) {
		t.Error("root tenant must be seeded with platform:tenants:write")
	}
	for _, p := range SeededPermissions(true) {
		if !IsReserved(p) {
			t.Errorf("seeded permission %q is not in a reserved namespace", p)
		}
	}
}

func TestCanGrant(t *testing.T) {
	caller := ReservedOf([]string{PrinciplesWrite, "statements:read"})
	if !CanGrant(caller, "statements:read") || !CanGrant(caller, "anything:custom") {
		t.Error("custom permissions are grantable without holding them")
	}
	if !CanGrant(caller, PrinciplesWrite) {
		t.Error("held reserved permission should be grantable")
	}
	if CanGrant(caller, KeysWrite) {
		t.Error("unheld reserved permission must not be grantable")
	}
	if CanGrant(caller, TenantsWrite) {
		t.Error("platform permission must not be grantable by a tenant admin")
	}
}

func TestCanManage(t *testing.T) {
	admin := ReservedOf([]string{PrinciplesWrite, KeysWrite})
	senior := ReservedOf([]string{PrinciplesWrite, KeysWrite, PermissionsWrite})
	plain := ReservedOf([]string{"statements:read"}) // no reserved perms

	if !CanManage(admin, plain) {
		t.Error("admin can manage an end user with no reserved permissions")
	}
	if !CanManage(admin, admin) {
		t.Error("a principle can manage an equal-power principle")
	}
	if CanManage(admin, senior) {
		t.Error("admin must not manage a principle holding reserved permissions it lacks")
	}
	if !CanManage(senior, admin) {
		t.Error("senior can manage a subset")
	}
	if !CanManage(Set{}, Set{}) {
		t.Error("empty target is always manageable")
	}
}

type fakeSource struct {
	perms []string
	err   error
}

func (f fakeSource) GetPermissions(context.Context, string, string) ([]string, error) {
	return f.perms, f.err
}

func TestRequire(t *testing.T) {
	cases := []struct {
		name     string
		src      fakeSource
		caller   bool
		want     int
		wantCall bool
	}{
		{"holds permission", fakeSource{perms: []string{PrinciplesRead}}, true, 200, true},
		{"lacks permission", fakeSource{perms: []string{PrinciplesWrite}}, true, 403, false},
		{"no permissions", fakeSource{}, true, 403, false},
		{"no caller", fakeSource{perms: []string{PrinciplesRead}}, false, 401, false},
		{"source error fails closed", fakeSource{err: errors.New("db")}, true, 500, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := New(tc.src).Require(PrinciplesRead)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
			req := httptest.NewRequest("GET", "/", nil)
			if tc.caller {
				req = req.WithContext(tenancy.WithCaller(req.Context(), tenancy.Caller{TenantID: "t", Subject: "s"}))
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want || called != tc.wantCall {
				t.Fatalf("code=%d called=%v, want %d/%v", rec.Code, called, tc.want, tc.wantCall)
			}
		})
	}
}

func TestRules(t *testing.T) {
	caller := []string{KeysWrite, PrinciplesWrite, "statements:read"}

	if err := Holds(KeysWrite)(caller, nil); err != nil {
		t.Errorf("Holds held permission: %v", err)
	}
	if err := Holds(PermissionsWrite)(caller, nil); !errors.Is(err, ErrForbidden) {
		t.Errorf("Holds missing permission: err = %v, want ErrForbidden", err)
	}
	if err := Holds(KeysWrite)(nil, []string{KeysWrite}); !errors.Is(err, ErrForbidden) {
		t.Errorf("Holds must look at the caller, not the target: err = %v", err)
	}

	if err := Manage(caller, []string{"statements:read", "anything:custom"}); err != nil {
		t.Errorf("Manage target with only custom permissions: %v", err)
	}
	if err := Manage(caller, []string{KeysWrite}); err != nil {
		t.Errorf("Manage target with a subset of the caller's reserved permissions: %v", err)
	}
	if err := Manage(caller, []string{KeysWrite, PermissionsWrite}); !errors.Is(err, ErrForbidden) {
		t.Errorf("Manage target with a reserved permission the caller lacks: err = %v", err)
	}
	if err := Manage(nil, []string{PrinciplesRead}); !errors.Is(err, ErrForbidden) {
		t.Errorf("Manage with no caller permissions vs reserved target: err = %v", err)
	}

	if err := GrantsAll([]string{"statements:write", KeysWrite})(caller, nil); err != nil {
		t.Errorf("GrantsAll custom + held reserved: %v", err)
	}
	if err := GrantsAll([]string{"statements:write", PermissionsWrite})(caller, nil); !errors.Is(err, ErrForbidden) {
		t.Errorf("GrantsAll unheld reserved: err = %v, want ErrForbidden", err)
	}

	if err := All(Holds(KeysWrite), Manage)(caller, []string{KeysWrite}); err != nil {
		t.Errorf("All, every rule allows: %v", err)
	}
	if err := All(Holds(KeysWrite), Manage)(caller, []string{TenantsWrite}); !errors.Is(err, ErrForbidden) {
		t.Errorf("All, one rule refuses: err = %v", err)
	}
	if err := All()(nil, nil); err != nil {
		t.Errorf("All with no rules: %v", err)
	}
}
