package principles

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type fakeRepo struct{ gotTenant string }

func (f *fakeRepo) GetPrinciples(_ context.Context, tid string) ([]Principle, error) {
	f.gotTenant = tid
	return []Principle{}, nil
}
func (f *fakeRepo) GetPrincipleBySubject(_ context.Context, tid, _ string) (*Principle, error) {
	f.gotTenant = tid
	return nil, ErrNotFound
}
func (f *fakeRepo) GetPermissions(context.Context, string, string) ([]string, error) {
	return []string{access.PrinciplesRead, access.PrinciplesWrite}, nil
}
func (f *fakeRepo) UpdatePermissions(context.Context, tenancy.Caller, string, []Permission, access.Rule) (*Principle, error) {
	return nil, ErrNotFound
}
func (f *fakeRepo) DeletePrinciple(context.Context, tenancy.Caller, string, access.Rule) error {
	return ErrNotFound
}
func (f *fakeRepo) CreatePrinciple(_ context.Context, c tenancy.Caller, _ *Principle, _ access.Rule) error {
	f.gotTenant = c.TenantID
	return nil
}

func TestHandlersFailClosedWithoutTenant(t *testing.T) {
	repo := &fakeRepo{}
	mux := http.NewServeMux()
	(&Handler{Service: &PrincipleService{Repo: repo}, Access: access.New(repo)}).Routes(mux)

	for _, tc := range []struct{ method, path string }{
		{"GET", "/principles"},
		{"GET", "/principles/alice"},
		{"POST", "/principles"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without tenant = %d, want 401", tc.method, tc.path, rec.Code)
		}
		if repo.gotTenant != "" {
			t.Errorf("%s %s reached the repository without a tenant", tc.method, tc.path)
		}
	}
}

func TestHandlersPassContextTenantToRepo(t *testing.T) {
	repo := &fakeRepo{}
	mux := http.NewServeMux()
	(&Handler{Service: &PrincipleService{Repo: repo}, Access: access.New(repo)}).Routes(mux)

	req := httptest.NewRequest("GET", "/principles", nil)
	req = req.WithContext(tenancy.WithTenant(req.Context(), "tenant-x"))
	mux.ServeHTTP(httptest.NewRecorder(), req)
	if repo.gotTenant != "tenant-x" {
		t.Fatalf("repo saw tenant %q, want tenant-x", repo.gotTenant)
	}
}
