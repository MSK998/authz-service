package principles

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/tenancy"
)

var (
	// ErrNotFound is returned by a PrinciplesRepository when no principle matches.
	ErrNotFound = errors.New("principle not found")
	// ErrAlreadyExists is returned when the subject already exists in the tenant.
	ErrAlreadyExists = errors.New("principle already exists")
	// ErrInvalid wraps request validation failures.
	ErrInvalid = errors.New("invalid request")
	// ErrForbidden is returned when policy forbids the caller from the action.
	// It is access.ErrForbidden, so the shared policy rules' errors match it.
	ErrForbidden = access.ErrForbidden
	// ErrNoAuthorize is returned when a write is called without an authorize
	// rule. A missing rule must fail closed, never mean "allow".
	ErrNoAuthorize = errors.New("principles: authorize rule is required")
)

// UnknownPermissionError names a permission that does not exist in the tenant.
type UnknownPermissionError struct{ Name string }

func (e *UnknownPermissionError) Error() string {
	return fmt.Sprintf("unknown permission %q", e.Name)
}

// PrinciplesRepository is tenant-scoped: reads take the tenant ID, and writes
// take the caller, whose tenant scopes them. Every write runs its authorize
// rule inside its transaction with permissions read in that transaction: the
// caller's own, and the target's (nil on create). If the rule refuses,
// nothing changes and its error is returned.
type PrinciplesRepository interface {
	GetPrinciples(ctx context.Context, tenantID string) ([]Principle, error)
	GetPrincipleBySubject(ctx context.Context, tenantID, subject string) (*Principle, error)
	// CreatePrinciple stores the principle and its grants atomically. It
	// returns ErrAlreadyExists or *UnknownPermissionError without storing
	// anything. The rule runs before either is checked.
	CreatePrinciple(ctx context.Context, caller tenancy.Caller, p *Principle, authorize access.Rule) error
	// UpdatePermissions replaces a principle's permissions. Returns
	// ErrNotFound or *UnknownPermissionError as well.
	UpdatePermissions(ctx context.Context, caller tenancy.Caller, subject string, perms []Permission, authorize access.Rule) (*Principle, error)
	// DeletePrinciple removes a principle with its grants and keys. Returns
	// ErrNotFound as well.
	DeletePrinciple(ctx context.Context, caller tenancy.Caller, subject string, authorize access.Rule) error
}

type PrincipleService struct {
	Repo PrinciplesRepository
}

func (ps *PrincipleService) GetPrinciples(ctx context.Context, tenantID string) ([]Principle, error) {
	return ps.Repo.GetPrinciples(ctx, tenantID)
}

func (ps *PrincipleService) GetPrincipleBySubject(ctx context.Context, tenantID, subject string) (*Principle, error) {
	return ps.Repo.GetPrincipleBySubject(ctx, tenantID, subject)
}

// CreatePrincipleWithPermissions creates a principle in the caller's tenant.
// A caller may grant tenant-defined permissions freely, but may only grant
// reserved (authz:*, platform:*) permissions that it holds itself.
func (ps *PrincipleService) CreatePrincipleWithPermissions(ctx context.Context, caller tenancy.Caller, pd *Principle) error {
	if pd.Subject == "" {
		return fmt.Errorf("%w: subject is required", ErrInvalid)
	}
	pd.Permissions = normalize(pd.Permissions)
	rule := access.All(access.Holds(access.PrinciplesWrite), access.GrantsAll(names(pd.Permissions)))
	return ps.Repo.CreatePrinciple(ctx, caller, pd, rule)
}

// UpdatePrinciplePermissions replaces a principle's permission set. The caller
// must be able to manage the target (hold every reserved permission it
// currently has) and be able to grant every permission in the new set.
func (ps *PrincipleService) UpdatePrinciplePermissions(ctx context.Context, caller tenancy.Caller, subject string, requested []Permission) (*Principle, error) {
	perms := normalize(requested)
	rule := access.All(access.Holds(access.PrinciplesWrite), access.GrantsAll(names(perms)), access.Manage)
	return ps.Repo.UpdatePermissions(ctx, caller, subject, perms, rule)
}

// DeletePrinciple removes a principle the caller is allowed to manage.
func (ps *PrincipleService) DeletePrinciple(ctx context.Context, caller tenancy.Caller, subject string) error {
	rule := access.All(access.Holds(access.PrinciplesWrite), access.Manage)
	return ps.Repo.DeletePrinciple(ctx, caller, subject, rule)
}

// normalize de-duplicates and sorts permissions, so create/update responses
// match what GET returns.
func normalize(perms []Permission) []Permission {
	out := slices.Clone(perms)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		out = []Permission{}
	}
	return out
}

func names(perms []Permission) []string {
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = string(p)
	}
	return out
}
