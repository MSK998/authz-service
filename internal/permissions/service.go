package permissions

import (
	"context"
	"fmt"

	"github.com/MSK998/authz-service/internal/access"
)

type Service struct {
	Repo Repository
}

func (s *Service) List(ctx context.Context, tenantID string) ([]Permission, error) {
	return s.Repo.List(ctx, tenantID)
}

// Create defines a new tenant permission. Names in the reserved authz: and
// platform: namespaces are refused: those are seeded by the service itself.
func (s *Service) Create(ctx context.Context, tenantID, name string) (*Permission, error) {
	if err := access.ValidateDefinable(name); err != nil {
		if access.IsReserved(name) {
			return nil, fmt.Errorf("%w: %v", ErrReserved, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return s.Repo.Create(ctx, tenantID, name)
}

// Delete removes a tenant-defined permission and revokes it from everyone who
// held it. Reserved permissions cannot be deleted.
func (s *Service) Delete(ctx context.Context, tenantID, name string) error {
	if access.IsReserved(name) {
		return ErrReserved
	}
	return s.Repo.Delete(ctx, tenantID, name)
}
