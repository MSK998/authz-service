// Package permissions manages the permission names a tenant has defined.
package permissions

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound      = errors.New("permission not found")
	ErrAlreadyExists = errors.New("permission already exists")
	ErrInvalid       = errors.New("invalid request")
	ErrReserved      = errors.New("reserved permissions cannot be created or deleted")
)

type Permission struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type CreateRequest struct {
	Name string `json:"name"`
}

// Repository is tenant-scoped.
type Repository interface {
	List(ctx context.Context, tenantID string) ([]Permission, error)
	// Create returns ErrAlreadyExists if the name is taken in the tenant.
	Create(ctx context.Context, tenantID, name string) (*Permission, error)
	// Delete also removes every grant of the permission in the tenant.
	Delete(ctx context.Context, tenantID, name string) error
}
