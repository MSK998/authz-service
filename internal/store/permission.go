package store

import (
	"context"
	"time"

	"github.com/MSK998/authz-service/internal/permissions"
	"github.com/MSK998/authz-service/internal/store/dql"
)

type PermissionStore struct {
	db *Database
}

var _ permissions.Repository = (*PermissionStore)(nil)

func NewPermissionStore(db *Database) *PermissionStore { return &PermissionStore{db: db} }

func (ps *PermissionStore) List(ctx context.Context, tenantID string) ([]permissions.Permission, error) {
	rows, err := ps.db.Queries.ListPermissions(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]permissions.Permission, 0, len(rows))
	for _, r := range rows {
		out = append(out, permissions.Permission{Name: r.Name, CreatedAt: r.CreatedAt})
	}
	return out, nil
}

func (ps *PermissionStore) Create(ctx context.Context, tenantID, name string) (*permissions.Permission, error) {
	tx, err := ps.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	q := ps.db.Queries.WithTx(tx)

	exists, err := q.PermissionExists(ctx, dql.PermissionExistsParams{TenantID: tenantID, Name: name})
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, permissions.ErrAlreadyExists
	}
	now := time.Now()
	if err := q.CreatePermission(ctx, dql.CreatePermissionParams{TenantID: tenantID, Name: name, CreatedAt: now}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &permissions.Permission{Name: name, CreatedAt: now}, nil
}

func (ps *PermissionStore) Delete(ctx context.Context, tenantID, name string) error {
	n, err := ps.db.Queries.DeletePermission(ctx, dql.DeletePermissionParams{TenantID: tenantID, Name: name})
	if err != nil {
		return err
	}
	if n == 0 {
		return permissions.ErrNotFound
	}
	return nil
}
