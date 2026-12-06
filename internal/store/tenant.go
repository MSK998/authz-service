package store

import (
	"context"
	"time"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/store/dql"
)

type TenantStore struct {
	db *Database
}

func NewTenantStore(db *Database) *TenantStore { return &TenantStore{db: db} }

// Create inserts a tenant together with its reserved permission rows in one
// transaction, so a tenant can never exist without them. Only the root tenant
// gets platform:* permissions.
func (ts *TenantStore) Create(ctx context.Context, id, name string, root bool) error {
	tx, err := ts.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := createTenant(ctx, ts.db.Queries.WithTx(tx), id, name, root, time.Now()); err != nil {
		return err
	}
	return tx.Commit()
}

// NewTenant describes a tenant to create together with its first admin.
type NewTenant struct {
	ID           string
	Name         string
	Root         bool
	AdminSubject string
	AdminKeyID   string
	AdminKeyHash []byte
}

// CreateWithAdmin creates a tenant, seeds its reserved permissions, creates an
// admin principle holding every one of them, and gives that admin an API key,
// all in one transaction: either the tenant is fully usable or it does not exist.
func (ts *TenantStore) CreateWithAdmin(ctx context.Context, n NewTenant) (createdAt time.Time, err error) {
	tx, err := ts.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback()
	q := ts.db.Queries.WithTx(tx)

	now := time.Now()
	if err := createTenant(ctx, q, n.ID, n.Name, n.Root, now); err != nil {
		return time.Time{}, err
	}
	if err := q.CreatePrinciple(ctx, dql.CreatePrincipleParams{TenantID: n.ID, Subject: n.AdminSubject, CreatedAt: now}); err != nil {
		return time.Time{}, err
	}
	for _, p := range access.SeededPermissions(n.Root) {
		if err := q.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: n.ID, Subject: n.AdminSubject, Permission: p}); err != nil {
			return time.Time{}, err
		}
	}
	if err := q.CreateAPIKey(ctx, dql.CreateAPIKeyParams{
		ID: n.AdminKeyID, TenantID: n.ID, Subject: n.AdminSubject, SecretHash: n.AdminKeyHash, CreatedAt: now,
	}); err != nil {
		return time.Time{}, err
	}
	return now, tx.Commit()
}

func createTenant(ctx context.Context, q *dql.Queries, id, name string, root bool, now time.Time) error {
	if err := q.CreateTenant(ctx, dql.CreateTenantParams{ID: id, Name: name, CreatedAt: now}); err != nil {
		return err
	}
	for _, p := range access.SeededPermissions(root) {
		if err := q.CreatePermission(ctx, dql.CreatePermissionParams{TenantID: id, Name: p, CreatedAt: now}); err != nil {
			return err
		}
	}
	return nil
}
