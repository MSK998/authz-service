package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/principles"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type PrincipleStore struct {
	db *Database
}

func NewPrincipleStore(db *Database) *PrincipleStore {
	return &PrincipleStore{db: db}
}

func (ps *PrincipleStore) GetPrinciples(ctx context.Context, tenantID string) ([]principles.Principle, error) {
	rows, err := ps.db.Queries.ListPrinciplesWithPermissions(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	// Rows arrive ordered by subject, so each principle's rows are adjacent.
	p := []principles.Principle{}
	for _, r := range rows {
		if len(p) == 0 || p[len(p)-1].Subject != r.Subject {
			p = append(p, principles.Principle{
				Subject:     r.Subject,
				Permissions: []principles.Permission{},
				CreatedAt:   r.CreatedAt,
			})
		}
		if r.Permission.Valid {
			last := &p[len(p)-1]
			last.Permissions = append(last.Permissions, principles.Permission(r.Permission.String))
		}
	}

	return p, nil
}

func (ps *PrincipleStore) GetPrincipleBySubject(ctx context.Context, tenantID, subject string) (*principles.Principle, error) {
	prin, err := ps.db.Queries.GetPrincipleBySubject(ctx, dql.GetPrincipleBySubjectParams{
		TenantID: tenantID,
		Subject:  subject,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, principles.ErrNotFound
		}
		return nil, err
	}

	perms, err := ps.db.Queries.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{
		TenantID: tenantID,
		Subject:  subject,
	})
	if err != nil {
		return nil, err
	}

	agg := &principles.Principle{
		Subject:     prin.Subject,
		Permissions: make([]principles.Permission, 0, len(perms)),
		CreatedAt:   prin.CreatedAt,
	}

	for _, p := range perms {
		agg.Permissions = append(agg.Permissions, principles.Permission(p))
	}

	return agg, nil
}

// GetPermissions returns the permission names held by a principle in a tenant.
func (ps *PrincipleStore) GetPermissions(ctx context.Context, tenantID, subject string) ([]string, error) {
	return ps.db.Queries.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{
		TenantID: tenantID,
		Subject:  subject,
	})
}

// CreatePrinciple inserts the principle and its permission grants atomically,
// on behalf of caller and in its tenant. authorize runs first in the same
// transaction with the caller's current permissions (and no target).
// Every permission must already exist in the tenant; the first that does not
// aborts the whole create with an UnknownPermissionError.
func (ps *PrincipleStore) CreatePrinciple(ctx context.Context, caller tenancy.Caller, pd *principles.Principle, authorize access.Rule) error {
	if authorize == nil {
		return principles.ErrNoAuthorize
	}
	tenantID := caller.TenantID
	tx, err := ps.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := ps.db.Queries.WithTx(tx)

	// Authorize first: a refused caller learns nothing about whether the
	// subject exists or the permissions are defined.
	callerPerms, err := callerPermissions(ctx, q, caller)
	if err != nil {
		return err
	}
	if err := authorize(callerPerms, nil); err != nil {
		return err
	}

	_, err = q.GetPrincipleBySubject(ctx, dql.GetPrincipleBySubjectParams{TenantID: tenantID, Subject: pd.Subject})
	if err == nil {
		return principles.ErrAlreadyExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	now := time.Now()
	if err := q.CreatePrinciple(ctx, dql.CreatePrincipleParams{
		TenantID:  tenantID,
		Subject:   pd.Subject,
		CreatedAt: now,
	}); err != nil {
		return err
	}

	for _, perm := range pd.Permissions {
		ok, err := q.PermissionExists(ctx, dql.PermissionExistsParams{TenantID: tenantID, Name: string(perm)})
		if err != nil {
			return err
		}
		if !ok {
			return &principles.UnknownPermissionError{Name: string(perm)}
		}
		if err := q.GrantPermission(ctx, dql.GrantPermissionParams{
			TenantID:   tenantID,
			Subject:    pd.Subject,
			Permission: string(perm),
		}); err != nil {
			return err
		}
	}

	pd.CreatedAt = now
	return tx.Commit()
}

// UpdatePermissions replaces the principle's permission set atomically.
// authorize is called inside the transaction with the caller's and the
// principle's current permissions, so the policy check and the write cannot be
// separated by a concurrent change to either. Returns ErrNotFound, *UnknownPermissionError, or whatever
// authorize returns, leaving the stored data untouched.
func (ps *PrincipleStore) UpdatePermissions(ctx context.Context, caller tenancy.Caller, subject string, perms []principles.Permission, authorize access.Rule) (*principles.Principle, error) {
	if authorize == nil {
		return nil, principles.ErrNoAuthorize
	}
	tenantID := caller.TenantID
	tx, err := ps.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	q := ps.db.Queries.WithTx(tx)

	prin, err := q.GetPrincipleBySubject(ctx, dql.GetPrincipleBySubjectParams{TenantID: tenantID, Subject: subject})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, principles.ErrNotFound
		}
		return nil, err
	}
	current, err := q.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{TenantID: tenantID, Subject: subject})
	if err != nil {
		return nil, err
	}
	callerPerms, err := callerPermissions(ctx, q, caller)
	if err != nil {
		return nil, err
	}
	if err := authorize(callerPerms, current); err != nil {
		return nil, err
	}

	if err := q.DeletePrincipleGrants(ctx, dql.DeletePrincipleGrantsParams{TenantID: tenantID, Subject: subject}); err != nil {
		return nil, err
	}
	for _, perm := range perms {
		ok, err := q.PermissionExists(ctx, dql.PermissionExistsParams{TenantID: tenantID, Name: string(perm)})
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &principles.UnknownPermissionError{Name: string(perm)}
		}
		if err := q.GrantPermission(ctx, dql.GrantPermissionParams{TenantID: tenantID, Subject: subject, Permission: string(perm)}); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &principles.Principle{
		Subject:     prin.Subject,
		Permissions: append([]principles.Permission{}, perms...),
		CreatedAt:   prin.CreatedAt,
	}, nil
}

// DeletePrinciple removes the principle, its grants and its API keys.
// authorize runs inside the transaction with the caller's and the principle's
// current permissions.
func (ps *PrincipleStore) DeletePrinciple(ctx context.Context, caller tenancy.Caller, subject string, authorize access.Rule) error {
	if authorize == nil {
		return principles.ErrNoAuthorize
	}
	tenantID := caller.TenantID
	tx, err := ps.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := ps.db.Queries.WithTx(tx)

	if _, err := q.GetPrincipleBySubject(ctx, dql.GetPrincipleBySubjectParams{TenantID: tenantID, Subject: subject}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return principles.ErrNotFound
		}
		return err
	}
	current, err := q.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{TenantID: tenantID, Subject: subject})
	if err != nil {
		return err
	}
	callerPerms, err := callerPermissions(ctx, q, caller)
	if err != nil {
		return err
	}
	if err := authorize(callerPerms, current); err != nil {
		return err
	}
	if _, err := q.DeletePrinciple(ctx, dql.DeletePrincipleParams{TenantID: tenantID, Subject: subject}); err != nil {
		return err
	}
	return tx.Commit()
}

// HasPermission reports whether the principle holds the permission in the tenant.
// An unknown principle or permission is simply false.
func (ps *PrincipleStore) HasPermission(ctx context.Context, tenantID, subject, permission string) (bool, error) {
	return ps.db.Queries.HasPermission(ctx, dql.HasPermissionParams{
		TenantID:   tenantID,
		Subject:    subject,
		Permission: permission,
	})
}
