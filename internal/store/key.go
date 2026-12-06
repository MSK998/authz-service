package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

type KeyStore struct {
	db *Database
}

var _ keys.Repository = (*KeyStore)(nil)

func NewKeyStore(db *Database) *KeyStore {
	return &KeyStore{db: db}
}

// Create inserts a key for an existing principle in the caller's tenant. The
// principle's existence, the caller's and the principle's current permissions,
// the authorize check and the insert happen in one immediate transaction, so a
// concurrent change to either principle cannot land between check and insert.
func (ks *KeyStore) Create(ctx context.Context, caller tenancy.Caller, id, subject string, secretHash []byte, authorize keys.Authorize) (*keys.Key, error) {
	if authorize == nil {
		return nil, keys.ErrNoAuthorize
	}
	tenantID := caller.TenantID
	tx, err := ks.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	q := ks.db.Queries.WithTx(tx)

	if _, err := q.GetPrincipleBySubject(ctx, dql.GetPrincipleBySubjectParams{TenantID: tenantID, Subject: subject}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, keys.ErrPrincipleNotFound
		}
		return nil, err
	}
	perms, err := q.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{TenantID: tenantID, Subject: subject})
	if err != nil {
		return nil, err
	}
	callerPerms, err := callerPermissions(ctx, q, caller)
	if err != nil {
		return nil, err
	}
	if err := authorize(callerPerms, perms); err != nil {
		return nil, err
	}

	now := time.Now()
	if err := q.CreateAPIKey(ctx, dql.CreateAPIKeyParams{
		ID:         id,
		TenantID:   tenantID,
		Subject:    subject,
		SecretHash: secretHash,
		CreatedAt:  now,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &keys.Key{ID: id, Subject: subject, CreatedAt: now}, nil
}

func (ks *KeyStore) GetForAuth(ctx context.Context, id string) (*keys.AuthRecord, error) {
	r, err := ks.db.Queries.GetAPIKeyForAuth(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, keys.ErrNotFound
		}
		return nil, err
	}
	return &keys.AuthRecord{
		ID:         r.ID,
		TenantID:   r.TenantID,
		Subject:    r.Subject,
		SecretHash: r.SecretHash,
		Revoked:    r.RevokedAt.Valid,
	}, nil
}

func (ks *KeyStore) ListBySubject(ctx context.Context, tenantID, subject string) ([]keys.Key, error) {
	rows, err := ks.db.Queries.ListAPIKeysBySubject(ctx, dql.ListAPIKeysBySubjectParams{
		TenantID: tenantID,
		Subject:  subject,
	})
	if err != nil {
		return nil, err
	}
	out := make([]keys.Key, 0, len(rows))
	for _, r := range rows {
		k := keys.Key{ID: r.ID, Subject: r.Subject, CreatedAt: r.CreatedAt}
		if r.RevokedAt.Valid {
			t := r.RevokedAt.Time
			k.RevokedAt = &t
		}
		out = append(out, k)
	}
	return out, nil
}

// Revoke revokes a key in the caller's tenant. Finding the key, the caller's
// and the key principle's current permissions, the authorize check and the
// update happen in one immediate transaction. The key is looked up within the tenant first, so a
// key in another tenant is ErrNotFound before any permission is consulted.
func (ks *KeyStore) Revoke(ctx context.Context, caller tenancy.Caller, id string, authorize keys.Authorize) error {
	if authorize == nil {
		return keys.ErrNoAuthorize
	}
	tenantID := caller.TenantID
	tx, err := ks.db.Db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := ks.db.Queries.WithTx(tx)

	k, err := q.GetAPIKey(ctx, dql.GetAPIKeyParams{TenantID: tenantID, ID: id})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return keys.ErrNotFound
		}
		return err
	}
	perms, err := q.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{TenantID: tenantID, Subject: k.Subject})
	if err != nil {
		return err
	}
	callerPerms, err := callerPermissions(ctx, q, caller)
	if err != nil {
		return err
	}
	if err := authorize(callerPerms, perms); err != nil {
		return err
	}

	res, err := q.RevokeAPIKey(ctx, dql.RevokeAPIKeyParams{
		RevokedAt: sql.NullTime{Time: time.Now(), Valid: true},
		TenantID:  tenantID,
		ID:        id,
	})
	if err != nil {
		return err
	}
	if res == 0 {
		return keys.ErrNotFound // already revoked
	}
	return tx.Commit()
}

func (ks *KeyStore) Get(ctx context.Context, tenantID, id string) (*keys.Key, error) {
	r, err := ks.db.Queries.GetAPIKey(ctx, dql.GetAPIKeyParams{TenantID: tenantID, ID: id})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, keys.ErrNotFound
		}
		return nil, err
	}
	k := &keys.Key{ID: r.ID, Subject: r.Subject, CreatedAt: r.CreatedAt}
	if r.RevokedAt.Valid {
		t := r.RevokedAt.Time
		k.RevokedAt = &t
	}
	return k, nil
}
