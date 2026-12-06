// Package bootstrap creates the root tenant and its first API key directly in
// the database. There is deliberately no HTTP path for this: the very first
// credential has to come from someone with access to the database/host.
package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/MSK998/authz-service/internal/auth"
	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/store"
	"github.com/MSK998/authz-service/internal/tenancy"
)

// RootAdmin is the subject of the root tenant's administrator principle.
const RootAdmin = "root-admin"

var (
	ErrRootExists = errors.New("root tenant already exists (use new-key to issue another key)")
	ErrNoRoot     = errors.New("root tenant does not exist; run bootstrap first")
)

// CreateRoot creates the root tenant with a root-admin principle holding every
// permission (including platform:*), and returns that principle's API key.
// The key is not stored anywhere in plaintext; this is the only time it exists.
func CreateRoot(ctx context.Context, db *store.Database) (apiKey string, err error) {
	if _, err := db.Queries.GetTenant(ctx, tenancy.RootTenantID); err == nil {
		return "", ErrRootExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	k, err := auth.GenerateKey()
	if err != nil {
		return "", err
	}
	_, err = store.NewTenantStore(db).CreateWithAdmin(ctx, store.NewTenant{
		ID: tenancy.RootTenantID, Name: "root", Root: true,
		AdminSubject: RootAdmin, AdminKeyID: k.ID, AdminKeyHash: k.SecretHash,
	})
	if err != nil {
		return "", fmt.Errorf("creating root tenant: %w", err)
	}
	return k.Full, nil
}

// NewRootKey issues an additional key for the root admin. This is the recovery
// path if the original key is lost.
func NewRootKey(ctx context.Context, db *store.Database) (apiKey string, err error) {
	k, err := auth.GenerateKey()
	if err != nil {
		return "", err
	}
	_, err = store.NewKeyStore(db).Create(ctx, tenancy.Caller{TenantID: tenancy.RootTenantID}, k.ID, RootAdmin, k.SecretHash, operatorOnly)
	if errors.Is(err, keys.ErrPrincipleNotFound) {
		return "", ErrNoRoot
	}
	if err != nil {
		return "", err
	}
	return k.Full, nil
}

// operatorOnly authorizes key writes made by whoever runs cmd/bootstrap. That
// person already has the database file, so there is no caller to check.
func operatorOnly(_, _ []string) error { return nil }
