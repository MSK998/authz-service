// Package keys defines API keys: the credentials callers use to authenticate.
package keys

import (
	"context"
	"errors"
	"time"

	"github.com/MSK998/authz-service/internal/tenancy"
)

var (
	// ErrNotFound is returned when no active key matches within the caller's tenant.
	ErrNotFound = errors.New("key not found")
	// ErrPrincipleNotFound is returned when creating a key for a principle that
	// does not exist in the tenant.
	ErrPrincipleNotFound = errors.New("principle not found")
	// ErrNoAuthorize is returned when a write is called without an authorize
	// check. A missing check must fail closed, never mean "allow".
	ErrNoAuthorize = errors.New("keys: authorize check is required")
)

// Authorize is called inside a key write's transaction with the permissions
// the caller and the key's principle hold at that moment. If it returns an
// error nothing is written and that error is returned. It has the same type
// as access.Rule (an alias, so keys need not import access).
type Authorize = func(callerPerms, principlePerms []string) error

// Key is the non-secret description of an API key.
type Key struct {
	ID        string     `json:"id"`
	Subject   string     `json:"subject"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// AuthRecord is what the auth middleware needs to verify a presented key and
// learn which tenant and principle it acts as.
type AuthRecord struct {
	ID         string
	TenantID   string
	Subject    string
	SecretHash []byte
	Revoked    bool
}

type Repository interface {
	// Create stores a new key for an existing principle in the caller's
	// tenant and returns it. The caller supplies the hash; the secret itself is never
	// stored. Looking up the principle, authorize and the insert run in one
	// transaction. Returns ErrPrincipleNotFound, or authorize's error.
	Create(ctx context.Context, caller tenancy.Caller, id, subject string, secretHash []byte, authorize Authorize) (*Key, error)
	// GetForAuth looks a key up by ID across all tenants. Authentication only.
	GetForAuth(ctx context.Context, id string) (*AuthRecord, error)
	// Get returns a key by ID within the tenant (revoked keys included).
	Get(ctx context.Context, tenantID, id string) (*Key, error)
	ListBySubject(ctx context.Context, tenantID, subject string) ([]Key, error)
	// Revoke marks a key in the caller's tenant revoked. Finding the key,
	// authorize (with the caller's and the key principle's permissions) and
	// the update run in one transaction.
	// ErrNotFound if the key does not exist in the tenant or is already
	// revoked; a key in another tenant is indistinguishable from a missing one.
	Revoke(ctx context.Context, caller tenancy.Caller, id string, authorize Authorize) error
}
