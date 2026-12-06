package keyapi

import (
	"context"
	"errors"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/auth"
	"github.com/MSK998/authz-service/internal/keys"
	"github.com/MSK998/authz-service/internal/tenancy"
)

// ErrInvalid is returned for a request that is missing required fields.
var ErrInvalid = errors.New("subject is required")

// Service mints and revokes keys under the manage rule: a caller may act on a
// principle's keys only if it holds every reserved permission that principle
// holds. Otherwise minting or revoking a key would let it take over, or lock
// out, a more privileged principle. The rule is evaluated by the store inside
// the write's transaction, against the caller's and the principle's
// permissions as they are at that moment.
type Service struct {
	Keys keys.Repository
}

// rule is what every key write requires.
var rule = access.All(access.Holds(access.KeysWrite), access.Manage)

// CreatedKey is a newly minted key, including its secret. The secret is
// returned only here and never stored.
type CreatedKey struct {
	keys.Key
	Secret string `json:"key"`
}

// Create mints a key for subject in the caller's tenant. Returns ErrInvalid,
// keys.ErrPrincipleNotFound or access.ErrForbidden.
func (s *Service) Create(ctx context.Context, caller tenancy.Caller, subject string) (*CreatedKey, error) {
	if subject == "" {
		return nil, ErrInvalid
	}
	nk, err := auth.GenerateKey()
	if err != nil {
		return nil, err
	}
	k, err := s.Keys.Create(ctx, caller, nk.ID, subject, nk.SecretHash, rule)
	if err != nil {
		return nil, err
	}
	return &CreatedKey{Key: *k, Secret: nk.Full}, nil
}

// Revoke revokes a key in the caller's tenant. Returns keys.ErrNotFound (also
// for another tenant's key or an already-revoked one) or access.ErrForbidden.
func (s *Service) Revoke(ctx context.Context, caller tenancy.Caller, id string) error {
	return s.Keys.Revoke(ctx, caller, id, rule)
}
