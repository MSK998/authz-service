package store

import (
	"context"

	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/tenancy"
)

// callerPermissions reads the permissions the caller holds right now, with q
// bound to the write's transaction. Policy rules see this rather than
// anything read earlier in the request, so a caller whose permissions are
// being removed concurrently cannot complete one more write with them. A
// caller with no subject (the bootstrap operator) holds nothing.
func callerPermissions(ctx context.Context, q *dql.Queries, c tenancy.Caller) ([]string, error) {
	if c.Subject == "" {
		return nil, nil
	}
	return q.GetPermissionsBySubject(ctx, dql.GetPermissionsBySubjectParams{TenantID: c.TenantID, Subject: c.Subject})
}
