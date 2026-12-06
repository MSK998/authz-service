-- name: CreateAPIKey :exec
INSERT INTO api_key(id, tenant_id, subject, secret_hash, created_at)
VALUES(?, ?, ?, ?, ?);

-- Unscoped by tenant on purpose: this is how the auth middleware discovers
-- which tenant a presented key belongs to. Nothing else may use it.
-- name: GetAPIKeyForAuth :one
SELECT id, tenant_id, subject, secret_hash, revoked_at
FROM api_key
WHERE id = ?;

-- name: ListAPIKeysBySubject :many
SELECT id, tenant_id, subject, created_at, revoked_at
FROM api_key
WHERE tenant_id = ? AND subject = ?
ORDER BY created_at, id;

-- The tenant filter is redundant after KeyStore.Revoke's tenant-scoped lookup
-- (id is a global key) but stays as defence in depth; see EQUIVALENT in
-- scripts/tenant_filter_sweep.py.
-- name: RevokeAPIKey :execrows
UPDATE api_key
SET revoked_at = ?
WHERE tenant_id = ? AND id = ? AND revoked_at IS NULL;

-- name: GetAPIKey :one
SELECT id, subject, created_at, revoked_at
FROM api_key
WHERE tenant_id = ? AND id = ?;
