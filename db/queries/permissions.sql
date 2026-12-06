-- name: ListPermissions :many
SELECT name, created_at
FROM permission
WHERE tenant_id = ?
ORDER BY name;

-- Cascades: removes every grant of this permission within the tenant.
-- name: DeletePermission :execrows
DELETE FROM permission
WHERE tenant_id = ? AND name = ?;
