-- One row per grant, plus one row with a NULL permission for a principle with
-- no grants. Ordered so rows for the same principle are adjacent.
-- name: ListPrinciplesWithPermissions :many
SELECT p.subject, p.created_at, pp.permission
FROM principle p
LEFT JOIN principle_permission pp
  ON pp.tenant_id = p.tenant_id AND pp.subject = p.subject
WHERE p.tenant_id = ?
ORDER BY p.subject, pp.permission;

-- name: GetPrincipleBySubject :one
SELECT subject, created_at
FROM principle
WHERE tenant_id = ? AND subject = ?;

-- name: GetPermissionsBySubject :many
SELECT permission
FROM principle_permission
WHERE tenant_id = ? AND subject = ?
ORDER BY permission;

-- name: CreatePrinciple :exec
INSERT INTO principle(tenant_id, subject, created_at)
VALUES(?, ?, ?);

-- name: CreatePermission :exec
INSERT INTO permission(tenant_id, name, created_at)
VALUES(?, ?, ?);

-- name: GrantPermission :exec
INSERT INTO principle_permission(tenant_id, subject, permission)
VALUES(?, ?, ?);

-- name: PermissionExists :one
SELECT EXISTS(SELECT 1 FROM permission WHERE tenant_id = ? AND name = ?);

-- name: DeletePrincipleGrants :exec
DELETE FROM principle_permission
WHERE tenant_id = ? AND subject = ?;

-- Cascades: removes the principle's grants and API keys.
-- name: DeletePrinciple :execrows
DELETE FROM principle
WHERE tenant_id = ? AND subject = ?;

-- name: HasPermission :one
SELECT EXISTS(
  SELECT 1 FROM principle_permission
  WHERE tenant_id = ? AND subject = ? AND permission = ?
);
