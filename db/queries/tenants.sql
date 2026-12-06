-- name: CreateTenant :exec
INSERT INTO tenant(id, name, created_at)
VALUES(?, ?, ?);

-- name: GetTenant :one
SELECT id, name, created_at
FROM tenant
WHERE id = ?;
