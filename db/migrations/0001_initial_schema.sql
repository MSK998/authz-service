-- +goose up
CREATE TABLE IF NOT EXISTS tenant (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS principle (
  tenant_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_id, subject),
  FOREIGN KEY (tenant_id) REFERENCES tenant (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS permission (
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenant (id) ON DELETE CASCADE
);

-- Both foreign keys include tenant_id, so a principle can only ever be linked
-- to a permission that belongs to the same tenant.
CREATE TABLE IF NOT EXISTS principle_permission (
  tenant_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  permission TEXT NOT NULL,
  PRIMARY KEY (tenant_id, subject, permission),
  FOREIGN KEY (tenant_id, subject) REFERENCES principle (tenant_id, subject) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, permission) REFERENCES permission (tenant_id, name) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS api_key (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  secret_hash BLOB NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at TIMESTAMP,
  FOREIGN KEY (tenant_id, subject) REFERENCES principle (tenant_id, subject) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS api_key_principle ON api_key (tenant_id, subject);

-- +goose down
DROP TABLE api_key;
DROP TABLE principle_permission;
DROP TABLE permission;
DROP TABLE principle;
DROP TABLE tenant;
