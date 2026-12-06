authz-service is a simple tenant aware authorisation system that can manage external and internal identity permissions. 

authz-service can be useful for instantanious transactional permissions allowing you or your systems to change and update permissions in real time while actions and requests continue to flow. 

## authz-service is not an identity service
`authz-service` is designed to work alongside your identity provider, not replace it.

## How it works
Authz service includes some system and platform permissions

### System permissions
There are several system level permissions that admins will have full access to: 
- `authz:check`
- `authz:keys:write`
- `authz:permissions:read`
- `authz:permissions:write`
- `authz:principles:read`
- `authz:principles:write`

> [!WARNING]
These permissions allow direct modification of keys, permissions, and principles. Always operate on the principle of least priviledge and do not expose priviledged keys.


#### `authz:check`
The permission that most of your operational systems will be utilising. This allows a caller compare a principle and permission and get an authorititive answer on permissions within its tenant.

#### `authz:keys:write`
Allows the caller to create authz api keys within its tenant.

> [!NOTE]
This is considered an admin permission and should not be attached a principle that is not directly managing access to the authz system.

#### `authz:permissions:read`
Allows the caller to read any created permission within its tenant.

#### `authz:permissions:write`
Allows the caller to create a new permission within its tenant

#### `authz:principles:read`
Allows the caller to read any created principle and their permissions within its tenant

#### `authz:principles:write`
Allows the caller to create and modify any principle, and its permissions within its tenant. 

### Platform Permissions
These are platform level permissions and belong to the root tenant (the operator of this service) only.

- `platform:tenants:write`

#### `platform:tenants:write`
This allows the root tenant to create new tenants, the root tenant is the operators tenant and should not be shared with external integrations. 

## API
The API surface is fairly straightforward and simple to grasp:

# Endpoints
Every endpoint is authenticated by an API key (`X-API-Key: az_<id>_<secret>`) and requires the permission shown.

## Principles
- `GET /principles` (`authz:principles:read`) - List the tenant's principles
- `GET /principles/{subject}` (`authz:principles:read`) - Retrieve a principle and its permissions
- `POST /principles` (`authz:principles:write`) - Create a principle with permissions
- `PUT /principles/{subject}` (`authz:principles:write`) - Replace a principle's permission set
- `DELETE /principles/{subject}` (`authz:principles:write`) - Delete a principle (and its keys)

Every principles endpoint that returns a principle (both GETs, POST, PUT) returns the same object; the list returns an array of them. `permissions` is always present, sorted by name, and `[]` when there are none:
```json
{"subject": "alice", "permissions": ["statements:read"], "created_at": "2026-12-04T10:00:00Z"}
```
Create takes `{"subject": "alice", "permissions": ["statements:read"]}`; `permissions` is optional. Replace takes `{"permissions": [...]}`.

## Permissions
- `GET /permissions` (`authz:permissions:read`) - List the tenant's permissions
- `POST /permissions` (`authz:permissions:write`) - Define a permission
- `DELETE /permissions/{name}` (`authz:permissions:write`) - Delete a permission (revokes it from everyone)

## Keys
- `POST /keys` (`authz:keys:write`) - Create a key for a principle (secret shown once)
- `DELETE /keys/{id}` (`authz:keys:write`) - Revoke a key

## Check
- `POST /check` (`authz:check`) - Does a subject hold a permission? `{subject, permission}` -> `{allowed}`. Answers within the caller's tenant; unknown subject/permission is a deny; errors are 500, never an allow.

## Platform (root tenant only)
- `POST /tenants` (`platform:tenants:write`) - Create a customer tenant with its first admin principle and key (key shown once)
