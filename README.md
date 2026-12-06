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

## Running with Docker

Build and start the service. On a fresh volume the container bootstraps the
root tenant automatically and logs the first API key exactly once:

```sh
docker compose up -d --build
docker compose logs authz   # copy the "first API key" line, it is not shown again
```

The API is then reachable at `http://127.0.0.1:9876` with that key as
`X-API-Key`. Data persists in the `authz-data` volume across restarts and
rebuilds.

If the key is lost, issue a recovery key for the root admin:

```sh
docker compose run --rm authz bootstrap -new-key -db=/data/store.db
```

> [!WARNING]
> The root key appears in `docker compose logs` on the container's first
> start. Treat that log as a secret: if you ship logs to an aggregator,
> scrub the line or rotate the key (`bootstrap -new-key`, then revoke the
> old one via `DELETE /keys/{id}`).

Without Docker, the same behaviour is available via flags:
`go run ./cmd/api -bootstrap` (off by default, so plain `go run ./cmd/api`
is unchanged).

## Telemetry

The service emits OpenTelemetry traces, metrics and logs over OTLP/HTTP.
Export is off unless an endpoint is set, using the standard variables (the
shared `OTEL_EXPORTER_OTLP_ENDPOINT`, or per signal
`OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_ENDPOINT`):

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 go run ./cmd/api
```

`OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_SAMPLER`,
`OTEL_EXPORTER_OTLP_HEADERS` and the rest of the `OTEL_*` variables apply;
`OTEL_SDK_DISABLED=true` turns it off. You get a server span per request
(named by route), child spans per SQL statement (query text only, never
arguments), the standard `http.server.*` and `db.sql.*` metrics, plus
`authz.check.decisions` (by `authz.allowed`) and `authz.auth.failures` (by
`authz.reason`). Logs are one record per request (method, route template,
status, latency, tenant, key ID) plus startup and shutdown, each carrying the
trace and span ID. API keys, request bodies and subjects are never recorded.

Logs always go to stderr as logfmt (with `trace_id`) as well. If you export
logs over OTLP, don't also scrape the container's output into the same Loki,
or every line arrives twice.

### Grafana Alloy -> Tempo, Prometheus, Loki

Point `OTEL_EXPORTER_OTLP_ENDPOINT` at Alloy's OTLP/HTTP port (4318) and
route each signal on:

```alloy
otelcol.receiver.otlp "default" {
  http { endpoint = "0.0.0.0:4318" }
  output {
    traces  = [otelcol.processor.batch.default.input]
    metrics = [otelcol.processor.batch.default.input]
    logs    = [otelcol.processor.batch.default.input]
  }
}

otelcol.processor.batch "default" {
  output {
    traces  = [otelcol.exporter.otlp.tempo.input]
    metrics = [otelcol.exporter.prometheus.default.input]
    logs    = [otelcol.exporter.otlphttp.loki.input]
  }
}

otelcol.exporter.otlp "tempo" {
  client {
    endpoint = "tempo:4317"
    tls { insecure = true }
  }
}

otelcol.exporter.prometheus "default" {
  forward_to = [prometheus.remote_write.default.receiver]
}

prometheus.remote_write "default" {
  endpoint { url = "http://prometheus:9090/api/v1/write" } // needs --web.enable-remote-write-receiver
}

otelcol.exporter.otlphttp "loki" {
  client { endpoint = "http://loki:3100/otlp" }
}
```

