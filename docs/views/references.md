# References

Complete specification for the `views` CoreDNS plugin: Corefile directives, `version: 1` YAML/JSON schemas, webhook HTTP API, Prometheus metrics, CoreDNS metadata, and the RFC 1035 zone generator.

## Corefile Syntax

```corefile
views [ZONES...] {
    config <path|url>
    acls <path|url>
    views <path|url>
    source <name> <path|url> [scopes...]
    source_policy <name|*> <scopes...>
    source_auth <name|base> bearer <token|env:VAR>
    source_tls <name|base> <ca-file> [cert-file key-file]
    reload <duration>
    timeout <duration>
    webhook <addr> [readonly]
    webhook_secret <secret|env:VAR>
    webhook_persist <path>
    fallthrough [ZONES...]
}
```

### Directives

| Directive | Arguments | Default | Description |
| --- | --- | --- | --- |
| `ZONES...` | Optional zone list | Server block origins | Zones handled by this plugin instance. Queries outside these zones pass directly to the next plugin. |
| `config` | `<path\|url>` | None | Base `version: 1` YAML/JSON file or HTTP(S) URL (`base` layer, priority `0`). Cannot be combined with `acls` or `views`. |
| `acls` | `<path\|url>` | None | Split-mode reusable ACL map for `base` layer. Requires `views`. |
| `views` | `<path\|url>` | None | Split-mode ordered list of view specs for `base` layer. Can be used alone or paired with `acls`. |
| `source` | `<name> <path\|url> [scopes...]` | None | Repeatable external pull overlay source (`.yaml`, `.yml`, `.json`, `http://`, or `https://`) with optional least-privilege scopes (default `all`). Layered in declaration order (priorities `100`, `110`, ...). Reserved names: `base`, `webhook`, `*`. |
| `source_policy` | `<name\|*> <scopes...>` | Unconstrained (`all`) | Enforces least-privilege scopes for a named dynamic webhook source, or `*` as the default policy for unlisted dynamic sources. Cannot target `base` or a pull `source` name. |
| `source_auth` | `<name\|base> bearer <token\|env:VAR>` | None | Attaches an `Authorization: Bearer` header when pulling an HTTP(S) source (`base` or a named `source`). |
| `source_tls` | `<name\|base> <ca-file> [cert-file key-file]` | System roots | Configures a custom root CA and optional mTLS client certificate/key (TLS 1.2+) for an HTTPS pull source. |
| `reload` | `<duration>` | `30s` | Periodic polling interval for pull sources (`>= 0`, with +/-10% jitter). Concurrent fetch with `ETag` (`304`) and SHA-256 no-op skip. Set `0s` to disable polling. |
| `timeout` | `<duration>` | `10s` | Per-source HTTP client timeout for remote pull sources (`> 0`). |
| `webhook` | `<addr> [readonly]` | Disabled | TCP listen address for the HTTP webhook server. Passing `readonly` allows `GET` and `POST /v1/reload` while rejecting `PUT`/`PATCH`/`DELETE` with `405 Method Not Allowed`. |
| `webhook_secret` | `<secret\|env:VAR>` | None | Shared secret protecting `/v1/*` and `/reload`. Prefix with `env:` to load from an environment variable. Requires `webhook`. |
| `webhook_persist` | `<path>` | Disabled | Local `.yaml`, `.yml`, or `.json` file where dynamic overlay layers are persisted atomically as `OverlayStore`, keeping base `config` files untouched. Requires writable `webhook` (cannot combine with `readonly`). |
| `fallthrough` | `[ZONES...]` | Disabled | Passes unmatched clients and unmatched hostnames to the next plugin when one is configured; if no next plugin exists (or `fallthrough` is disabled), safely returns authoritative `NXDOMAIN` with an RFC 2308 `SOA` instead of `SERVFAIL`. |

### Source Scope Tokens

Used on `source <name> <path|url> [scopes...]` and `source_policy <name|*> <scopes...>`:

| Token | Permitted Contributions |
| --- | --- |
| `all` | `defaults`, `acls`, `delete_acls`, `views` (`match` + `records`), `delete_views`, `delete_records`. Default when no capability token is given. |
| `defaults` | `defaults.ttl` only. |
| `acls` | `acls` and `delete_acls` only. |
| `records` | `views[].records` and `delete_records` on views already defined in lower layers (cannot set `match`, create views, or delete views). |
| `match` | `views[].match`, creating views, and `delete_views` (cannot modify `records` unless `records` is also granted). |
| `views` | Shorthand for `match` + `records` (all view/record fields and view/record deletions; no `acls` or `defaults`). |
| `view:<name>` | Repeatable filter limiting view/record changes to the named view(s). |
| `zone:<domain>` | Repeatable filter limiting record names and `delete_records` names to `<domain>` or its subdomains (checked on DNS label boundaries). |

### Setup Validation Rules

- Only one `views` block is permitted per server block.
- At least one source must be configured: `config`, `views` (with optional `acls`), `source`, or `webhook`.
- `config` cannot be combined with `acls` or `views`.
- `acls` cannot be configured without `views`.
- `source` names must be unique and cannot use reserved names `base`, `webhook`, or `*`.
- `source_policy` cannot conflict with a pull `source` name (declare pull scopes on `source` directly) and requires at least one scope token.
- `webhook_persist` requires `webhook` and an explicit local `.yaml`, `.yml`, or `.json` file path.
- `webhook_secret env:VAR` fails startup if `VAR` is unset or empty.

---

## YAML / JSON Configuration Schema (`version: 1`)

YAML (`application/yaml`) and JSON (`application/json`) share the exact same schema and field names, decode with strict unknown-field validation (`KnownFields` / `DisallowUnknownFields`), and round-trip losslessly.

Standalone JSON Schema (Draft 2020-12) snapshots live under `schemas/v1/` for editor autocomplete and CI validation (verified against Go struct tags by `TestJSONSchemas_ValidAndMatchGoStructs`):

| Schema File | Applies To |
| --- | --- |
| [schemas/v1/config.schema.json](../../schemas/v1/config.schema.json) | `config` files, `GET`/`PUT /v1/config` |
| [schemas/v1/layer.schema.json](../../schemas/v1/layer.schema.json) | Corefile `source` pull feeds, `GET`/`PUT /v1/sources/{name}` |
| [schemas/v1/patch.schema.json](../../schemas/v1/patch.schema.json) | `PATCH /v1/views/{name}/records` |

Optional `"$schema"` keys in JSON documents (and `# yaml-language-server: $schema=...` comments in YAML) are accepted without triggering unknown-field errors.

### Unified Configuration (`Config`)

Used by `config`, `GET /v1/config`, `PUT /v1/config`, and `webhook_persist <path>`:

```yaml
version: 1

defaults:
  ttl: 300

acls:
  dc1-lan:
    - 192.168.1.0/24
    - 192.168.2.0/24
  dc2-net:
    - 10.10.0.0/16

views:
  - name: dc1
    match:
      acls: [dc1-lan]
      prefixes:
        - 172.18.0.0/16
        - 10.10.1.50        # single IP normalized to 10.10.1.50/32
    records:
      - name: db.example.internal
        type: CNAME
        value: db-dc1.example.internal
      - name: api.example.internal
        ttl: 60
        type: A
        values:
          - 100.64.1.10
          - 100.64.1.11
      - name: env.example.internal
        type: TXT
        value: dc=dc1

  - name: default
    match:
      prefixes:
        - 0.0.0.0/0
        - ::/0
    records:
      - name: env.example.internal
        type: TXT
        value: dc=default
```

### Top-Level Fields (`Config`)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `version` | `int` | No | Schema version. Defaults to `1` when omitted; values other than `1` are rejected. |
| `defaults.ttl` | `uint32` | No | Default TTL in seconds inherited by records omitting `ttl`. Defaults to `300`. |
| `defaults.fallback_view` | `string` | No | Optional baseline view name inherited by views that do not override a queried hostname (must reference an existing view). |
| `defaults.ns` | `[]string` | No | Authoritative apex nameservers returned for apex `NS` queries when no explicit `NS` RRset exists in the view chain (defaults to `defaults.soa.mname`). |
| `defaults.soa` | `SOAConfig` | No | Optional RFC 1035/2308 SOA overrides (`mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `negative_ttl`). Serial precedence: explicit `serial` > snapshot Unix timestamp > `1`. |
| `acls` | `map[string][]string` | No | Reusable named CIDR/IP groups referenced by `views[].match.acls`. |
| `views` | `[]ViewSpec` | No | Ordered list of split-horizon views. Order breaks equal-length CIDR ties. |

### View Spec (`ViewSpec`)

Used inside `Config.views`, split `views` files (`[]ViewSpec`), and `/v1/views` endpoints:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `name` | `string` | Yes | Unique view identifier. Must be non-empty. |
| `fallback` | `string` | No | Optional per-view fallback view name overriding `defaults.fallback_view`. Must reference an existing view without forming a cycle. |
| `match.acls` | `[]string` | No | Names of top-level ACLs in `acls`. Unknown ACL names fail validation. |
| `match.prefixes` | `[]string` | No | Inline IPv4/IPv6 CIDR blocks or single IP addresses. Normalized to masked prefixes. |
| `records` | `[]RecordSpec` | No | List of DNS RRsets served for this view. |

### RRset Spec (`RecordSpec`)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `name` | `string` | Yes | Domain name (normalized to lowercase FQDN with trailing dot). Supports RFC 4592 leftmost wildcard (`*.svc.example.internal`); mid-label wildcards are rejected. Write zone apex (`@`) using the zone's explicit FQDN. |
| `ttl` | `uint32` | No | RRset TTL in seconds. Inherits `defaults.ttl` (default `300`) when omitted or `0`. |
| `type` | `string` | Yes | Case-insensitive DNS RR type: `A`, `AAAA`, `CNAME`, `TXT`, or `NS`. |
| `value` | `string` | Conditional | Single record value. Mutually exclusive with `values`. |
| `values` | `[]string` | Conditional | Multiple record values sharing `ttl` (RFC 2181 RRset). Mutually exclusive with `value`. |

Duplicate `(name, type)` entries within the same view are rejected; combine multiple records using `values`.

### Layer / Overlay Schema (`Layer`)

Used by Corefile `source <name> <path|url>`, `GET`/`PUT /v1/sources/{name}`, Go `Source` providers, and `OverlayStore.layers` (persisted by `webhook_persist`):

`Layer` accepts all fields of `Config` (`version`, `defaults`, `acls`, `views`) plus optional layering metadata and explicit tombstones:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `priority` | `int` | `100+` (pull) / `1000` (dynamic) | Merge order (ascending; higher priority overrides lower; layer name breaks ties). |
| `delete_acls` | `[]string` | None | Named ACLs to remove from lower layers before applying this layer's `acls`. |
| `delete_views` | `[]string` | None | Views to remove from lower layers before applying this layer's `views`. |
| `delete_records` | `map[string][]RecordDeleteSpec` | None | Per-view RRsets to remove from lower layers before applying this layer's `views[].records`. |

When a `Layer` defines a `views[]` entry whose `name` already exists in a lower layer and leaves `match` empty, it inherits the lower layer's `match` rules and merges only its `records` by `(name, type)`.

### Scoped Payload Formats

Complete runnable examples are also kept in [config.example.yaml](../../config.example.yaml). Each scope enforces exact field permissions during `MergeLayersWithScopes`:

| Scope | Allowed Fields | Rejected Fields (`ErrScopeViolation`) |
| --- | --- | --- |
| `acls` | `version`, `acls`, `delete_acls` | `defaults`, `views`, `delete_views`, `delete_records` |
| `records` | `version`, `views[].records` (existing views only), `delete_records` | `defaults`, `acls`, `delete_acls`, `views[].match`, `delete_views`, creating new views |
| `match` | `version`, `views[].match`, creating views, `delete_views` | `defaults`, `acls`, `delete_acls`, `views[].records`, `delete_records` |
| `views` | `version`, `views` (`match` + `records`), `delete_views`, `delete_records` | `defaults`, `acls`, `delete_acls` |
| `defaults` | `version`, `defaults` | `acls`, `delete_acls`, `views`, `delete_views`, `delete_records` |
| `all` | All `Layer` fields | None (still subject to `view:` / `zone:` filters if specified) |

Minimal payload examples per scope:

```yaml
# Scope: acls (NetOps / IPAM feed)
version: 1
acls:
  dc1-lan:
    - 192.168.1.0/24
    - 192.168.2.0/24
delete_acls:
  - old-subnet
```

```yaml
# Scope: records view:dc1 zone:svc.example.internal (Service Catalog feed)
version: 1
views:
  - name: dc1
    records:
      - name: payments.svc.example.internal
        ttl: 30
        type: A
        values:
          - 100.64.1.40
          - 100.64.1.41
delete_records:
  dc1:
    - name: legacy.svc.example.internal
      type: A
```

```yaml
# Scope: views (View Admin feed)
version: 1
views:
  - name: canary
    match:
      prefixes:
        - 192.168.99.0/24
    records:
      - name: api.svc.example.internal
        ttl: 30
        type: A
        value: 100.64.99.10
```

```yaml
# Scope: defaults (Global TTL policy feed)
version: 1
defaults:
  ttl: 120
```

### Persisted Overlay Store Schema (`OverlayStore`)

Written atomically to `<path>` when `webhook_persist <path>` is configured:

```yaml
version: 1
layers:
  - name: deploy-bot
    priority: 1000
    kind: dynamic
    updated_at: 2026-12-29T15:30:00Z
    version: 1
    views:
      - name: dc1
        records:
          - name: api.svc.example.internal
            ttl: 60
            type: A
            value: 100.64.1.200
```

### Supported DNS Record Types

| Type | Value Validation & Normalization | Multiple `values` Allowed |
| --- | --- | --- |
| `A` | Valid IPv4 address (IPv4-mapped IPv6 unmapped automatically). | Yes |
| `AAAA` | Valid IPv6 address (rejects pure IPv4 and IPv4-mapped IPv6). | Yes |
| `CNAME` | Non-empty non-wildcard domain name, normalized to lowercase FQDN with trailing dot. Forbidden at zone apex (RFC 1034). | No (RFC 1034 exclusive: single target only, cannot coexist with other RR types on the same name in a view) |
| `TXT` | Exact string preserved (no lowercasing or trailing dot). Automatically split into 255-byte character strings per RFC 1035. | Yes |
| `NS` | Non-empty non-wildcard nameserver FQDN, normalized to lowercase with trailing dot. | Yes |

---

## Webhook HTTP API

### Transport Limits, Headers, and Content Negotiation

- **Max request body size**: `4 MiB` (`413 Request Entity Too Large` if exceeded).
- **Timeouts**: `10s` read timeout, `10s` write timeout, `60s` idle timeout.
- **Request decoding**: Validates `Content-Type` via RFC media-type parsing. Accepts `application/json` (and `*+json`), `application/yaml` (`text/yaml`, `application/x-yaml`, `*+yaml`), or empty `Content-Type` (auto-detected). Any other explicit `Content-Type` returns `415 Unsupported Media Type`. Unknown fields are rejected identically in both JSON and YAML.
- **Response encoding**: Negotiated by `?format=json|yaml` query parameter first, then RFC 9110 `Accept` quality weights (`q=`), defaulting to `application/json; charset=utf-8`. Responses include `Vary: Accept`.
- **Dynamic layer targeting**: Mutating `/v1/config`, `/v1/acls*`, and `/v1/views*` endpoints accept optional `?source=<name>` query parameter or `X-Views-Source: <name>` header (default: `webhook`). Pull-managed layer names (`base` and configured `source` names) cannot be mutated dynamically (`400 Bad Request`).
- **Snapshot response headers**: All `GET /v1/*` responses include `X-Views-Snapshot-Version`, `X-Views-Source`, and `X-Views-Updated-At` (RFC 3339), keeping `GET /v1/config` directly round-trip compatible with `PUT /v1/config`.

### Authentication

When `webhook_secret` is configured, `/healthz` stays unauthenticated and all other endpoints require one of:

- `Authorization: Bearer <secret>` (constant-time comparison)
- `X-Views-Signature-256: sha256=<hex>` (HMAC-SHA256 of the raw request body using `<secret>`)

Invalid or missing credentials return `401 Unauthorized` with `{"error":"unauthorized"}`.

### Endpoints

| Method & Path | Auth | Request Body | Success Response | Description |
| --- | --- | --- | --- | --- |
| `GET /healthz` | None | None | `200 OK` (`healthResponse`) | Liveness/readiness status, active snapshot `version`, `updated_at`, `source`, and counts (`sources`, `acls`, `views`, `records`). |
| `GET /v1/config` | Required if secret set | None | `200 OK` (`Config`) | Returns the effective merged `Config` (round-trip compatible with `PUT /v1/config`). |
| `PUT /v1/config` | Required if secret set | `Config` (YAML/JSON) | `200 OK` (`mutationResponse`) | Replaces the target dynamic layer (`?source=<name>`, default `webhook`) with `Config`. |
| `GET /v1/sources` | Required if secret set | None | `200 OK` (`[]SourceSummary`) | Lists all active layers (pull and dynamic) in effective merge order. |
| `GET /v1/sources/{name}` | Required if secret set | None | `200 OK` (`Layer`) / `404` | Returns the raw `Layer` for a single pull or dynamic source. |
| `PUT /v1/sources/{name}` | Required if secret set | `Layer` (YAML/JSON) | `200 OK` (`mutationResponse`) / `400` | Creates or replaces a named dynamic overlay layer (`400` if `{name}` is a pull source). |
| `DELETE /v1/sources/{name}` | Required if secret set | None | `200 OK` / `400` / `404` | Removes a named dynamic overlay layer, reverting its overrides (`400` if pull source). |
| `GET /v1/acls` | Required if secret set | None | `200 OK` (`map[string][]string`) | Lists all effective named ACLs. |
| `PUT /v1/acls` | Required if secret set | `map[string][]string` | `200 OK` (`mutationResponse`) | Replaces ACLs owned by the target dynamic layer. |
| `PUT /v1/acls/{name}` | Required if secret set | `[]string` or `{"prefixes": [...]}` | `200 OK` (`mutationResponse`) | Upserts a single named ACL into the target dynamic layer. |
| `DELETE /v1/acls/{name}` | Required if secret set | None | `200 OK` / `404` / `409 Conflict` | Removes an unreferenced ACL (recording a `delete_acls` tombstone if present in a lower layer; `409` if still referenced). |
| `GET /v1/views` | Required if secret set | None | `200 OK` (`[]ViewSpec`) | Lists all effective views in declaration order. |
| `PUT /v1/views` | Required if secret set | `[]ViewSpec` | `200 OK` (`mutationResponse`) | Replaces views owned by the target dynamic layer. |
| `GET /v1/views/{name}` | Required if secret set | None | `200 OK` (`ViewSpec`) / `404` | Returns a single effective view by name. |
| `PUT /v1/views/{name}` | Required if secret set | `ViewSpec` (`name` optional if matching path) | `200 OK` (`mutationResponse`) | Upserts a single view into the target dynamic layer. |
| `DELETE /v1/views/{name}` | Required if secret set | None | `200 OK` / `404 Not Found` | Deletes a view (recording a `delete_views` tombstone if present in a lower layer). |
| `PATCH /v1/views/{name}/records` | Required if secret set | `RecordPatch` (see below) | `200 OK` / `400` / `404 Not Found` | Applies surgical RRset `upsert`/`delete` into the target dynamic layer on an existing view (inheriting base `match`). |
| `POST /v1/reload` (`POST /reload`) | Required if secret set | None | `200 OK` / `400` / `502` | Reloads all pull sources (or a single pull source via `?source=<name>`) and re-merges active dynamic overlays. |

### `RecordPatch` Schema (`PATCH /v1/views/{name}/records`)

```json
{
  "upsert": [
    {
      "name": "api.example.internal",
      "ttl": 60,
      "type": "A",
      "values": ["100.64.1.10", "100.64.1.11"]
    }
  ],
  "delete": [
    {
      "name": "web.example.internal",
      "type": "CNAME"
    },
    {
      "name": "legacy.example.internal"
    }
  ]
}
```

- Every `(name, type)` present in `upsert` replaces the existing RRset with that `(name, type)` in the target view.
- Every entry in `delete` removes the matching `(name, type)` RRset, or all RRsets for `name` when `type` is omitted.
- Returns `404 Not Found` if `{name}` does not exist, preventing accidental orphan views.

### Standard Source Summary, Mutation, and Error Responses

Source summary (`GET /v1/sources` item):

```json
{
  "name": "catalog",
  "kind": "pull",
  "priority": 110,
  "scopes": ["records", "view:dc1", "zone:svc.example.internal."],
  "digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "healthy": true,
  "last_success": "2026-12-29T15:30:00Z",
  "updated_at": "2026-12-29T15:30:00Z",
  "acls": 0,
  "views": 1,
  "records": 2
}
```

Mutation response (`200 OK`):

```json
{
  "status": "updated",
  "version": 4,
  "updated_at": "2026-12-29T15:30:00Z",
  "source": "deploy-bot",
  "sources": 3,
  "acls": 2,
  "views": 2,
  "records": 5
}
```

Error response (`400`, `401`, `403`, `404`, `405`, `409`, `413`, `415`, `500`, `502`):

- `403 Forbidden` is returned whenever a webhook mutation violates its `source_policy` (`ErrScopeViolation`).
- `405 Method Not Allowed` is returned for `PUT`/`PATCH`/`DELETE` when `webhook ... readonly` is enabled.
- `415 Unsupported Media Type` is returned when `Content-Type` is neither JSON nor YAML.

```json
{
  "error": "views[0] (dc1) match.acls[0]: unknown ACL \"missing\""
}
```

---

## Prometheus Metrics

All metrics use CoreDNS's standard `coredns` namespace and `views` subsystem:

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `coredns_views_requests_total` | Counter | `server`, `view`, `rcode` | Total DNS responses written by `views` (`view` is empty when unmatched and `fallthrough` is disabled). |
| `coredns_views_reload_timestamp_seconds` | Gauge | None | Unix timestamp (seconds) of the last successful reload or webhook update. |
| `coredns_views_reload_errors_total` | Counter | None | Total failed configuration reloads from pull sources. |
| `coredns_views_snapshot_version` | Gauge | None | Monotonically increasing version number of the active snapshot (unchanged on no-op reloads). |
| `coredns_views_sources_total` | Gauge | `kind` | Number of active configuration layers by kind (`pull` or `dynamic`). |
| `coredns_views_source_healthy` | Gauge | `source`, `kind` | Health status per source (`1` = healthy, `0` = unhealthy or quarantined). |
| `coredns_views_source_last_success_timestamp_seconds` | Gauge | `source`, `kind` | Unix timestamp of the last successful refresh or update per source. |
| `coredns_views_source_errors_total` | Counter | `source` | Counter of fetch, parse, validation, or scope errors per source. |
| `coredns_views_acls_total` | Gauge | None | Number of reusable named ACL groups in the active snapshot. |
| `coredns_views_views_total` | Gauge | None | Number of views in the active snapshot. |
| `coredns_views_records_total` | Gauge | `view` | Number of DNS resource records configured per view. |

---

## CoreDNS Metadata

When CoreDNS's `metadata` plugin is enabled in the server block, `views` publishes:

| Key | Value |
| --- | --- |
| `views/name` | Name of the view matched for the request's client IP, or empty string `""` if no view matched. |

---

## Zone File Generator (`Origin` & `cmd/seeds`)

The root package exports `Origin`, `SOA`, and `Record` for rendering RFC 1035 master zone files atomically via `Origin.Render(dir string) error`.

- Output path: `<dir>/db.<origin>` (trailing dot stripped from `<origin>`).
- `A` and `AAAA` values are written verbatim.
- `TXT` values are quoted with `strconv.Quote`.
- `NS`, `CNAME`, and SOA `MName`/`RName` values are normalized to lowercase FQDNs.
- CLI flags for `cmd/seeds`:
  - `-out <dir>` (default `./zones`): destination directory for generated zone files.
