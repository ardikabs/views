# User Guides

This guide covers day-to-day configuration patterns, DNS resolution rules, webhook automation, and operational practices for running `views` in production.

## Configuration Sources

`views` supports five ways to feed configuration into CoreDNS. Pick the mode that matches how your network subnets and DNS records are owned.

### 1. Unified Single-File Model (`config`)

Manage `defaults`, reusable `acls`, and ordered `views` inside one `version: 1` YAML or JSON document:

```corefile
example.internal {
    views {
        config views.yaml
        reload 30s
        fallthrough
    }
    file zones/db.example.internal example.internal
}
```

Example `views.yaml`:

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

  - name: dc2
    match:
      acls: [dc2-net]
    records:
      - name: db.example.internal
        type: CNAME
        value: db-dc2.example.internal
```

`config` is mutually exclusive with `acls` and `views`.

### 2. Split Model (`acls` + `views`)

Separate reusable CIDR definitions from view definitions when a network team owns subnet inventories (`acls.yaml`) and service teams own view rules (`views-list.yaml`):

```corefile
example.internal {
    views {
        acls acls.yaml
        views views-list.yaml
        reload 30s
        fallthrough
    }
    file zones/db.example.internal example.internal
}
```

`acls.yaml` is a map of ACL name to CIDR list; `views-list.yaml` is a YAML list of `ViewSpec` entries. If your views only use inline `match.prefixes`, you can omit `acls` and configure only `views views-list.yaml`. You can also mix local files and HTTP(S) URLs.

### 3. Remote HTTP Pull Sources

Point `config`, `acls`, or `views` at an HTTP(S) endpoint returning YAML or JSON:

```corefile
example.internal {
    views {
        config https://dns-registry.internal/v1/views.yaml
        reload 15s
        timeout 5s
        fallthrough
    }
}
```

If the remote server returns a non-2xx status, times out, or returns invalid configuration (such as an unknown ACL reference or malformed CIDR), `views` logs the error, increments `coredns_views_reload_errors_total`, and continues serving the previous validated snapshot.

### 4. Data-Plane Pull Architecture with Enforced Scopes (`source`)

A primary deployment model for `views` is running CoreDNS strictly as a **DNS data plane**: external control planes never push directly into CoreDNS or manage Corefile syntax. Instead, each control plane publishes its own minimal YAML or JSON document over HTTP(S) (or a mounted file), and CoreDNS pulls, validates, enforces least-privilege scopes, and merges them atomically:

```text
  GitOps Base Config     ──▶  base    (priority 0)     [all]
  NetOps IPAM Control    ──▶  netops  (priority 100)   [acls]
  Service Catalog API    ──▶  catalog (priority 110)   [records, view:dc1, zone:svc.example.internal.]
                                │
                                ▼
               CoreDNS Data Plane (views plugin)
         MergeLayersWithScopes() -> atomic Snapshot
```

Pure pull-only data-plane Corefile (no webhook listener required):

```corefile
example.internal {
    views {
        config config.example.yaml
        source netops  https://netops.internal/acls.yaml    acls
        source catalog https://catalog.internal/records.yaml records view:dc1 zone:svc.example.internal
        reload 30s
        timeout 5s
        fallthrough
    }
    file zones/db.example.internal example.internal
}
```

#### Payload Format per Scope

Each external control plane only needs to publish the fields inside its granted scope (also shown in [config.example.yaml](../../config.example.yaml)):

- **`acls` scope (NetOps / IPAM feed)**: may only set `acls` and `delete_acls`. Any `views`, `records`, or `defaults` in the payload causes the reload to fail and preserves the previous known-good snapshot.
  ```yaml
  version: 1
  acls:
    dc1-lan:
      - 192.168.1.0/24
      - 192.168.2.0/24
      - 192.168.3.0/24
    office-vpn:
      - 10.250.0.0/16
  delete_acls:
    - deprecated-subnet
  ```
- **`records` scope (Service Catalog / CI-CD feed)**: may only contribute `views[].records` and `delete_records` on views already defined by lower layers. Cannot modify `acls`, `defaults`, `views[].match`, or create/delete views. Combine with `view:<name>` and `zone:<domain>` (checked on exact DNS label boundaries, so `zone:svc.example.internal` allows `api.svc.example.internal.` and rejects `api.evilsvc.example.internal.`).
  ```yaml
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
- **`views` scope (View Admin feed)**: may manage `views` (`match` + `records`), `delete_views`, and `delete_records`, without touching `acls` or `defaults`.
  ```yaml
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
- **`defaults` scope (Global TTL policy feed)**: may only set `defaults.ttl`.
  ```yaml
  version: 1
  defaults:
    ttl: 120
  ```

Layers merge deterministically by priority ascending, then layer name ascending:

1. `base` (priority `0`): loaded from `config` or `acls` + `views`.
2. Pull `source` overlays (priorities `100`, `110`, `120`, ... in Corefile declaration order).
3. Dynamic webhook overlays (default priority `1000`, customizable per layer via `priority`), if `webhook` is also enabled.

Refreshing `base` or any pull `source` during periodic `reload` preserves all active dynamic overlays automatically. If any pull source fails or violates its scope, CoreDNS logs the error, increments `coredns_views_reload_errors_total`, and keeps serving the previous validated snapshot.

### Enforcing Scopes on Webhook Callers (`source_policy`)

Apply the same guardrails to dynamic webhook callers with `source_policy <name|*> <scopes...>`:

```corefile
views {
    config config.example.yaml
    webhook :8053
    webhook_secret env:VIEWS_WEBHOOK_SECRET
    source_policy netops-push acls
    source_policy *           records view:dc1 zone:svc.example.internal
    fallthrough
}
```

- Exact source names (`netops-push`) take precedence over the wildcard `*` default policy.
- Any webhook request that attempts to mutate a section, view, or DNS zone outside its policy returns `403 Forbidden` without changing live DNS.

### 5. Webhook-Only Mode (External Seeding)

Omit `config`, `acls`, `views`, and `source` when an external controller, CI pipeline, or service discovery system seeds and mutates configuration over HTTP:

```corefile
example.internal {
    views {
        webhook :8053
        webhook_secret env:VIEWS_WEBHOOK_SECRET
        webhook_persist /var/lib/coredns/overlays.yaml
        fallthrough
    }
    file zones/db.example.internal example.internal
}
```

In webhook-only mode, CoreDNS starts immediately in a ready state (restoring `/var/lib/coredns/overlays.yaml` if present) and serves updated records as soon as a caller pushes configuration.

## Deterministic Client Matching

Every CIDR prefix referenced through `match.acls` or declared inline in `match.prefixes` is parsed with Go's `net/netip` package and sorted into a deterministic table whenever a snapshot is built:

1. **Longest prefix length wins.** A `/32` host entry beats `/24`, which beats `/16`, which beats `/8`, which beats `/0`. The same rule applies to IPv6 (`/128` down to `/0`).
2. **View declaration order breaks equal-length ties.** Because `views` is an ordered list, if two views match the client with the same prefix length (for example, both match a `/24`), the view listed earlier in `views` wins.
3. **Single IP shorthand is accepted.** Writing `10.10.1.50` without a mask is normalized to `10.10.1.50/32` (or `/128` for IPv6).
4. **Dual-stack IPv4-mapped IPv6 addresses are unmapped.** A client arriving as `::ffff:192.168.1.42` matches `192.168.1.0/24`.
5. **ACL references are strictly validated.** Referencing a misspelled ACL name in `match.acls` fails validation immediately; deleting an ACL still referenced by a view via the webhook returns `409 Conflict`.

### Defining a Catch-All Default View and Baseline Fallback Inheritance

Because `/0` has prefix length `0`, adding a `default` view matching `0.0.0.0/0` and `::/0` automatically sorts after all specific subnets. Setting `defaults.fallback_view: default` (or per-view `fallback: <view-name>`) lets every specific view inherit shared baseline records from `default` without duplicating them or running CoreDNS's `file` plugin:

```yaml
version: 1
defaults:
  ttl: 300
  fallback_view: default
  ns:
    - ns1.example.internal
    - ns2.example.internal
  soa:
    mname: ns1.example.internal
    rname: hostmaster.example.internal
    serial: 2026123001
    negative_ttl: 60

views:
  - name: dc1
    match:
      prefixes:
        - 192.168.1.0/24
    records:
      - name: db.example.internal       # overrides default for dc1 only
        type: A
        value: 100.64.1.100

  - name: default
    match:
      prefixes:
        - 0.0.0.0/0
        - ::/0
    records:
      - name: example.internal          # zone apex ("@") A record
        type: A
        value: 100.64.0.10
      - name: ntp.example.internal      # inherited by dc1 automatically
        type: A
        value: 100.64.0.123
```

When a `dc1` client queries `ntp.example.internal`, `views` resolves it from `default`. When a `dc1` client queries `db.example.internal AAAA` (where `dc1` only defines `db` as `A`), `views` stops at `dc1` and returns authoritative `NODATA` so `default` never leaks across overridden hostnames. Fallback cycles are rejected during validation.

## DNS Resolution Rules and `fallthrough`

### RRsets (`value` vs `values`) and `defaults.ttl`

Each entry in `records` defines one RFC 2181 RRset for a `(name, type)` pair inside a view:

- Use `value` for a single record, or `values` for multiple records sharing one `ttl`. Setting both or omitting both is rejected.
- Duplicate `(name, type)` entries within the same view are rejected so every RRset has a single canonical TTL.
- When a record omits `ttl`, it inherits `defaults.ttl` (or `300` seconds if `defaults.ttl` is omitted).
- Place `loadbalance round_robin` in your Corefile server block so CoreDNS rotates multi-value `A` and `AAAA` answers across queries.

### CNAME Exclusivity and Chasing

Per RFC 1034, a `CNAME` record accepts exactly one target and cannot coexist with any other record type on the same hostname inside a view.

When a client queries `A` or `AAAA` for a hostname mapped to a `CNAME`:

1. `views` adds the `CNAME` record to the answer.
2. If the CNAME target exists inside the same view, `views` resolves it directly in memory (with a loop guard capped at 8 hops).
3. If the CNAME target lives outside the view (for example, `db-dc1.example.internal` defined in the `file` plugin), `views` resolves the target through CoreDNS's internal upstream lookup and appends the resulting records.

### Wildcards, Zone Apex Compliance (`SOA`, `NS`, `@`), and RFC 8020

- **Wildcards (RFC 4592)**: A record name may use `*` as the sole leftmost label (for example `*.svc.example.internal`). Exact matches always beat wildcards, deeper wildcards (`*.svc.example.internal`) beat shallower wildcards (`*.example.internal`), and the response RR header echoes the client's exact queried hostname.
- **Zone apex (`@`) compliance**: Write apex records using the explicit zone FQDN (for example `name: example.internal`). Direct apex `SOA` queries answer from `defaults.soa` (serial precedence: explicit `defaults.soa.serial` > snapshot Unix timestamp > `1`); direct apex `NS` queries answer from explicit view/fallback `NS` RRsets or `defaults.ns` (falling back to `defaults.soa.mname`). `CNAME` at a zone apex is rejected per RFC 1034.
- **Authority SOA (RFC 2308) and Apex NODATA (RFC 8020)**: Authoritative `NODATA` and `NXDOMAIN` replies include the `SOA` record in the Authority section. Missing RR types at the zone apex return `NODATA` (never `NXDOMAIN`) so recursive resolvers never cache the zone subtree as nonexistent.

### NODATA Isolation and Fallthrough-Aware Behavior

`views` is **fallthrough-aware** and behaves deterministically whether or not a downstream plugin (`file`, `forward`, `hosts`) sits behind it:

1. **Overridden hostname, different RR type (`NODATA`)**: When a client matches view `dc1` and queries `api.example.internal AAAA`, and `dc1` defines `api.example.internal` only as an `A` RRset, `views` returns authoritative `NOERROR` with an empty answer and an RFC 2308 `SOA` (`NODATA`). It does **not** fall through to `fallback_view`, `file`, or `forward`, preventing records from another view from leaking.
2. **Unmatched client or hostname not found in the view chain**:
   - With `fallthrough` (or `fallthrough example.internal`) **and** a downstream plugin configured (`file`, `forward`, etc.): `views` delegates the request to the next plugin in the chain.
   - With `fallthrough` **and no downstream plugin configured**: `views` detects that no next plugin exists and safely returns authoritative `NXDOMAIN` (with an RFC 2308 `SOA`) instead of `SERVFAIL`.
   - Without `fallthrough`: `views` acts strictly authoritatively and returns `NXDOMAIN` (with an RFC 2308 `SOA`).
3. **Zone apex (`@`)**: When acting standalone (or when `defaults.soa`/`defaults.ns` is configured), `views` answers apex `SOA`/`NS` directly and returns RFC 8020 apex `NODATA` for missing apex RR types rather than `NXDOMAIN`.

## Live Updates with the Webhook API

Enable the HTTP webhook by setting `webhook <listen-addr>` in the `views` block. Every mutating endpoint validates the entire resulting snapshot before swapping it atomically; invalid inputs return `400 Bad Request` (or `409 Conflict` when deleting an in-use ACL) and leave live DNS untouched.

### Securing the Webhook

Set `webhook_secret` using an environment variable reference so secrets stay out of your Corefile:

```corefile
views {
    config views.yaml
    reload 30s
    webhook 127.0.0.1:8053
    webhook_secret env:VIEWS_WEBHOOK_SECRET
    webhook_persist overlays.yaml
    fallthrough
}
```

When `webhook_secret` is configured, `/healthz` remains open for probes, while all `/v1/*` and `/reload` routes require either:

1. **Bearer token**:
   ```sh
   curl -X POST http://127.0.0.1:8053/v1/reload \
     -H "Authorization: Bearer ${VIEWS_WEBHOOK_SECRET}"
   ```
2. **HMAC-SHA256 body signature** (`X-Views-Signature-256: sha256=<hex>`), suitable for GitHub Actions, GitLab webhooks, or external controllers:
   ```sh
   BODY='{"upsert":[{"name":"db.example.internal","ttl":60,"type":"A","value":"100.64.1.200"}]}'
   SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "${VIEWS_WEBHOOK_SECRET}" -hex | awk '{print $NF}')

   curl -X PATCH http://127.0.0.1:8053/v1/views/dc1/records \
     -H "Content-Type: application/json" \
     -H "X-Views-Signature-256: sha256=${SIG}" \
     -d "$BODY"
   ```

### Isolating Multiple External Callers by Source Name

Any mutating webhook endpoint accepts `?source=<name>` (or header `X-Views-Source: <name>`), defaulting to `webhook`. You can also push or delete a full partial overlay directly via `/v1/sources/{name}`:

```sh
# CI/CD pushes its own isolated record override layer
curl -X PUT http://127.0.0.1:8053/v1/sources/deploy-bot \
  -H "Content-Type: application/yaml" \
  -H "Authorization: Bearer ${VIEWS_WEBHOOK_SECRET}" \
  -d '
version: 1
views:
  - name: dc1
    records:
      - name: db.example.internal
        ttl: 60
        type: A
        value: 100.64.1.200
'

# Later, remove only deploy-bot's overrides without touching base or other callers
curl -X DELETE http://127.0.0.1:8053/v1/sources/deploy-bot \
  -H "Authorization: Bearer ${VIEWS_WEBHOOK_SECRET}"
```

### Round-Trip Export and Separate Overlay Persistence

`GET /v1/config` returns the **effective merged** `Config` (with snapshot metadata in `X-Views-Snapshot-Version`, `X-Views-Source`, and `X-Views-Updated-At` response headers), while `GET /v1/sources` and `GET /v1/sources/{name}` inspect each individual layer.

When `webhook_persist <path>` is configured:

- Dynamic overlay layers persist atomically to `<path>` (`OverlayStore` format) on every mutation.
- Your GitOps base `config views.yaml` file is never modified on disk.
- On CoreDNS restart, pull sources load first and persisted overlays are automatically restored and merged on top.
- Periodic `reload` refreshes pull sources (`base` + `source` directives) while keeping all dynamic overlays active.

| Mode | Corefile settings | Behavior |
| --- | --- | --- |
| Base + live persisted overlays | `config views.yaml`, `reload 30s`, `webhook :8053`, `webhook_persist overlays.yaml` | `views.yaml` stays read-only and reloads every 30s; webhook overrides merge on top and survive both reloads and restarts via `overlays.yaml`. |
| Pull + on-demand refresh | `config views.yaml`, `source netops https://...`, `webhook :8053` | External CI triggers `POST /v1/reload` (or `POST /v1/reload?source=netops`) after updating upstream sources. |
| Webhook-only, ephemeral or persisted | `webhook :8053` (optional `webhook_persist overlays.yaml`) | External controllers own all layers via `/v1/config`, `/v1/sources/{name}`, `/v1/acls`, and `/v1/views`. |

## Observability and Operations

### Readiness and Health Checks

- **CoreDNS readiness (`ready` plugin)**: `views` implements `ready.Readiness`. The `/ready` endpoint reports ready once the initial config load succeeds (or immediately in webhook-only mode).
- **Webhook health (`GET /healthz`)**: returns snapshot `version`, `updated_at`, `source`, ACL count, view count, and total record count.

### Logging the Matched View Name

Enable CoreDNS's `metadata` plugin in the same server block to expose `{/views/name}` to the `log` plugin:

```corefile
example.internal {
    metadata
    log . "{remote} {name} {type} view={/views/name} rcode={rcode}"
    views {
        config views.yaml
        fallthrough
    }
    file zones/db.example.internal example.internal
}
```

### Prometheus Metrics

When CoreDNS's `prometheus` plugin is enabled, `views` registers counters and gauges under the `coredns_views_` prefix:

- `coredns_views_requests_total{server, view, rcode}`
- `coredns_views_reload_timestamp_seconds`
- `coredns_views_reload_errors_total`
- `coredns_views_snapshot_version`
- `coredns_views_sources_total{kind}`
- `coredns_views_source_healthy{source, kind}`
- `coredns_views_source_last_success_timestamp_seconds{source, kind}`
- `coredns_views_source_errors_total{source}`
- `coredns_views_acls_total`
- `coredns_views_views_total`
- `coredns_views_records_total{view}`

See [Deployment Strategy](deployment-strategy.md) for production alerting and multi-replica fleet guidelines, and [References](references.md#prometheus-metrics) for full metric definitions.

## Generating Fallback Zone Files

The repository includes `Origin.Render` (`origin.go`) and a sample generator CLI (`cmd/seeds/main.go`) for producing RFC 1035 zone files atomically:

```sh
go run ./cmd/seeds -out ./zones
```

This writes `./zones/db.example.internal` via a temporary file rename so CoreDNS's `file` plugin never reads a partially written zone file during reload.
