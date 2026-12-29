# Deployment Strategy

This guide covers production architecture patterns, security boundaries, failure isolation, and operational safeguards when deploying CoreDNS with `views` as a split-horizon DNS data plane.

## 1. Authoritative Server Block Only (Do Not Combine with `cache`)

A CoreDNS server block that runs `views` must operate as an **authoritative** server block without CoreDNS's `cache` plugin.

CoreDNS's `cache` plugin keys responses by `(qname, qtype, qclass)` and does not partition cached entries by client IP or `views/name`. If `cache` is placed in the same server block as `views`, a query from `dc1` populates the cache and subsequent queries from `dc2` receive `dc1`'s answer until the cached TTL expires.

Keep recursive/cached resolution in a separate server block (such as `.`) and keep your split-horizon zones authoritative:

```corefile
. {
    cache 3600
    forward . 1.1.1.1 8.8.8.8
}

example.internal {
    metadata
    log
    errors
    loadbalance round_robin

    views {
        config config.example.yaml
        fallthrough
    }

    file zones/db.example.internal example.internal
}
```

At startup, `views` inspects the enclosing server block and logs a `[WARNING]` if `cache` is detected alongside `views`. Because `views` serves directly from an immutable in-memory snapshot with an O(bitlen) bitwise trie, local lookups take nanoseconds and do not need CoreDNS's response cache.

### Standalone Authoritative Mode (Replacing `file` in Distributed Fleets)

In distributed deployments, you do not need to distribute static RFC 1035 zone files alongside YAML/JSON feeds. Deliver shared baseline records in a `default` view (`0.0.0.0/0`, `::/0`) with `defaults.fallback_view: default`, `defaults.ns`, and `defaults.soa`:

- Views inherit non-overridden baseline records from `default` in memory (while preserving `NODATA` isolation for overridden hostnames).
- Direct apex `SOA` and `NS` queries and RFC 8020 apex `NODATA` are served directly by `views`.
- **Control-plane SOA serial responsibility**: In multi-replica fleets, have the control plane explicitly set and increment `defaults.soa.serial` (for example `YYYYMMDDnn` or a monotonic revision counter) whenever records change so every replica serves an identical, RFC 1982-monotonic serial. When omitted, `views` falls back to the snapshot's Unix timestamp (monotonic across restarts, though slightly offset across pods polling at different seconds).

## 2. Multi-Replica Data Plane Topology (Pull-Only Recommended)

For production deployments with multiple CoreDNS replicas behind Kubernetes Services or BGP Anycast, treat CoreDNS strictly as a **stateless pull-driven data plane**:

```text
  GitOps Base Repo        ──▶  base    (priority 0)    [all]
  NetOps IPAM Service     ──▶  netops  (priority 100)  [acls]       (mTLS + Bearer)
  Service Catalog API     ──▶  catalog (priority 110)  [records]    (mTLS + Bearer, view/zone scoped)
                                 │
          ┌──────────────────────┼──────────────────────┐
          ▼                      ▼                      ▼
     CoreDNS Pod 1          CoreDNS Pod 2          CoreDNS Pod N
  (webhook :8053 readonly) (webhook :8053 readonly) (webhook :8053 readonly)
```

Recommended production Corefile for multi-replica pods:

```corefile
example.internal {
    metadata
    log . "{remote} {name} {type} view={/views/name} rcode={rcode}"
    errors
    loadbalance round_robin

    views {
        config https://10.0.0.10/views/base.yaml
        source netops  https://10.0.0.11/views/acls.yaml    acls
        source catalog https://10.0.0.12/views/records.yaml records view:dc1 zone:svc.example.internal

        source_auth base    bearer env:BASE_FEED_TOKEN
        source_auth netops  bearer env:NETOPS_FEED_TOKEN
        source_auth catalog bearer env:CATALOG_FEED_TOKEN

        source_tls netops  /etc/coredns/tls/ca.pem /etc/coredns/tls/client.crt /etc/coredns/tls/client.key
        source_tls catalog /etc/coredns/tls/ca.pem /etc/coredns/tls/client.crt /etc/coredns/tls/client.key

        reload 15s
        timeout 5s

        # Read-only mode: exposes /healthz, /v1/sources, /v1/config, and POST /v1/reload
        # while blocking single-pod PUT/PATCH/DELETE mutations (405 Method Not Allowed).
        webhook :8053 readonly
        webhook_secret env:VIEWS_WEBHOOK_SECRET

        fallthrough
    }

    file zones/db.example.internal example.internal
}
```

Why pull-only + `webhook ... readonly` works cleanly at fleet scale:

- **Zero per-pod write split-brain**: No external caller can accidentally push a `PUT`/`PATCH` to a single pod behind a load balancer.
- **Low control-plane load**: Pulls execute concurrently per pod, send `If-None-Match` (`ETag`) headers, short-circuit on HTTP `304 Not Modified` or unchanged SHA-256 body digests (zero snapshot rebuild or version bump when unchanged), and apply +/-10% reload jitter to prevent thundering herds.
- **No local disk state**: Multi-replica pods do not need `webhook_persist` or `overlays.yaml`.

### Single-Node / Edge Push Topology

Use writable `webhook :8053` + `webhook_persist overlays.yaml` only when running a **single** CoreDNS instance (edge site, lab, or dedicated appliance) or when an external controller explicitly fans out writes to every replica's individual pod endpoint.

## 3. Avoiding Circular DNS Bootstrap Dependencies

Never configure a `config` or `source` URL whose hostname is only resolvable by the CoreDNS instance that is booting:

- **Broken**: CoreDNS is the sole resolver for `*.internal`, and its Corefile sets `source netops https://netops.internal/acls.yaml`. On cold start, `netops.internal` cannot resolve until CoreDNS finishes loading.
- **Safe options**:
  1. Address control-plane endpoints by stable internal IP / VIP (paired with TLS certificate IP SANs and `source_tls`).
  2. Resolve control-plane hostnames via an out-of-band bootstrap DNS server in `/etc/resolv.conf` (not pointing back to this CoreDNS instance).
  3. Sync control-plane YAML artifacts to local disk via a sidecar container or ConfigMap mount, and point `config` / `source` at those local file paths.

## 4. Securing Control-Plane Pull Transport

Because pull feeds drive production DNS routing, treat them as authenticated, integrity-protected channels:

- **TLS + Custom CA / mTLS (`source_tls`)**: Pin an internal CA (`source_tls <name> /path/ca.pem`) and optionally present client certificates (`source_tls <name> /path/ca.pem /path/client.crt /path/client.key`). TLS 1.2 is enforced as the minimum version.
- **Bearer Tokens (`source_auth`)**: Supply per-source credentials via `source_auth <name|base> bearer env:VAR_NAME` so secrets never appear in Corefiles or git repositories.
- **Least-Privilege Scopes**: Always attach explicit scope tokens (`acls`, `records`, `view:<name>`, `zone:<domain>`) to every non-base `source` so a compromised or buggy upstream service cannot modify client matchers, ACLs, or unrelated DNS zones.

## 5. Safe Cross-Control-Plane Rollouts (Expand-and-Contract)

When multiple independent control planes share references (for example, `base` referencing ACLs owned by `netops`, or `catalog` attaching records to views owned by `base`), follow **expand-and-contract** for breaking renames:

1. **Expand**: Add the new ACL (`dc1-vpc`) in `netops` while keeping `dc1-lan`.
2. **Migrate**: Update `base` to reference `dc1-vpc` instead of `dc1-lan`.
3. **Contract**: Remove `dc1-lan` from `netops`.

If teams still ship out of order:

- **Bad upstream payload (fetch failure, invalid YAML, or scope violation)**: CoreDNS isolates that source, preserves its previous known-good layer, continues updating all other healthy sources, sets `coredns_views_source_healthy{source="..."} = 0`, and increments `coredns_views_source_errors_total{source="..."}`.
- **Base removes a view still referenced by a downstream overlay**: CoreDNS quarantines only the incompatible overlay (`quarantined: true` in `/v1/sources`, `source_healthy = 0`), allowing `base` and all healthy sources to publish. Once the downstream source stops emitting the removed view, it automatically exits quarantine on the next poll.

## 6. Fleet Monitoring and Alerting

Monitor both DNS traffic and per-source data-plane freshness using the exported Prometheus metrics and `/healthz` / `/v1/sources` endpoints:

| Signal | Metric / Endpoint | Recommended Alert Condition |
| --- | --- | --- |
| Source failure or quarantine | `coredns_views_source_healthy{source, kind}` | `== 0` for `> 2 * reload` interval |
| Stale control-plane feed | `time() - coredns_views_source_last_success_timestamp_seconds{source}` | `> 5 * reload` interval (detects silent freeze) |
| Source validation / scope errors | `increase(coredns_views_source_errors_total{source}[5m])` | `> 0` (indicates bad feed or scope violation) |
| Fleet convergence drift | `GET /v1/sources` (`digest` field per pod) | Pod digests diverge longer than `2 * reload` |
| Degraded instance status | `GET /healthz` (`status == "degraded"`, `unhealthy_sources > 0`) | Surface on operational dashboards (keep `/ready` for traffic gating) |
