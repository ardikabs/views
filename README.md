# views

`views` is a CoreDNS external plugin that implements BIND9-style split-horizon DNS views using deterministic longest-prefix CIDR matching, a view-centric YAML/JSON configuration schema (`version: 1`), composable configuration layers, and an optional HTTP webhook for live partial updates without restarting CoreDNS.

## Why views

CoreDNS ships a built-in `view` plugin that routes entire server blocks using `expr-lang` expressions. That works well when each view needs a completely separate plugin chain, but duplicating server blocks gets noisy when you only want to serve different answers for specific hostnames per client subnet.

`views` takes a simpler model inspired by BIND9 `acl` and `view` blocks:

- Keep a single CoreDNS server block and overlay per-client DNS RRsets (`A`, `AAAA`, `CNAME`, `TXT`) in front of `file`, `forward`, or any other backend plugin.
- Co-locate each view's client matchers (`match.acls` and/or `match.prefixes`) with its DNS records so client groups and record blocks cannot drift out of sync.
- Match clients deterministically with an O(bitlen) binary radix trie (`/32` beats `/24` beats `/16` beats `/0`, IPv4 and IPv6), with view declaration order breaking equal-length ties.
- Keep CoreDNS strictly as an **authoritative DNS data plane** (no `cache` plugin in the `views` server block): compose configuration from ordered, least-privilege layers (base `config`, scoped external pull `source` feeds with optional Bearer/mTLS auth, and optional webhook API). Concurrent pulls use `ETag` (`304`) and SHA-256 no-op detection, +/-10% reload jitter, per-source fault isolation, and priority-ordered quarantine.
- Swap validated snapshots atomically in memory (`atomic.Pointer`) with panic-safe `ServeDNS`, RFC 4592 wildcard matching, RFC 1034/2308/8020 apex `SOA`/`NS`/`NODATA` compliance, and **fallthrough-aware** resolution (delegates misses to downstream plugins when present, or safely returns authoritative `NXDOMAIN` instead of `SERVFAIL` when running standalone).

## Dependency Philosophy

This project targets **Go 1.27.5** and **CoreDNS v1.15.0** with zero third-party dependencies outside CoreDNS's own module graph. Every direct import comes from either the Go standard library or packages CoreDNS already ships:

- `github.com/coredns/coredns` (`v1.15.0`)
- `github.com/coredns/caddy` (`v1.1.4`)
- `github.com/miekg/dns` (`v1.1.73`)
- `github.com/prometheus/client_golang` (`v1.24.1`)
- `go.yaml.in/yaml/v3` (`v3.0.5`)

## Quick Start

Start CoreDNS with the example Corefile:

```sh
make run
```

In a second terminal, check `/healthz`, push a `version: 1` YAML configuration through the webhook API, and query CoreDNS locally:

```sh
curl -s http://127.0.0.1:8053/healthz

curl -s -X PUT http://127.0.0.1:8053/v1/config \
  -H "Content-Type: application/yaml" \
  -d '
version: 1
defaults:
  ttl: 300
acls:
  dc1-lan:
    - 127.0.0.1/32
    - 192.168.1.0/24
views:
  - name: dc1
    match:
      acls: [dc1-lan]
    records:
      - name: api.example.internal
        ttl: 60
        type: A
        values:
          - 100.64.1.10
          - 100.64.1.11
'

dig @127.0.0.1 -p 10053 api.example.internal A +short
# 100.64.1.10
# 100.64.1.11
```

## Example Corefile

```corefile
example.internal {
    reload 10s
    metadata
    log
    errors
    loadbalance round_robin

    views {
        config config.example.yaml
        source netops  https://netops.internal/acls.yaml    acls
        source catalog https://catalog.internal/records.yaml records view:dc1 zone:svc.example.internal
        reload 20s

        webhook :8053
        # webhook_secret env:VIEWS_WEBHOOK_SECRET
        # webhook_persist overlays.yaml
        # source_policy deploy-bot records view:dc1 zone:svc.example.internal

        fallthrough
    }

    file zones/db.example.internal example.internal {
        reload 10s
    }
}
```

See [config.example.yaml](config.example.yaml) for the complete `version: 1` base configuration and commented examples of each scoped control-plane payload (`acls`, `records`, `views`, `defaults`), and [schemas/v1/](schemas/v1/) for standalone JSON Schema snapshots (`config.schema.json`, `layer.schema.json`, `patch.schema.json`) shared across `application/yaml` and `application/json`. Setting `webhook_persist overlays.yaml` saves dynamic overlays separately so `config.example.yaml` stays untouched.

## Documentation

Full technical documentation lives under [docs/views/](docs/views/README.md) (see the [documentation reading guide](docs/views/README.md) for role-based reading paths):

| Guide | What it covers |
| --- | --- |
| [Getting Started](docs/views/getting-started.md) | Prerequisites, building the binary or container, running `Corefile.example`, and testing live partial overlays locally. |
| [User Guides](docs/views/user-guides.md) | Layered configuration (`config`, `source`, webhook overlays), reusable ACLs, RRset & wildcard rules, longest-prefix matching, `fallthrough` and `NODATA`/`SOA`, webhook security and persistence, metrics, and logging. |
| [Deployment Strategy](docs/views/deployment-strategy.md) | Authoritative-only server blocks (no `cache`), multi-replica pull-only fleets, `webhook readonly`, avoiding circular DNS bootstrap, zero-trust `source_auth`/`source_tls`, expand-and-contract rollouts, and alerting. |
| [Developer Guides](docs/views/developer-guides.md) | Package layout, binary radix trie, `MergeLayersWithScopes` and lock-free snapshot architecture, implementing the Go `Source` interface, CoreDNS directive ordering, and running tests/benchmarks. |
| [References](docs/views/references.md) | Complete Corefile syntax (`source_auth`, `source_tls`, `webhook readonly`), `version: 1` `Config`/`Layer` YAML/JSON schema, webhook HTTP API endpoints and headers, Prometheus metrics, metadata keys, and zone generator reference. |
