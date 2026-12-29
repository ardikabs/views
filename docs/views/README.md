# Views Technical Documentation

This directory holds the technical documentation for the CoreDNS `views` plugin. The guides are split by audience and task so you can read only what you need without wading through unrelated detail.

## Reading Paths by Role

### First-Time Setup and Local Verification
1. [Getting Started](getting-started.md) to build the binary, run `Corefile.example` with `config.example.yaml`, and test split-horizon resolution plus live overlays on localhost.
2. [User Guides](user-guides.md) to understand configuration models, longest-prefix matching, RRsets, wildcards, and `fallthrough`.

### Platform and DNS Operators (Production Data Plane)
1. [User Guides](user-guides.md) for data-plane pull sources (`source`), least-privilege scopes (`acls`, `records`, `views`, `defaults`), and DNS resolution behavior.
2. [Deployment Strategy](deployment-strategy.md) for authoritative-only rules (why `cache` must not share a server block with `views`), multi-replica pull-only topologies, `webhook readonly`, circular DNS bootstrap avoidance, `source_auth`/`source_tls`, expand-and-contract rollouts, and alerting.
3. [References](references.md) for exact Corefile syntax, Prometheus metric names, and status codes.

### Control-Plane and Automation Integrators
1. [schemas/v1/](../../schemas/v1/) (`config.schema.json`, `layer.schema.json`, `patch.schema.json`) for machine-readable JSON Schema Draft 2020-12 contracts usable in editors and CI validators (both `application/yaml` and `application/json`).
2. [config.example.yaml](../../config.example.yaml) for the annotated `version: 1` base schema and per-scope payload examples (`acls`, `records`, `views`, `defaults`).
3. [References](references.md) for the complete `Config`, `Layer`, `OverlayStore`, and `RecordPatch` schemas, scope validation matrix, and webhook HTTP API endpoints (`Bearer` and `X-Views-Signature-256` HMAC authentication).
4. [Deployment Strategy](deployment-strategy.md) for pull transport security and safe cross-source rollouts.

### Contributors and Go Developers
1. [Developer Guides](developer-guides.md) for repository layout, the O(bitlen) binary radix trie, `MergeLayersWithScopes` and lock-free `atomic.Pointer` snapshots, implementing the Go `Source` interface, and local test/benchmark workflows.
2. [References](references.md) for schema invariants and CoreDNS integration contracts.

## Document Map

| Document | Audience | Covers |
| --- | --- | --- |
| [getting-started.md](getting-started.md) | New users | Prerequisites, building locally or with Docker, running `Corefile.example`, testing DNS answers and scoped overlays. |
| [user-guides.md](user-guides.md) | Operators & integrators | Five configuration modes (`config`, `acls`+`views`, HTTP pull, scoped `source` feeds, webhook), LPM matching, RRsets, wildcards, RFC 2308 SOA, `fallthrough`, `source_policy`, persistence, metrics, and logging. |
| [deployment-strategy.md](deployment-strategy.md) | SRE & platform engineers | Authoritative-only server blocks, multi-replica pull-only fleet topology, `webhook readonly`, bootstrap safety, mTLS/Bearer pull auth, fault isolation and quarantine, and alerting runbook. |
| [developer-guides.md](developer-guides.md) | Plugin developers | Package structure, concurrency model, radix trie, CNAME chasing, directive ordering, dependency policy, custom Go `Source` providers, and test/benchmark commands. |
| [references.md](references.md) | All readers (lookup) | Complete Corefile directives, scope tokens, `version: 1` YAML/JSON schemas, scoped payload matrix, webhook API specification, Prometheus metrics, metadata keys, and `Origin` zone generator. |

## Companion Files at Repository Root

- [Corefile.example](../../Corefile.example): Ready-to-run Corefile separating cached recursive resolution (`.`) from the authoritative `views` block (`example.internal`).
- [config.example.yaml](../../config.example.yaml): Valid `version: 1` base configuration (loaded by `Corefile.example` and verified by `TestReload_ConfigExampleYAML`) plus commented templates for each control-plane scope.
- [schemas/v1/](../../schemas/v1/): Standalone JSON Schema Draft 2020-12 snapshots (`config.schema.json`, `layer.schema.json`, `patch.schema.json`) validated against Go struct tags in unit tests.
- [Makefile](../../Makefile) and [Dockerfile](../../Dockerfile): Build, race-test, zone seeding, cross-compilation, and multi-stage `scratch` container targets.
