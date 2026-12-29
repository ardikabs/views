# Developer Guides

This guide documents the internal architecture of `views`, how it integrates with CoreDNS v1.15.0, how to extend it, and how to test changes locally.

## Repository Layout

```text
.
├── cmd/
│   ├── coredns/main.go    # Custom CoreDNS binary registering the "views" directive
│   └── seeds/main.go      # Sample CLI generating RFC 1035 zone files via Origin.Render
├── config.example.yaml    # Annotated version 1 base config and scoped control-plane feed examples
├── schemas/v1/            # Standalone JSON Schema Draft 2020-12 snapshots (config, layer, patch)
├── docs/views/            # Technical documentation
├── types.go               # Version 1 Config/ACL/View/RRset/SOA structs, wildcard & CIDR parsing
├── codec.go               # Strict YAML/JSON codec, RFC 9110 Accept negotiation, media-type validation
├── trie.go                # O(bitlen) binary radix trie for IPv4/IPv6 longest-prefix match
├── scope.go               # SourceScope capability & view/zone boundary parser and validator
├── layer.go               # Pluggable Source interface, Layer/OverlayStore types, MergeLayersWithScopes
├── store.go               # Immutable Snapshot, radix trie build, wildcard index, RFC 2308 SOA builder
├── views.go               # Panic-safe Views handler, ServeDNS, CNAME chasing, fallthrough
├── loader.go              # Concurrent fault-isolated pulls, ETag/SHA-256 skip, auth/TLS, quarantine, persistence
├── webhook.go             # Built-in stdlib net/http webhook server and auth middleware
├── setup.go               # Corefile parser, validation, startup/shutdown lifecycle
├── ready.go               # CoreDNS ready.Readiness implementation
├── metadata.go            # CoreDNS metadata.Provider implementation ("views/name")
├── metrics.go             # Prometheus metrics registration and snapshot observers
├── origin.go              # RFC 1035 zone file template renderer (text/template)
└── *_test.go              # Unit, setup, loader, webhook, and -race concurrency tests
```

## Architecture and Concurrency Model

### Lock-Free Reads, Serialized Writes

DNS queries execute on the hot path and must never contend with config reloads or webhook mutations:

```text
DNS Queries (concurrent) ──▶ v.snapshot.Load() [atomic.Pointer] ──▶ LPM Scan ──▶ ViewZone Map ──▶ dns.Copy(RR)

Pull Sources (base, source, Go Source) ──┐
                                         ├──▶ v.writeMu.Lock() ──▶ MergeLayersWithScopes() ──▶ BuildSnapshot()
Dynamic Overlays (webhook, SetLayer)  ───┘                         (ValidateLayerScope)               │
                                                                          optional persistOverlays() ◀┴─▶ v.snapshot.Store()
```

- **Read path (`ServeDNS`, `Metadata`, `handleHealth`)**: loads an immutable `*Snapshot` via `atomic.Pointer[Snapshot]`. No mutexes are acquired and no goroutines are spawned per query.
- **RR immutability**: `ViewZone.lookupRRs` returns `dns.Copy(rr)` for every matched record and sets `Header().Name` to the caller's exact query name casing, ensuring concurrent readers never share mutable `dns.RR` headers.
- **Write path (`Reload`, `ReloadSource`, `SetLayer`, `DeleteLayer`, `Apply*`, `Upsert*`, `Patch*`, `Delete*`)**: acquires `v.writeMu`, builds a candidate layer map without mutating live layers, merges all active layers deterministically with `MergeLayersWithScopes` (enforcing each source's `SourceScope` via `ValidateLayerScope` against `existingViews` from lower layers so `records`-only sources cannot create new views or alter matchers), validates via `BuildSnapshot`, writes dynamic overlays atomically to `webhook_persist` if enabled, and swaps `v.layers` + `v.snapshot.Store` together. On any error, the previous layers and snapshot stay active untouched.

### Deterministic O(bitlen) Radix Trie Matching

In `trie.go` and `store.go`, `BuildSnapshot` resolves each view's `match.acls` references (against validated top-level `acls`) followed by its inline `match.prefixes`, inserting every masked prefix into an immutable IPv4/IPv6 binary radix trie (`prefixTrie`). Identical prefixes at the same node keep the lowest declaration `order`, preserving deterministic declaration-order tie-breaking.

At query time, `Snapshot.MatchClient` unmaps IPv4-mapped IPv6 addresses (`ip.Unmap()`) and traverses at most 32 bits (IPv4) or 128 bits (IPv6) with zero heap allocations regardless of total CIDR count. Run `go test -run=^$ -bench=BenchmarkMatchClient -benchmem .` to benchmark lookup performance at 10,000 prefixes.

### CNAME Chasing and Loop Guard

`Views.resolveInView` handles `CNAME` records in two phases:

1. **Intra-view phase**: follows CNAME chains within the matched `ViewZone` using a local `visited` set and a hard limit of `maxCNAMEDepth` (`8`).
2. **Upstream phase**: when the chain terminates at a name outside the matched view, `views` calls `v.Upstream.Lookup` with an incremented depth counter stored in `context.Context` (`cnameDepthKey`). This prevents infinite recursion if an external plugin chain routes a CNAME target back through `views`.

## CoreDNS Integration

### Directive Ordering

In `cmd/coredns/main.go`, `init()` clones `dnsserver.Directives`, inserts `"views"` directly after `"loadbalance"`, and applies the updated slice via `dnsserver.SetDirectives`.

Placing `views` after `loadbalance` and before `hosts`/`file`/`forward` achieves two things:

1. `metadata`, `log`, `errors`, `cache`, and `loadbalance` wrap `views`, so multi-value RRsets returned by `views` get shuffled by `loadbalance` and cached by `cache`.
2. `views` intercepts queries before `file` or `forward`, falling through only when `fallthrough` matches.

### Compiling into Upstream CoreDNS

If you build upstream `coredns/coredns` directly using its `plugin.cfg` workflow instead of `cmd/coredns/main.go`, add this line right below `loadbalance:loadbalance` in CoreDNS's `plugin.cfg`:

```text
views:github.com/ardikabs/views
```

Then run `go generate` and `go build` in the CoreDNS repository.

### Interfaces Implemented

| CoreDNS Interface | File | Behavior |
| --- | --- | --- |
| `plugin.Handler` | `views.go` | `ServeDNS` and `Name() == "views"` |
| `ready.Readiness` | `ready.go` | `Ready()` becomes `true` after first valid snapshot publish |
| `metadata.Provider` | `metadata.go` | Exposes matched view name under `views/name` |

## Dependency Policy

Keep direct dependencies strictly inside CoreDNS's module graph and the Go standard library:

- Use `go.yaml.in/yaml/v3` (already required by CoreDNS v1.15.0) instead of `gopkg.in/yaml.v2` or `gopkg.in/yaml.v3`.
- Use Go stdlib `net/http` (with Go 1.22+ `ServeMux` method/path patterns) instead of external HTTP routers.
- Use Go stdlib `net/netip` for IP/CIDR parsing and prefix matching.
- Use Go stdlib `text/template` (never `html/template`) for zone file rendering.

Before adding any import, verify with `go mod tidy` that no new external module enters the top-level `require` block in `go.mod`.

## Extending the Plugin

### Adding a New DNS Record Type

1. Add the type constant and `parseRRType` / `buildRRset` validation branch in `types.go`.
2. Add the type to the `dns.TypeANY` list in `store.go` and `dnsTypeName` in `loader.go`.
3. Add positive and negative validation tests in `store_test.go` and query tests in `views_test.go`.
4. Document the new record type in `docs/views/references.md`.

### Implementing a Custom External `Source` Provider

To feed a portion of configuration from Kubernetes CRDs, Consul, etcd, or an internal control plane, implement the two-method `Source` interface (`layer.go`) and register it on `*Views`:

```go
type Source interface {
    Name() string
    Load(ctx context.Context) (Layer, error)
}
```

Registering via `v.RegisterScopedSource(mySource, scope)` (or `v.RegisterSource(mySource)` for `AllScope()`) automatically includes the provider in `Reload(ctx)`, `ReloadSource(ctx, mySource.Name())`, periodic reloads, scope enforcement, and `/v1/sources` inspection. Use `v.SetSourcePolicy(name, scope)` to constrain dynamic callers, and `v.SetLayer(layer, persist)` / `v.DeleteLayer(name, persist)` for event-driven providers.

### Embedding Programmatically in Go

`*Views` exposes `WebhookHandler()`, `Snapshot()`, `ListSources()`, `GetLayer(name)`, `RegisterSource(src)`, `Reload(ctx)`, `ReloadSource(ctx, name)`, `SetLayer(layer, persist)`, `DeleteLayer(name, persist)`, and all scoped dynamic mutation methods (`ApplyConfig`, `ApplyACLs`, `UpsertACL`, `DeleteACL`, `ApplyViews`, `UpsertView`, `DeleteView`, `PatchViewRecords`). You can mount `v.WebhookHandler()` onto an existing admin HTTP server or drive overlay layers directly from custom Go code.

## Local Development Workflow

```sh
# Format source files
make fmt

# Run static analysis
make vet

# Run full unit + race-detector test suite
make test

# Build binaries for local platform
make build

# Cross-compile Linux and macOS (amd64 + arm64) binaries into bin/
make dist
```

If your shell exports a stale `GOROOT` pointing to an older Go version while using `.tool-versions` (`golang 1.27.5`), run `unset GOROOT` before invoking `go` commands.
