# Getting Started

This guide walks through building a CoreDNS binary with the `views` plugin enabled, running it locally with `Corefile.example`, and testing split-horizon DNS resolution plus live webhook updates.

## Prerequisites

- Go `1.27.5`
- `dig` (from BIND utilities / `dnsutils`) for DNS verification
- `curl` for webhook requests
- Optional: Docker for building the container image

## 1. Clone and Verify

```sh
git clone https://github.com/ardikabs/views.git
cd views
make test
```

`make test` runs `go test -race -cover ./...` across the plugin, configuration loader, zone renderer, and webhook HTTP handlers.

## 2. Build and Run CoreDNS

`Corefile.example` loads [config.example.yaml](../../config.example.yaml) as its base configuration and enables the webhook on `:8053` with `fallthrough`:

```sh
make build
./bin/coredns -conf Corefile.example -dns.port=10053
```

Or run directly with `go run`:

```sh
make run
```

CoreDNS starts listening on:

- UDP/TCP `:10053` for DNS queries
- HTTP `:8053` for the `views` webhook API
- HTTP `:8080` for CoreDNS `/health`
- HTTP `:8181` for CoreDNS `/ready`
- HTTP `:9153` for Prometheus `/metrics`

## 3. Inspect Base Config and Push a Live Overlay

`config.example.yaml` defines `dc1` (`192.168.1.0/24`, `192.168.2.0/24`, `172.18.0.0/16`), `dc2` (`10.10.0.0/16`, `10.100.0.0/16`), and `default` (`0.0.0.0/0`, `::/0`). In a second terminal, check `/healthz` and attach `127.0.0.1/32` to `dc1-lan` via a live overlay so localhost queries match `dc1`:

```sh
curl -s http://127.0.0.1:8053/healthz

curl -s -X PUT http://127.0.0.1:8053/v1/acls/dc1-lan \
  -H "Content-Type: application/json" \
  -d '["127.0.0.1/32", "192.168.1.0/24", "192.168.2.0/24"]'
```

Query CoreDNS from `127.0.0.1`:

```sh
dig @127.0.0.1 -p 10053 api.svc.example.internal A +short
# 100.64.1.10
# 100.64.1.11

dig @127.0.0.1 -p 10053 env.example.internal TXT +short
# "dc=dc1"
```

## 4. Apply a Scoped Partial Overlay on the Fly

Update `api.svc.example.internal` and remove `env.example.internal` inside `dc1` using a named dynamic overlay (`?source=deploy-bot`) without restarting CoreDNS or modifying `config.example.yaml`:

```sh
curl -s -X PATCH "http://127.0.0.1:8053/v1/views/dc1/records?source=deploy-bot" \
  -H "Content-Type: application/json" \
  -d '{
    "upsert": [
      {"name": "api.svc.example.internal", "ttl": 60, "type": "A", "value": "100.64.1.200"}
    ],
    "delete": [
      {"name": "env.example.internal", "type": "TXT"}
    ]
  }'
```

Verify the merged DNS result and inspect active layers (including their enforced scopes):

```sh
dig @127.0.0.1 -p 10053 api.svc.example.internal A +short
# 100.64.1.200

curl -s http://127.0.0.1:8053/v1/sources
```

Delete the `deploy-bot` overlay to revert only its overrides cleanly back to `config.example.yaml`:

```sh
curl -s -X DELETE http://127.0.0.1:8053/v1/sources/deploy-bot
```

Export the live effective YAML at any time:

```sh
curl -s "http://127.0.0.1:8053/v1/config?format=yaml"
```

## 5. Optional: Scoped Control-Plane Feeds and Fallback Zone

To treat CoreDNS purely as a DNS data plane fed by separate control planes:

1. Review the scoped feed examples at the bottom of [config.example.yaml](../../config.example.yaml) (`acls`, `records`, `views`, `defaults`).
2. Uncomment `source netops ... acls`, `source catalog ... records view:dc1 zone:svc.example.internal`, or `source_policy` rules in `Corefile.example`.
3. Optionally generate an RFC 1035 fallback zone file into `./zones/db.example.internal` (`make seed`) and uncomment the `file` plugin block.
4. Uncomment `webhook_persist overlays.yaml` to persist dynamic overlays separately so `config.example.yaml` stays untouched across restarts.

## 6. Run with Docker

The `Dockerfile` performs a multi-stage Go `1.27.5` build into a `scratch` image:

```sh
make docker-build
docker run --rm \
  -p 10053:53/udp -p 10053:53/tcp -p 8053:8053 \
  -v "$(pwd)/Corefile.example:/Corefile:ro" \
  -v "$(pwd)/config.example.yaml:/config.example.yaml:ro" \
  ardikabs/coredns:v1.15.0 -conf /Corefile
```

## Next Steps

- Read [User Guides](user-guides.md) for unified vs split YAML layouts, reusable ACLs, longest-prefix matching, webhook authentication, persistence, and observability.
- Read [References](references.md) for the complete Corefile, `version: 1` YAML schema, webhook API, and Prometheus metrics specification.
