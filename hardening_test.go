package views

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

type panicSource struct {
	name string
}

func (p *panicSource) Name() string { return p.name }
func (p *panicSource) Load(_ context.Context) (Layer, error) {
	panic("simulated external source panic")
}

func TestHardening_PerSourceFaultIsolationAndPanicRecovery(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	netopsPath := filepath.Join(dir, "netops.yaml")
	catalogPath := filepath.Join(dir, "catalog.yaml")

	if err := os.WriteFile(basePath, []byte(`
version: 1
acls:
  dc1-lan: [192.168.1.0/24]
views:
  - name: dc1
    match:
      acls: [dc1-lan]
    records:
      - name: db.example.internal
        type: A
        value: 100.64.1.10
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(netopsPath, []byte(`
version: 1
acls:
  dc1-lan: [192.168.1.0/24, 192.168.2.0/24]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(catalogPath, []byte(`
version: 1
views:
  - name: dc1
    records:
      - name: api.svc.example.internal
        type: A
        value: 100.64.1.40
`), 0o644); err != nil {
		t.Fatal(err)
	}

	netopsScope, _ := ParseSourceScope([]string{"acls"})
	catalogScope, _ := ParseSourceScope([]string{"records", "view:dc1", "zone:svc.example.internal"})

	v := &Views{
		ConfigSource: basePath,
		ConfigSchema: SchemaYAML,
		ExtraSources: []ExternalPullSource{
			{Name: "netops", Location: netopsPath, Schema: SchemaYAML, Priority: 100, Scope: netopsScope},
			{Name: "catalog", Location: catalogPath, Schema: SchemaYAML, Priority: 110, Scope: catalogScope},
		},
	}

	// Register a panicking custom Go source to confirm Reload is panic-free.
	if err := v.RegisterSource(&panicSource{name: "panicky"}); err != nil {
		t.Fatal(err)
	}

	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("Reload with one panicking source should still publish healthy sources, got err: %v", err)
	}
	if v.Snapshot() == nil || v.Snapshot().TotalRecords() != 2 {
		t.Fatalf("expected 2 healthy records despite panicking source, got %v", v.Snapshot())
	}

	// Now corrupt catalog AND update netops simultaneously:
	// netops MUST still update while catalog preserves its last-known-good record (100.64.1.40)!
	if err := os.WriteFile(netopsPath, []byte(`
version: 1
acls:
  dc1-lan: [192.168.1.0/24, 192.168.2.0/24, 192.168.3.0/24]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(catalogPath, []byte(`{{{ invalid yaml`), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("Reload should isolate catalog failure and publish netops update, got err: %v", err)
	}

	// New subnet 192.168.3.5 from updated netops MUST match dc1 and still receive catalog's LKG record!
	rec := newTestRecorder("192.168.3.5")
	q := new(dns.Msg)
	q.SetQuestion("api.svc.example.internal.", dns.TypeA)
	if rc, err := v.ServeDNS(context.Background(), rec, q); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("ServeDNS after isolated failure = (%d, %v)", rc, err)
	}
	if len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != "100.64.1.40" {
		t.Fatalf("expected LKG catalog IP 100.64.1.40 for new netops CIDR, got %v", rec.Msg.Answer)
	}

	// /healthz must report status=degraded with unhealthy_sources > 0.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	v.WebhookHandler().ServeHTTP(w, req)
	var health healthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health.Status != "degraded" || health.UnhealthySources < 2 {
		t.Fatalf("expected degraded health with >=2 unhealthy sources (catalog + panicky), got %+v", health)
	}
}

func TestHardening_QuarantineOnBaseViewRemovalAndAutoRecovery(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	catalogPath := filepath.Join(dir, "catalog.yaml")

	if err := os.WriteFile(basePath, []byte(`
version: 1
views:
  - name: dc1
    match: { prefixes: [192.168.1.0/24] }
  - name: dc2
    match: { prefixes: [10.10.0.0/16] }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(catalogPath, []byte(`
version: 1
views:
  - name: dc1
    records:
      - name: api.svc.example.internal
        type: A
        value: 100.64.1.40
`), 0o644); err != nil {
		t.Fatal(err)
	}

	catScope, _ := ParseSourceScope([]string{"records", "zone:svc.example.internal"})
	v := &Views{
		ConfigSource: basePath,
		ConfigSchema: SchemaYAML,
		ExtraSources: []ExternalPullSource{
			{Name: "catalog", Location: catalogPath, Schema: SchemaYAML, Priority: 100, Scope: catScope},
		},
	}

	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Base intentionally deletes dc1 before catalog stops emitting dc1!
	// Base MUST NOT be wedged; catalog MUST be quarantined while dc2 updates cleanly.
	if err := os.WriteFile(basePath, []byte(`
version: 1
views:
  - name: dc2
    match: { prefixes: [10.10.0.0/16] }
    records:
      - name: db.example.internal
        type: A
        value: 100.64.2.10
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("base update should succeed with catalog quarantined, got err: %v", err)
	}
	if _, hasDC1 := v.Snapshot().Views["dc1"]; hasDC1 {
		t.Fatalf("dc1 should have been removed by base update")
	}
	if _, hasDC2 := v.Snapshot().Views["dc2"]; !hasDC2 {
		t.Fatalf("dc2 should remain active")
	}

	var catSummary SourceSummary
	for _, s := range v.ListSources() {
		if s.Name == "catalog" {
			catSummary = s
		}
	}
	if !catSummary.Quarantined || catSummary.Healthy {
		t.Fatalf("expected catalog quarantined=true healthy=false, got %+v", catSummary)
	}

	// Once catalog stops emitting dc1 and switches to dc2, it automatically exits quarantine.
	if err := os.WriteFile(catalogPath, []byte(`
version: 1
views:
  - name: dc2
    records:
      - name: api.svc.example.internal
        type: A
        value: 100.64.2.40
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("recovery reload failed: %v", err)
	}
	for _, s := range v.ListSources() {
		if s.Name == "catalog" && (s.Quarantined || !s.Healthy) {
			t.Fatalf("expected catalog recovered, got %+v", s)
		}
	}
	if _, hasAPI := v.Snapshot().Views["dc2"].Names["api.svc.example.internal."]; !hasAPI {
		t.Fatalf("expected recovered catalog record in dc2")
	}
}

func TestHardening_ETagNoOpAndPullAuthTLS(t *testing.T) {
	var hits atomic.Int32
	const wantToken = "control-plane-token"
	const etag = `"v1-abc"`

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(`
version: 1
views:
  - name: dc1
    match: { prefixes: [192.168.1.0/24] }
    records:
      - name: db.example.internal
        type: A
        value: 100.64.1.10
`))
	}))
	defer srv.Close()

	// Write the test TLS server's certificate as a custom CA PEM file.
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	v := &Views{
		ConfigSource: srv.URL,
		ConfigSchema: SchemaHTTP,
		PullAuth: map[string]SourceAuthConfig{
			BaseSourceName: {BearerToken: wantToken},
		},
		PullTLS: map[string]SourceTLSConfig{
			BaseSourceName: {CAFile: caFile},
		},
	}

	snap1, err := v.Reload(context.Background())
	if err != nil {
		t.Fatalf("authenticated TLS reload failed: %v", err)
	}
	if snap1.Version != 1 {
		t.Fatalf("version = %d, want 1", snap1.Version)
	}

	// Second reload receives HTTP 304 Not Modified and MUST NOT bump snapshot_version!
	snap2, err := v.Reload(context.Background())
	if err != nil {
		t.Fatalf("304 reload failed: %v", err)
	}
	if snap2.Version != 1 {
		t.Fatalf("no-op 304 reload bumped version from 1 to %d", snap2.Version)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 HTTP requests, got %d", hits.Load())
	}
}

func TestHardening_ReadOnlyWebhookMode(t *testing.T) {
	v := &Views{
		WebhookReadOnly: true,
	}
	handler := v.WebhookHandler()

	// GET /healthz and GET /v1/config work in readonly mode.
	for _, ep := range []string{"/healthz", "/v1/config", "/v1/sources"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("readonly GET %s = %d, want 200", ep, w.Code)
		}
	}

	// PUT, PATCH, DELETE return 405 Method Not Allowed.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/v1/config"},
		{http.MethodPatch, "/v1/views/dc1/records"},
		{http.MethodDelete, "/v1/sources/deploy-bot"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader([]byte(`{}`)))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("readonly %s %s = %d, want 405", tc.method, tc.path, w.Code)
		}
	}
}

func TestHardening_DeferredPersistedOverlayRetry(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	overlaysPath := filepath.Join(dir, "overlays.yaml")

	// Pre-write overlays.yaml referencing dc1 from base.
	if err := os.WriteFile(overlaysPath, []byte(`
version: 1
layers:
  - name: deploy-bot
    priority: 1000
    kind: dynamic
    version: 1
    views:
      - name: dc1
        records:
          - name: api.example.internal
            ttl: 60
            type: A
            value: 100.64.1.99
`), 0o644); err != nil {
		t.Fatal(err)
	}

	v := &Views{
		ConfigSource:       basePath,
		ConfigSchema:       SchemaYAML,
		WebhookPersist:     true,
		WebhookPersistPath: overlaysPath,
		persistedPending:   true,
	}

	// Simulate base becoming available after initial startup failure.
	if err := os.WriteFile(basePath, []byte(`
version: 1
views:
  - name: dc1
    match: { prefixes: [192.168.1.0/24] }
    records:
      - name: db.example.internal
        type: A
        value: 100.64.1.10
`), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if _, hasAPI := v.Snapshot().Views["dc1"].Names["api.example.internal."]; !hasAPI {
		t.Fatalf("deferred persisted overlay was not replayed after base recovered")
	}
}
