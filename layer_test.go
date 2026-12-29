package views

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/fall"
	"github.com/miekg/dns"
)

type stubSource struct {
	name  string
	layer Layer
}

func (s *stubSource) Name() string { return s.name }
func (s *stubSource) Load(_ context.Context) (Layer, error) {
	return s.layer, nil
}

func TestLayeredSources_BasePullAndDynamicOverlaysSurviveReload(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	netopsPath := filepath.Join(dir, "netops.yaml")
	overlaysPath := filepath.Join(dir, "overlays.yaml")

	baseYAML := []byte(`
version: 1
defaults:
  ttl: 300
acls:
  dc1-lan:
    - 192.168.1.0/24
views:
  - name: dc1
    match:
      acls: [dc1-lan]
    records:
      - name: db.example.internal
        type: A
        value: 100.64.1.10
      - name: web.example.internal
        type: A
        value: 100.64.1.20
`)
	netopsYAML := []byte(`
version: 1
acls:
  dc1-lan:
    - 192.168.1.0/24
    - 192.168.2.0/24
`)

	if err := os.WriteFile(basePath, baseYAML, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(netopsPath, netopsYAML, 0o644); err != nil {
		t.Fatal(err)
	}

	v := &Views{
		Zones:        []string{"example.internal."},
		Fall:         fall.F{Zones: []string{"."}},
		ConfigSource: basePath,
		ConfigSchema: SchemaYAML,
		ExtraSources: []ExternalPullSource{
			{Name: "netops", Location: netopsPath, Schema: SchemaYAML, Priority: pullSourceBasePriority},
		},
		WebhookPersist:     true,
		WebhookPersistPath: overlaysPath,
	}

	// Register a programmatic Go Source provider too.
	if err := v.RegisterSource(&stubSource{
		name: "k8s",
		layer: Layer{
			Views: []ViewSpec{{
				Name: "dc1",
				Records: []RecordSpec{
					{Name: "svc.example.internal", TTL: 30, Type: "A", Value: "100.64.9.9"},
				},
			}},
		},
	}); err != nil {
		t.Fatalf("RegisterSource failed: %v", err)
	}

	// 1. Initial Reload merges base + netops + k8s.
	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Client from 192.168.2.5 matches dc1 via netops ACL overlay and gets k8s svc record.
	rec := newTestRecorder("192.168.2.5")
	q := new(dns.Msg)
	q.SetQuestion("svc.example.internal.", dns.TypeA)
	if rc, err := v.ServeDNS(context.Background(), rec, q); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("ServeDNS(svc) = (%d, %v)", rc, err)
	}
	if len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != "100.64.9.9" {
		t.Fatalf("unexpected svc answer: %v", rec.Msg.Answer)
	}

	// 2. Push a dynamic partial record override via named webhook source "deploy-bot".
	handler := v.WebhookHandler()
	patchBody := []byte(`{
		"upsert": [
			{"name": "db.example.internal", "ttl": 60, "type": "A", "value": "100.64.1.99"}
		],
		"delete": [
			{"name": "web.example.internal", "type": "A"}
		]
	}`)
	req := httptest.NewRequest(http.MethodPatch, "/v1/views/dc1/records?source=deploy-bot", bytes.NewReader(patchBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH deploy-bot = %d (%s), want 200", w.Code, w.Body.String())
	}

	// Verify base.yaml was NOT modified on disk while overlays.yaml was written!
	diskBase, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskBase, baseYAML) {
		t.Fatalf("base.yaml was unexpectedly modified")
	}
	if _, err := os.Stat(overlaysPath); err != nil {
		t.Fatalf("overlays.yaml not written: %v", err)
	}

	// 3. Update base.yaml on disk (add cache.example.internal) and trigger periodic Reload.
	updatedBase := append(bytes.Clone(baseYAML), []byte(`
      - name: cache.example.internal
        type: A
        value: 100.64.1.30
`)...)
	if err := os.WriteFile(basePath, updatedBase, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("Reload after base update failed: %v", err)
	}

	// After base reload:
	// - db.example.internal MUST still be deploy-bot's 100.64.1.99!
	// - cache.example.internal MUST now be served from updated base!
	// - web.example.internal MUST stay deleted by deploy-bot's tombstone!
	assertA := func(name, wantIP string) {
		t.Helper()
		r := newTestRecorder("192.168.2.5")
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		rc, err := v.ServeDNS(context.Background(), r, m)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("query %s = (%d, %v)", name, rc, err)
		}
		if len(r.Msg.Answer) != 1 || r.Msg.Answer[0].(*dns.A).A.String() != wantIP {
			t.Fatalf("query %s got %v, want %s", name, r.Msg.Answer, wantIP)
		}
	}
	assertA("db.example.internal.", "100.64.1.99")
	assertA("cache.example.internal.", "100.64.1.30")

	if _, exists := v.Snapshot().Views["dc1"].Names["web.example.internal."]; exists {
		t.Fatalf("web.example.internal. should remain deleted by deploy-bot tombstone after base reload")
	}

	// 4. Simulate CoreDNS restart: fresh Views loads base + netops + persisted overlays.yaml.
	vRestarted := &Views{
		Zones:        []string{"example.internal."},
		Fall:         fall.F{Zones: []string{"."}},
		ConfigSource: basePath,
		ConfigSchema: SchemaYAML,
		ExtraSources: []ExternalPullSource{
			{Name: "netops", Location: netopsPath, Schema: SchemaYAML, Priority: pullSourceBasePriority},
		},
		WebhookPersist:     true,
		WebhookPersistPath: overlaysPath,
	}
	if _, err := vRestarted.Reload(context.Background()); err != nil {
		t.Fatalf("restarted Reload failed: %v", err)
	}
	if err := vRestarted.LoadPersistedOverlays(); err != nil {
		t.Fatalf("restarted LoadPersistedOverlays failed: %v", err)
	}

	r := newTestRecorder("192.168.2.5")
	m := new(dns.Msg)
	m.SetQuestion("db.example.internal.", dns.TypeA)
	if rc, err := vRestarted.ServeDNS(context.Background(), r, m); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("restarted ServeDNS = (%d, %v)", rc, err)
	}
	if len(r.Msg.Answer) != 1 || r.Msg.Answer[0].(*dns.A).A.String() != "100.64.1.99" {
		t.Fatalf("restarted instance lost persisted overlay: got %v", r.Msg.Answer)
	}

	// 5. Deleting the dynamic source "deploy-bot" cleanly reverts dc1 back to base.
	req = httptest.NewRequest(http.MethodDelete, "/v1/sources/deploy-bot", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/sources/deploy-bot = %d (%s), want 200", w.Code, w.Body.String())
	}
	assertA("db.example.internal.", "100.64.1.10")
	assertA("web.example.internal.", "100.64.1.20")

	// 6. Pull sources ("base", "netops") cannot be mutated via dynamic endpoints.
	for _, badTarget := range []string{"base", "netops"} {
		req = httptest.NewRequest(http.MethodDelete, "/v1/sources/"+badTarget, nil)
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("DELETE pull source %q = %d, want 400", badTarget, w.Code)
		}
	}

	// 7. Single-source reload (`POST /v1/reload?source=netops`) works cleanly.
	req = httptest.NewRequest(http.MethodPost, "/v1/reload?source=netops", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /v1/reload?source=netops = %d (%s), want 200", w.Code, w.Body.String())
	}

	// 8. GET /v1/sources and GET /v1/sources/base succeed.
	for _, ep := range []string{"/v1/sources", "/v1/sources/base", "/v1/sources/netops"} {
		req = httptest.NewRequest(http.MethodGet, ep, nil)
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", ep, w.Code)
		}
	}
}
