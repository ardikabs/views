package views

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/fall"
	"github.com/miekg/dns"
)

func signPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

func TestWebhook_FullLifecycleAndRoundTrip(t *testing.T) {
	persistFile := filepath.Join(t.TempDir(), "views.yaml")
	v := &Views{
		Zones:              []string{"example.internal."},
		Fall:               fall.F{Zones: []string{"."}},
		WebhookSecret:      "top-secret",
		WebhookPersist:     true,
		WebhookPersistPath: persistFile,
	}
	handler := v.WebhookHandler()

	// 1. /healthz is unauthenticated.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", rec.Code)
	}

	// 2. Unauthenticated PUT /v1/config returns 401.
	yamlBody := []byte(`
version: 1
defaults:
  ttl: 120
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
        value: 100.64.1.50
`)
	req = httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader(yamlBody))
	req.Header.Set("Content-Type", "application/yaml")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PUT /v1/config = %d, want 401", rec.Code)
	}

	// 3. HMAC-authenticated PUT /v1/config succeeds and updates live DNS immediately.
	req = httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader(yamlBody))
	req.Header.Set("Content-Type", "application/yaml")
	req.Header.Set(signatureHeader, signPayload("top-secret", yamlBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HMAC PUT /v1/config = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	dnsRec := newTestRecorder("192.168.1.20")
	q := new(dns.Msg)
	q.SetQuestion("db.example.internal.", dns.TypeA)
	if rc, err := v.ServeDNS(context.Background(), dnsRec, q); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("ServeDNS after webhook push = (%d, %v)", rc, err)
	}
	if len(dnsRec.Msg.Answer) != 1 || dnsRec.Msg.Answer[0].(*dns.A).A.String() != "100.64.1.50" {
		t.Fatalf("unexpected DNS answer after webhook push: %v", dnsRec.Msg.Answer)
	}

	// 4. Deleting an ACL still referenced by dc1 returns 409 Conflict.
	req = httptest.NewRequest(http.MethodDelete, "/v1/acls/dc1-lan", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE in-use ACL = %d (%s), want 409", rec.Code, rec.Body.String())
	}

	// 5. PUT /v1/acls/{name} updates CIDR prefixes live (bare array form).
	req = httptest.NewRequest(http.MethodPut, "/v1/acls/dc1-lan", bytes.NewReader([]byte(`["192.168.1.0/24", "192.168.2.0/24"]`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/acls/dc1-lan = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// 6. PATCH /v1/views/dc1/records upserts multi-value A RRset and adds TXT.
	patchBody := []byte(`{
		"upsert": [
			{"name": "db.example.internal", "ttl": 60, "type": "A", "values": ["100.64.1.98", "100.64.1.99"]},
			{"name": "web.example.internal", "type": "TXT", "value": "v2"}
		]
	}`)
	req = httptest.NewRequest(http.MethodPatch, "/v1/views/dc1/records", bytes.NewReader(patchBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/views/dc1/records = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	dnsRec = newTestRecorder("192.168.2.10")
	if rc, err := v.ServeDNS(context.Background(), dnsRec, q); err != nil || rc != dns.RcodeSuccess {
		t.Fatalf("ServeDNS after PATCH = (%d, %v)", rc, err)
	}
	if len(dnsRec.Msg.Answer) != 2 {
		t.Fatalf("expected 2 A records from RRset, got %v", dnsRec.Msg.Answer)
	}

	// 7. PATCH on nonexistent view returns 404 (never creates orphan view).
	req = httptest.NewRequest(http.MethodPatch, "/v1/views/missing/records", bytes.NewReader(patchBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("PATCH nonexistent view = %d, want 404", rec.Code)
	}

	// 8. GET /v1/config (YAML) is round-trip compatible with PUT /v1/config and sets snapshot headers.
	req = httptest.NewRequest(http.MethodGet, "/v1/config?format=yaml", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/yaml") {
		t.Fatalf("GET /v1/config YAML = %d (%s)", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("X-Views-Snapshot-Version") == "" {
		t.Fatalf("missing X-Views-Snapshot-Version header")
	}

	roundTripYAML := rec.Body.Bytes()
	req = httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader(roundTripYAML))
	req.Header.Set("Content-Type", "application/yaml")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("round-trip PUT /v1/config = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// 9. Persisted overlays file reloads cleanly into a fresh Views instance via LoadPersistedOverlays.
	if _, err := os.Stat(persistFile); err != nil {
		t.Fatalf("persisted file not written: %v", err)
	}
	v2 := &Views{WebhookPersist: true, WebhookPersistPath: persistFile}
	if err := v2.LoadPersistedOverlays(); err != nil {
		t.Fatalf("LoadPersistedOverlays failed: %v", err)
	}
	if snap2 := v2.Snapshot(); snap2 == nil || snap2.TotalRecords() != 3 {
		t.Fatalf("persisted overlay total records = %v, want 3", snap2)
	}

	// 10. PUT /v1/views/{name}, GET /v1/views/{name}, DELETE /v1/views/{name}, then DELETE ACL succeeds.
	newView := []byte(`{"match":{"prefixes":["10.20.0.0/16"]},"records":[{"name":"app.example.internal","type":"A","value":"100.64.2.1"}]}`)
	req = httptest.NewRequest(http.MethodPut, "/v1/views/dc2", bytes.NewReader(newView))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/views/dc2 = %d (%s)", rec.Code, rec.Body.String())
	}

	for _, ep := range []string{"/v1/acls", "/v1/views", "/v1/views/dc2"} {
		req = httptest.NewRequest(http.MethodGet, ep, nil)
		req.Header.Set("Authorization", "Bearer top-secret")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", ep, rec.Code)
		}
	}

	req = httptest.NewRequest(http.MethodDelete, "/v1/views/dc1", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/views/dc1 = %d (%s)", rec.Code, rec.Body.String())
	}

	// Now dc1-lan ACL is unreferenced and can be deleted cleanly.
	req = httptest.NewRequest(http.MethodDelete, "/v1/acls/dc1-lan", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE unreferenced ACL = %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

func TestWebhook_ReloadEndpoint(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "views.yaml")
	initial := []byte(`
version: 1
views:
  - name: dc1
    match:
      prefixes: ["192.168.1.0/24"]
    records:
      - name: db.example.internal
        ttl: 60
        type: A
        value: 100.64.1.1
`)
	if err := os.WriteFile(cfgPath, initial, 0o644); err != nil {
		t.Fatal(err)
	}

	v := &Views{ConfigSource: cfgPath, ConfigSchema: SchemaYAML}
	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	updated := strings.ReplaceAll(string(initial), "100.64.1.1", "100.64.1.2")
	if err := os.WriteFile(cfgPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/reload", nil)
	rec := httptest.NewRecorder()
	v.WebhookHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/reload = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	var resp mutationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Status != "reloaded" || resp.Version != 2 {
		t.Fatalf("unexpected reload response: %+v", resp)
	}
}
