package views

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseSourceScope(t *testing.T) {
	t.Run("empty tokens defaults to all", func(t *testing.T) {
		sc, err := ParseSourceScope(nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sc.AllowDefaults || !sc.AllowACLs || !sc.AllowMatch || !sc.AllowRecords {
			t.Fatalf("expected all capabilities enabled: %+v", sc)
		}
	})

	t.Run("acls only", func(t *testing.T) {
		sc, err := ParseSourceScope([]string{"acls"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sc.AllowACLs || sc.AllowDefaults || sc.AllowMatch || sc.AllowRecords {
			t.Fatalf("unexpected scope: %+v", sc)
		}
		if !slices.Equal(sc.Tokens(), []string{"acls"}) {
			t.Fatalf("tokens = %v, want [acls]", sc.Tokens())
		}
	})

	t.Run("records with view and zone filters", func(t *testing.T) {
		sc, err := ParseSourceScope([]string{"records", "view:dc1", "zone:svc.example.internal"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sc.AllowRecords || sc.AllowMatch || sc.AllowACLs || sc.AllowDefaults {
			t.Fatalf("unexpected capabilities: %+v", sc)
		}
		if !slices.Equal(sc.Views, []string{"dc1"}) || !slices.Equal(sc.Zones, []string{"svc.example.internal."}) {
			t.Fatalf("unexpected filters: views=%v zones=%v", sc.Views, sc.Zones)
		}
	})

	t.Run("invalid tokens rejected", func(t *testing.T) {
		for _, bad := range [][]string{{"bogus"}, {"view:"}, {"zone:"}} {
			if _, err := ParseSourceScope(bad); err == nil {
				t.Fatalf("expected error for tokens %v", bad)
			}
		}
	})
}

func TestReload_ConfigExampleYAML(t *testing.T) {
	v := &Views{
		ConfigSource: "config.example.yaml",
		ConfigSchema: SchemaYAML,
	}
	snap, err := v.Reload(context.Background())
	if err != nil {
		t.Fatalf("config.example.yaml failed to load: %v", err)
	}
	if len(snap.Config.ACLs) != 2 || len(snap.Views) != 3 {
		t.Fatalf("unexpected config.example.yaml counts: acls=%d views=%d", len(snap.Config.ACLs), len(snap.Views))
	}
}

func TestSourceScope_PullEnforcement(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	netopsPath := filepath.Join(dir, "netops.yaml")
	catalogPath := filepath.Join(dir, "catalog.yaml")

	baseYAML := []byte(`
version: 1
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
  - name: dc2
    match:
      prefixes:
        - 10.10.0.0/16
`)
	if err := os.WriteFile(basePath, baseYAML, 0o644); err != nil {
		t.Fatal(err)
	}

	// Valid scoped feeds: netops only touches acls, catalog only touches dc1 + svc.example.internal.
	if err := os.WriteFile(netopsPath, []byte(`
version: 1
acls:
  dc1-lan:
    - 192.168.1.0/24
    - 192.168.2.0/24
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(catalogPath, []byte(`
version: 1
views:
  - name: dc1
    records:
      - name: payments.svc.example.internal
        ttl: 30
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

	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatalf("valid scoped Reload failed: %v", err)
	}

	// Verify ListSources reports active scope tokens.
	summaries := v.ListSources()
	if len(summaries) != 3 {
		t.Fatalf("expected 3 source summaries, got %d", len(summaries))
	}
	if !slices.Equal(summaries[1].Scopes, []string{"acls"}) {
		t.Fatalf("netops scopes = %v, want [acls]", summaries[1].Scopes)
	}

	// Violation 1: netops (acls-only) attempts to inject a DNS record -> rejected, previous snapshot preserved.
	if err := os.WriteFile(netopsPath, []byte(`
version: 1
acls:
  dc1-lan: [192.168.1.0/24]
views:
  - name: dc1
    records:
      - name: rogue.example.internal
        type: A
        value: 1.2.3.4
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ReloadSource(context.Background(), "netops"); !errors.Is(err, ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for netops injecting views, got %v", err)
	}
	if _, leaked := v.Snapshot().Views["dc1"].Names["rogue.example.internal."]; leaked {
		t.Fatalf("rogue record leaked into snapshot after scope violation")
	}

	// Restore valid netops.
	if err := os.WriteFile(netopsPath, []byte("version: 1\nacls:\n  dc1-lan: [192.168.1.0/24]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Violation 2: catalog attempts to write outside zone:svc.example.internal (including suffix trick evilsvc.example.internal).
	for _, badCatalog := range []struct {
		name string
		yaml string
	}{
		{
			name: "outside zone",
			yaml: "version: 1\nviews:\n  - name: dc1\n    records:\n      - name: db.example.internal\n        type: A\n        value: 9.9.9.9\n",
		},
		{
			name: "zone boundary suffix trick",
			yaml: "version: 1\nviews:\n  - name: dc1\n    records:\n      - name: api.evilsvc.example.internal\n        type: A\n        value: 9.9.9.9\n",
		},
		{
			name: "disallowed view dc2",
			yaml: "version: 1\nviews:\n  - name: dc2\n    records:\n      - name: api.svc.example.internal\n        type: A\n        value: 9.9.9.9\n",
		},
		{
			name: "attempt to overwrite view match",
			yaml: "version: 1\nviews:\n  - name: dc1\n    match:\n      prefixes: [0.0.0.0/0]\n    records:\n      - name: api.svc.example.internal\n        type: A\n        value: 9.9.9.9\n",
		},
		{
			name: "attempt to create new view",
			yaml: "version: 1\nviews:\n  - name: dc1\n    records:\n      - name: api.svc.example.internal\n        type: A\n        value: 9.9.9.9\n  - name: brand-new\n    records:\n      - name: api.svc.example.internal\n        type: A\n        value: 9.9.9.9\n",
		},
		{
			name: "attempt to touch acls",
			yaml: "version: 1\nacls:\n  dc1-lan: [0.0.0.0/0]\n",
		},
	} {
		t.Run("catalog "+badCatalog.name, func(t *testing.T) {
			if err := os.WriteFile(catalogPath, []byte(badCatalog.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := v.ReloadSource(context.Background(), "catalog"); !errors.Is(err, ErrScopeViolation) {
				t.Fatalf("expected ErrScopeViolation for %s, got %v", badCatalog.name, err)
			}
		})
	}
}

func TestSourceScope_WebhookPolicyReturns403(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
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

	aclsOnly, _ := ParseSourceScope([]string{"acls"})
	recordsZone, _ := ParseSourceScope([]string{"records", "view:dc1", "zone:svc.example.internal"})

	v := &Views{
		ConfigSource: basePath,
		ConfigSchema: SchemaYAML,
		SourcePolicies: map[string]SourceScope{
			"netops-push": aclsOnly,
			"*":           recordsZone, // default policy for unlisted dynamic callers
		},
	}
	if _, err := v.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	handler := v.WebhookHandler()

	// netops-push can update ACLs (200 OK).
	req := httptest.NewRequest(http.MethodPut, "/v1/acls/dc1-lan?source=netops-push", bytes.NewReader([]byte(`["192.168.1.0/24","192.168.9.0/24"]`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("netops-push ACL update = %d (%s), want 200", w.Code, w.Body.String())
	}

	// netops-push CANNOT patch records (403 Forbidden).
	patchOK := []byte(`{"upsert":[{"name":"api.svc.example.internal","ttl":30,"type":"A","value":"100.64.1.50"}]}`)
	req = httptest.NewRequest(http.MethodPatch, "/v1/views/dc1/records?source=netops-push", bytes.NewReader(patchOK))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("netops-push PATCH records = %d (%s), want 403", w.Code, w.Body.String())
	}

	// Unlisted caller "deploy-bot" falls under "*" policy: allowed to patch svc.example.internal in dc1 (200 OK).
	req = httptest.NewRequest(http.MethodPatch, "/v1/views/dc1/records?source=deploy-bot", bytes.NewReader(patchOK))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("deploy-bot PATCH svc record = %d (%s), want 200", w.Code, w.Body.String())
	}

	// deploy-bot CANNOT touch ACLs (403 Forbidden).
	req = httptest.NewRequest(http.MethodPut, "/v1/acls/dc1-lan?source=deploy-bot", bytes.NewReader([]byte(`["0.0.0.0/0"]`)))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("deploy-bot PUT acl = %d (%s), want 403", w.Code, w.Body.String())
	}

	// deploy-bot CANNOT patch record outside zone:svc.example.internal (403 Forbidden).
	patchBadZone := []byte(`{"upsert":[{"name":"db.example.internal","ttl":30,"type":"A","value":"9.9.9.9"}]}`)
	req = httptest.NewRequest(http.MethodPatch, "/v1/views/dc1/records?source=deploy-bot", bytes.NewReader(patchBadZone))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("deploy-bot PATCH out-of-zone = %d (%s), want 403", w.Code, w.Body.String())
	}
}
