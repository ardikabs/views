package views

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReload_SplitAndUnifiedYAMLFiles(t *testing.T) {
	t.Run("split acls.yaml and views.yaml", func(t *testing.T) {
		dir := t.TempDir()
		aclsPath := filepath.Join(dir, "acls.yaml")
		viewsPath := filepath.Join(dir, "views.yaml")

		aclsYAML := []byte(`
dc1-lan:
  - 192.168.1.0/24
  - 172.18.0.0/16
dc2-net:
  - 10.10.0.0/16
`)
		viewsYAML := []byte(`
- name: dc1
  match:
    acls: [dc1-lan]
    prefixes:
      - 10.10.1.50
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
`)
		if err := os.WriteFile(aclsPath, aclsYAML, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(viewsPath, viewsYAML, 0o644); err != nil {
			t.Fatal(err)
		}

		v := &Views{
			ACLsSource:  aclsPath,
			ACLsSchema:  SchemaYAML,
			ViewsSource: viewsPath,
			ViewsSchema: SchemaYAML,
		}
		snap, err := v.Reload(context.Background())
		if err != nil {
			t.Fatalf("Reload failed: %v", err)
		}
		if len(snap.Config.ACLs) != 2 || len(snap.Views) != 2 || snap.TotalRecords() != 4 {
			t.Fatalf("unexpected counts: acls=%d views=%d records=%d", len(snap.Config.ACLs), len(snap.Views), snap.TotalRecords())
		}
	})

	t.Run("unified version 1 config", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "views.yaml")

		unifiedYAML := []byte(`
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
      - name: api.example.internal
        type: A
        values:
          - 100.64.1.10
          - 100.64.1.11
  - name: default
    match:
      prefixes:
        - 0.0.0.0/0
        - ::/0
    records:
      - name: env.example.internal
        type: TXT
        value: dc=default
`)
		if err := os.WriteFile(cfgPath, unifiedYAML, 0o644); err != nil {
			t.Fatal(err)
		}

		v := &Views{
			ConfigSource: cfgPath,
			ConfigSchema: SchemaYAML,
		}
		snap, err := v.Reload(context.Background())
		if err != nil {
			t.Fatalf("Reload failed: %v", err)
		}
		if snap.Config.Defaults.TTL != 120 || len(snap.Views) != 2 || snap.TotalRecords() != 3 {
			t.Fatalf("unexpected snapshot: ttl=%d views=%d records=%d", snap.Config.Defaults.TTL, len(snap.Views), snap.TotalRecords())
		}
	})
}

func TestReload_HTTPAndLastKnownGoodPreservation(t *testing.T) {
	var fail atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(`
version: 1
views:
  - name: dc1
    match:
      prefixes:
        - 192.168.1.0/24
    records:
      - name: db.example.internal
        ttl: 60
        type: A
        value: 100.64.1.100
`))
	}))
	defer srv.Close()

	v := &Views{
		ConfigSource: srv.URL,
		ConfigSchema: SchemaHTTP,
		httpClient:   srv.Client(),
	}

	snap1, err := v.Reload(context.Background())
	if err != nil {
		t.Fatalf("initial HTTP reload failed: %v", err)
	}
	if snap1.Version != 1 || snap1.TotalRecords() != 1 {
		t.Fatalf("unexpected snapshot v%d (%d records)", snap1.Version, snap1.TotalRecords())
	}

	fail.Store(true)
	if _, err := v.Reload(context.Background()); err == nil {
		t.Fatalf("expected error on HTTP 500")
	}

	cur := v.Snapshot()
	if cur == nil || cur.Version != 1 || cur.TotalRecords() != 1 {
		t.Fatalf("previous snapshot was not preserved after reload failure: %+v", cur)
	}
}

func TestOriginRender(t *testing.T) {
	dir := t.TempDir()
	o := Origin{
		Name:       "example.internal",
		DefaultTTL: 300,
		SOA: SOA{
			MName:            "ns1.example.internal",
			RName:            "admin.example.internal",
			Serial:           2026122901,
			Refresh:          10000,
			Retry:            2400,
			Expire:           604800,
			NegativeCacheTTL: 3600,
		},
		Records: []Record{
			{Name: "@", TTL: 500, QClass: ClassINET, QType: TypeNS, Value: "ns1.example.internal"},
			{Name: "db", TTL: 60, QClass: ClassINET, QType: TypeA, Value: "100.64.0.100"},
			{Name: "db6", TTL: 60, QClass: ClassINET, QType: TypeAAAA, Value: "2001:db8::68"},
			{Name: "info", TTL: 60, QClass: ClassINET, QType: TypeTXT, Value: "env=prod&role=db"},
		},
	}

	if err := o.Render(dir); err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "db.example.internal"))
	if err != nil {
		t.Fatalf("read generated zone: %v", err)
	}
	content := string(raw)

	for _, want := range []string{
		"$ORIGIN example.internal.",
		"@ IN SOA ns1.example.internal. admin.example.internal.",
		"db 60 IN A 100.64.0.100",
		"db6 60 IN AAAA 2001:db8::68",
		`info 60 IN TXT "env=prod&role=db"`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("generated zone missing %q:\n%s", want, content)
		}
	}
}
