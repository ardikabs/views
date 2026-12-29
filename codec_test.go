package views

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestCodec_YAMLAndJSONRoundTripEquivalence(t *testing.T) {
	yamlBytes, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatalf("read config.example.yaml: %v", err)
	}

	var fromYAML Config
	if err := decodePayload(yamlBytes, SchemaYAML, &fromYAML); err != nil {
		t.Fatalf("decode YAML: %v", err)
	}

	jsonBytes, err := encodePayload(fromYAML, SchemaJSON)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}

	var fromJSON Config
	if err := decodePayload(jsonBytes, SchemaJSON, &fromJSON); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}

	yamlAgain, err := encodePayload(fromJSON, SchemaYAML)
	if err != nil {
		t.Fatalf("re-encode YAML: %v", err)
	}

	var roundTripped Config
	if err := decodePayload(yamlAgain, SchemaYAML, &roundTripped); err != nil {
		t.Fatalf("re-decode YAML: %v", err)
	}

	snap1, err := BuildSnapshot(1, "yaml", fromYAML)
	if err != nil {
		t.Fatalf("BuildSnapshot(yaml): %v", err)
	}
	snap2, err := BuildSnapshot(1, "json", roundTripped)
	if err != nil {
		t.Fatalf("BuildSnapshot(json): %v", err)
	}

	if !reflect.DeepEqual(snap1.Config, snap2.Config) {
		t.Fatalf("YAML and JSON round-trip produced different Config:\nyaml: %+v\njson: %+v", snap1.Config, snap2.Config)
	}
}

func TestCodec_StrictUnknownFieldsInBothFormats(t *testing.T) {
	// Unknown typo field must be rejected in BOTH JSON and YAML.
	var cfg Config
	if err := decodePayload([]byte(`{"version":1,"acls":{},"vews":[]}`), SchemaJSON, &cfg); err == nil {
		t.Fatalf("expected error for unknown JSON field 'vews'")
	}
	if err := decodePayload([]byte("version: 1\nvews: []\n"), SchemaYAML, &cfg); err == nil {
		t.Fatalf("expected error for unknown YAML field 'vews'")
	}

	// Optional "$schema" field is explicitly permitted in both JSON and YAML.
	if err := decodePayload([]byte(`{"$schema":"./schemas/v1/config.schema.json","version":1,"views":[]}`), SchemaJSON, &cfg); err != nil {
		t.Fatalf("expected $schema allowed in JSON, got %v", err)
	}
	if err := decodePayload([]byte("$schema: ./schemas/v1/config.schema.json\nversion: 1\nviews: []\n"), SchemaYAML, &cfg); err != nil {
		t.Fatalf("expected $schema allowed in YAML, got %v", err)
	}
}

func TestCodec_ContentNegotiationAndMediaTypes(t *testing.T) {
	v := &Views{}
	handler := v.WebhookHandler()

	// 1. PUT with application/json (including $schema) succeeds.
	jsonPayload := []byte(`{
		"$schema": "./schemas/v1/config.schema.json",
		"version": 1,
		"acls": {"dc1-lan": ["192.168.1.0/24"]},
		"views": [{"name": "dc1", "match": {"acls": ["dc1-lan"]}, "records": [{"name": "db.example.internal", "type": "A", "value": "100.64.1.10"}]}]
	}`)
	req := httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader(jsonPayload))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT application/json = %d (%s), want 200", w.Code, w.Body.String())
	}

	// 2. Unsupported Content-Type returns 415 Unsupported Media Type.
	req = httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader([]byte("<config/>")))
	req.Header.Set("Content-Type", "application/xml")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("PUT application/xml = %d, want 415", w.Code)
	}

	// 3. Accept quality-value negotiation and ?format override.
	cases := []struct {
		name     string
		url      string
		accept   string
		wantType string
	}{
		{"default is JSON", "/v1/config", "", "application/json"},
		{"Accept YAML wins over lower-q JSON", "/v1/config", "application/yaml, application/json;q=0.5", "application/yaml"},
		{"Accept JSON wins over lower-q YAML", "/v1/config", "application/json, application/yaml;q=0.5", "application/json"},
		{"?format=json overrides Accept YAML", "/v1/config?format=json", "application/yaml", "application/json"},
		{"?format=yaml overrides Accept JSON", "/v1/config?format=yaml", "application/json", "application/yaml"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.url, nil)
			if tc.accept != "" {
				r.Header.Set("Accept", tc.accept)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d", tc.url, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); !strings.Contains(got, tc.wantType) {
				t.Fatalf("Content-Type = %q, want %q", got, tc.wantType)
			}
			if vary := rec.Header().Get("Vary"); !strings.Contains(vary, "Accept") {
				t.Fatalf("expected Vary: Accept header, got %q", vary)
			}
		})
	}

	// 4. PUT /v1/acls/{name} with YAML comments and "---" document separator succeeds.
	yamlACL := []byte("# updated by netops\n---\n- 192.168.1.0/24\n- 192.168.2.0/24\n")
	req = httptest.NewRequest(http.MethodPut, "/v1/acls/dc1-lan", bytes.NewReader(yamlACL))
	req.Header.Set("Content-Type", "application/yaml")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT YAML sequence with comments = %d (%s), want 200", w.Code, w.Body.String())
	}
}

func TestJSONSchemas_ValidAndMatchGoStructs(t *testing.T) {
	type schemaDoc struct {
		Properties map[string]any            `json:"properties"`
		Defs       map[string]map[string]any `json:"$defs"`
	}

	loadSchema := func(path string) schemaDoc {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var doc schemaDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("invalid JSON in %s: %v", path, err)
		}
		return doc
	}

	structJSONKeys := func(val any) map[string]struct{} {
		rt := reflect.TypeOf(val)
		keys := make(map[string]struct{}, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			tag := rt.Field(i).Tag.Get("json")
			if tag == "" || tag == "-" {
				continue
			}
			name := strings.Split(tag, ",")[0]
			keys[name] = struct{}{}
		}
		return keys
	}

	assertPropsMatch := func(label string, props map[string]any, goStruct any) {
		t.Helper()
		want := structJSONKeys(goStruct)
		if len(props) != len(want) {
			t.Fatalf("%s property count mismatch: schema=%d go=%d", label, len(props), len(want))
		}
		for k := range want {
			if _, ok := props[k]; !ok {
				t.Fatalf("%s schema missing Go struct field %q", label, k)
			}
		}
		for k := range props {
			if _, ok := want[k]; !ok {
				t.Fatalf("%s schema has extra field %q not on Go struct", label, k)
			}
		}
	}

	defProps := func(doc schemaDoc, defName string) map[string]any {
		t.Helper()
		def, ok := doc.Defs[defName]
		if !ok {
			t.Fatalf("missing $defs.%s", defName)
		}
		props, ok := def["properties"].(map[string]any)
		if !ok {
			t.Fatalf("$defs.%s missing properties map", defName)
		}
		return props
	}

	cfgDoc := loadSchema("schemas/v1/config.schema.json")
	assertPropsMatch("config.schema.json root", cfgDoc.Properties, Config{})
	assertPropsMatch("config.schema.json Defaults", defProps(cfgDoc, "Defaults"), Defaults{})
	assertPropsMatch("config.schema.json SOAConfig", defProps(cfgDoc, "SOAConfig"), SOAConfig{})
	assertPropsMatch("config.schema.json ViewSpec", defProps(cfgDoc, "ViewSpec"), ViewSpec{})
	assertPropsMatch("config.schema.json ClientMatch", defProps(cfgDoc, "ClientMatch"), ClientMatch{})
	assertPropsMatch("config.schema.json RecordSpec", defProps(cfgDoc, "RecordSpec"), RecordSpec{})

	layerDoc := loadSchema("schemas/v1/layer.schema.json")
	assertPropsMatch("layer.schema.json root", layerDoc.Properties, Layer{})
	assertPropsMatch("layer.schema.json RecordDeleteSpec", defProps(layerDoc, "RecordDeleteSpec"), RecordDeleteSpec{})

	patchDoc := loadSchema("schemas/v1/patch.schema.json")
	assertPropsMatch("patch.schema.json root", patchDoc.Properties, RecordPatch{})
	assertPropsMatch("patch.schema.json RecordSpec", defProps(patchDoc, "RecordSpec"), RecordSpec{})
	assertPropsMatch("patch.schema.json RecordDeleteSpec", defProps(patchDoc, "RecordDeleteSpec"), RecordDeleteSpec{})
}
