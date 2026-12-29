package views

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	mediaTypeJSON = "application/json"
	mediaTypeYAML = "application/yaml"
)

// ErrUnsupportedMediaType is returned when an HTTP request declares a Content-Type
// other than JSON or YAML.
var ErrUnsupportedMediaType = errors.New("unsupported media type")

// decodePayload strictly decodes YAML or JSON bytes into out, rejecting unknown
// fields identically in both formats so configuration typos fail fast.
func decodePayload(data []byte, schema string, out any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("payload must not be empty")
	}

	if schema == SchemaJSON {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(out); err != nil {
			return err
		}
		// Reject trailing garbage after the first JSON value.
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return fmt.Errorf("unexpected trailing data after JSON document")
		}
		return nil
	}

	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("payload must not be empty")
		}
		return err
	}
	return nil
}

// encodePayload encodes in as canonical JSON or YAML.
func encodePayload(in any, schema string) ([]byte, error) {
	if schema == SchemaJSON {
		b, err := json.MarshalIndent(in, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(b, '\n'), nil
	}
	return yaml.Marshal(in)
}

// detectMediaSchema maps an HTTP Content-Type header to SchemaJSON or SchemaYAML.
// An empty Content-Type defaults to SchemaYAML (which accepts both YAML and JSON).
// Any explicit non-JSON, non-YAML media type returns ErrUnsupportedMediaType.
func detectMediaSchema(contentType string) (string, error) {
	if strings.TrimSpace(contentType) == "" {
		return SchemaYAML, nil
	}

	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("%w: invalid Content-Type %q", ErrUnsupportedMediaType, contentType)
	}

	lower := strings.ToLower(mediaType)
	switch {
	case lower == mediaTypeJSON || lower == "text/json" || strings.HasSuffix(lower, "+json"):
		return SchemaJSON, nil
	case lower == mediaTypeYAML || lower == "application/x-yaml" || lower == "text/yaml" || lower == "text/x-yaml" || strings.HasSuffix(lower, "+yaml"):
		return SchemaYAML, nil
	default:
		return "", fmt.Errorf("%w: %q (supported: application/json, application/yaml)", ErrUnsupportedMediaType, mediaType)
	}
}

// negotiateResponseSchema selects SchemaJSON or SchemaYAML according to:
//  1. Explicit ?format=json or ?format=yaml query parameter.
//  2. RFC 9110 Accept header media types and quality weights (q=).
//  3. Default: SchemaJSON.
func negotiateResponseSchema(r *http.Request) string {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case SchemaYAML, "yml":
		return SchemaYAML
	case SchemaJSON:
		return SchemaJSON
	}

	accept := strings.TrimSpace(r.Header.Get("Accept"))
	if accept == "" {
		return SchemaJSON
	}

	jsonQ := -1.0
	yamlQ := -1.0
	wildcardQ := -1.0

	for _, part := range strings.Split(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}

		q := 1.0
		if qStr, ok := params["q"]; ok {
			parsed, err := strconv.ParseFloat(qStr, 64)
			if err != nil || parsed < 0 || parsed > 1 {
				continue
			}
			q = parsed
		}

		lower := strings.ToLower(mediaType)
		switch {
		case lower == mediaTypeJSON || lower == "text/json" || strings.HasSuffix(lower, "+json"):
			if q > jsonQ {
				jsonQ = q
			}
		case lower == mediaTypeYAML || lower == "application/x-yaml" || lower == "text/yaml" || lower == "text/x-yaml" || strings.HasSuffix(lower, "+yaml"):
			if q > yamlQ {
				yamlQ = q
			}
		case lower == "*/*" || lower == "application/*":
			if q > wildcardQ {
				wildcardQ = q
			}
		}
	}

	if yamlQ > 0 && yamlQ > jsonQ {
		return SchemaYAML
	}
	if jsonQ > 0 {
		return SchemaJSON
	}
	if wildcardQ >= 0 {
		return SchemaJSON
	}
	return SchemaJSON
}

// decodeACLPrefixesBody decodes PUT /v1/acls/{name} in either YAML or JSON,
// accepting both a bare sequence (["10.0.0.0/8"]) and an object ({"prefixes": [...]}),
// including YAML documents with leading comments or "---" document separators.
func decodeACLPrefixesBody(schema string, body []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("request body must not be empty")
	}

	// Inspect the root YAML/JSON AST node kind (YAML 1.2 is a superset of JSON).
	var root yaml.Node
	if err := yaml.Unmarshal(trimmed, &root); err != nil {
		return nil, err
	}
	node := &root
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}

	switch node.Kind {
	case yaml.SequenceNode:
		var prefixes []string
		if err := decodePayload(trimmed, schema, &prefixes); err != nil {
			return nil, err
		}
		return prefixes, nil

	case yaml.MappingNode:
		var obj aclPrefixesBody
		if err := decodePayload(trimmed, schema, &obj); err != nil {
			return nil, err
		}
		return obj.Prefixes, nil

	default:
		return nil, fmt.Errorf("expected array of prefixes or object with 'prefixes' field")
	}
}
