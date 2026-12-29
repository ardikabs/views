package views

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	// BaseSourceName is the reserved layer name for the primary Corefile config
	// (or split acls + views) pull source.
	BaseSourceName = "base"
	// WebhookSourceName is the default dynamic overlay layer name for webhook writes.
	WebhookSourceName = "webhook"

	baseLayerPriority      = 0
	pullSourceBasePriority = 100
	pullSourcePriorityStep = 10
	defaultDynamicPriority = 1000
)

// LayerKind distinguishes pull-managed layers from live dynamic overlays.
type LayerKind string

const (
	// LayerKindPull marks a layer refreshed from a pull source (file, HTTP, or Go Source).
	LayerKindPull LayerKind = "pull"
	// LayerKindDynamic marks a layer updated live via webhook or SetLayer/DeleteLayer.
	LayerKindDynamic LayerKind = "dynamic"
)

// Source represents a pluggable external configuration provider (file, HTTP,
// Kubernetes, Consul, etcd, etc.) that supplies a named configuration layer.
type Source interface {
	Name() string
	Load(ctx context.Context) (Layer, error)
}

// Layer represents a partial or complete configuration slice owned by a single
// named source. Higher-priority layers merge deterministically over lower ones.
type Layer struct {
	Schema        string                        `yaml:"$schema,omitempty" json:"$schema,omitempty"`
	Name          string                        `yaml:"name,omitempty" json:"name,omitempty"`
	Priority      int                           `yaml:"priority,omitempty" json:"priority,omitempty"`
	Kind          LayerKind                     `yaml:"kind,omitempty" json:"kind,omitempty"`
	UpdatedAt     time.Time                     `yaml:"updated_at,omitempty" json:"updated_at,omitempty"`
	Version       int                           `yaml:"version,omitempty" json:"version,omitempty"`
	Defaults      Defaults                      `yaml:"defaults,omitempty" json:"defaults,omitempty"`
	ACLs          map[string][]string           `yaml:"acls,omitempty" json:"acls,omitempty"`
	Views         []ViewSpec                    `yaml:"views,omitempty" json:"views,omitempty"`
	DeleteACLs    []string                      `yaml:"delete_acls,omitempty" json:"delete_acls,omitempty"`
	DeleteViews   []string                      `yaml:"delete_views,omitempty" json:"delete_views,omitempty"`
	DeleteRecords map[string][]RecordDeleteSpec `yaml:"delete_records,omitempty" json:"delete_records,omitempty"`
}

// OverlayStore is the on-disk persistence format written by webhook_persist.
type OverlayStore struct {
	Version int     `yaml:"version" json:"version"`
	Layers  []Layer `yaml:"layers" json:"layers"`
}

// SourceSummary describes an active configuration layer for inspection endpoints.
type SourceSummary struct {
	Name        string    `yaml:"name" json:"name"`
	Kind        LayerKind `yaml:"kind" json:"kind"`
	Priority    int       `yaml:"priority" json:"priority"`
	Scopes      []string  `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	Digest      string    `yaml:"digest,omitempty" json:"digest,omitempty"`
	Healthy     bool      `yaml:"healthy" json:"healthy"`
	Quarantined bool      `yaml:"quarantined,omitempty" json:"quarantined,omitempty"`
	LastSuccess time.Time `yaml:"last_success,omitempty" json:"last_success,omitempty"`
	LastError   string    `yaml:"last_error,omitempty" json:"last_error,omitempty"`
	UpdatedAt   time.Time `yaml:"updated_at,omitempty" json:"updated_at,omitempty"`
	ACLs        int       `yaml:"acls" json:"acls"`
	Views       int       `yaml:"views" json:"views"`
	Records     int       `yaml:"records" json:"records"`
}

// CloneLayer returns a deep copy of l.
func CloneLayer(l Layer) Layer {
	out := Layer{
		Name:      l.Name,
		Priority:  l.Priority,
		Kind:      l.Kind,
		UpdatedAt: l.UpdatedAt,
		Version:   l.Version,
		Defaults: Defaults{
			TTL:          l.Defaults.TTL,
			FallbackView: l.Defaults.FallbackView,
			NS:           slices.Clone(l.Defaults.NS),
			SOA:          cloneSOAConfig(l.Defaults.SOA),
		},
		DeleteACLs:  slices.Clone(l.DeleteACLs),
		DeleteViews: slices.Clone(l.DeleteViews),
	}
	if len(l.ACLs) > 0 {
		out.ACLs = make(map[string][]string, len(l.ACLs))
		for k, v := range l.ACLs {
			out.ACLs[k] = slices.Clone(v)
		}
	}
	if len(l.Views) > 0 {
		out.Views = make([]ViewSpec, len(l.Views))
		for i, vw := range l.Views {
			out.Views[i] = cloneViewSpec(vw)
		}
	}
	if len(l.DeleteRecords) > 0 {
		out.DeleteRecords = make(map[string][]RecordDeleteSpec, len(l.DeleteRecords))
		for k, v := range l.DeleteRecords {
			out.DeleteRecords[k] = slices.Clone(v)
		}
	}
	return out
}

func cloneViewSpec(vw ViewSpec) ViewSpec {
	recs := make([]RecordSpec, len(vw.Records))
	for i, r := range vw.Records {
		recs[i] = RecordSpec{
			Name:   r.Name,
			TTL:    r.TTL,
			Type:   r.Type,
			Value:  r.Value,
			Values: slices.Clone(r.Values),
		}
	}
	return ViewSpec{
		Name:     vw.Name,
		Fallback: vw.Fallback,
		Match: ClientMatch{
			ACLs:     slices.Clone(vw.Match.ACLs),
			Prefixes: slices.Clone(vw.Match.Prefixes),
		},
		Records: recs,
	}
}

func sortLayers(layers []Layer) []Layer {
	sorted := make([]Layer, len(layers))
	for i, l := range layers {
		sorted[i] = CloneLayer(l)
	}
	slices.SortFunc(sorted, func(a, b Layer) int {
		if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return sorted
}

// MergeLayers deterministically merges an arbitrary slice of named layers into
// a single version 1 Config without scope restrictions.
func MergeLayers(layers []Layer) (Config, error) {
	return MergeLayersWithScopes(layers, nil)
}

// MergeLayersWithScopes deterministically merges layers by Priority ascending
// then Name ascending, enforcing each layer's configured SourceScope (if present
// in scopes, with "*" acting as an optional fallback for dynamic layers).
func MergeLayersWithScopes(layers []Layer, scopes map[string]SourceScope) (Config, error) {
	sorted := sortLayers(layers)

	merged := Config{
		Version: SchemaVersion,
		ACLs:    make(map[string][]string),
		Views:   []ViewSpec{},
	}

	viewIdx := make(map[string]int)

	for _, l := range sorted {
		if l.Version != 0 && l.Version != SchemaVersion {
			return Config{}, fmt.Errorf("layer %q: unsupported schema version %d (supported: %d)", l.Name, l.Version, SchemaVersion)
		}

		if sc, ok := resolveLayerScope(l, scopes); ok {
			if err := ValidateLayerScope(l, sc, viewIdx); err != nil {
				return Config{}, err
			}
		}

		if l.Defaults.TTL > 0 {
			merged.Defaults.TTL = l.Defaults.TTL
		}
		if strings.TrimSpace(l.Defaults.FallbackView) != "" {
			merged.Defaults.FallbackView = strings.TrimSpace(l.Defaults.FallbackView)
		}
		if len(l.Defaults.NS) > 0 {
			merged.Defaults.NS = slices.Clone(l.Defaults.NS)
		}
		if l.Defaults.SOA != nil {
			merged.Defaults.SOA = cloneSOAConfig(l.Defaults.SOA)
		}

		// 1. Apply ACL deletions.
		for _, rawName := range l.DeleteACLs {
			aclName := strings.TrimSpace(rawName)
			if aclName != "" {
				delete(merged.ACLs, aclName)
			}
		}

		// 2. Merge ACL additions/replacements in sorted key order.
		for _, rawName := range slices.Sorted(maps.Keys(l.ACLs)) {
			aclName := strings.TrimSpace(rawName)
			if aclName == "" {
				return Config{}, fmt.Errorf("layer %q: ACL name must not be empty", l.Name)
			}
			merged.ACLs[aclName] = slices.Clone(l.ACLs[rawName])
		}

		// 3. Apply view deletions.
		if len(l.DeleteViews) > 0 {
			dropViews := make(map[string]struct{}, len(l.DeleteViews))
			for _, rawName := range l.DeleteViews {
				if name := strings.TrimSpace(rawName); name != "" {
					dropViews[name] = struct{}{}
				}
			}
			if len(dropViews) > 0 {
				kept := make([]ViewSpec, 0, len(merged.Views))
				for _, vw := range merged.Views {
					if _, drop := dropViews[vw.Name]; drop {
						continue
					}
					kept = append(kept, vw)
				}
				merged.Views = kept
				viewIdx = rebuildViewIndex(merged.Views)
			}
		}

		// 4. Apply record deletions against existing views.
		for _, rawView := range slices.Sorted(maps.Keys(l.DeleteRecords)) {
			vName := strings.TrimSpace(rawView)
			idx, ok := viewIdx[vName]
			if !ok {
				continue
			}
			specs := l.DeleteRecords[rawView]
			filtered, err := filterDeletedRecords(merged.Views[idx].Records, specs)
			if err != nil {
				return Config{}, fmt.Errorf("layer %q delete_records.%s: %w", l.Name, vName, err)
			}
			merged.Views[idx].Records = filtered
		}

		// 5. Merge views (co-located matchers + RRsets).
		seenInLayer := make(map[string]struct{}, len(l.Views))
		for i, rv := range l.Views {
			vName := strings.TrimSpace(rv.Name)
			if vName == "" {
				return Config{}, fmt.Errorf("layer %q views[%d]: view name must not be empty", l.Name, i)
			}
			if _, dup := seenInLayer[vName]; dup {
				return Config{}, fmt.Errorf("layer %q views[%d]: duplicate view %q", l.Name, i, vName)
			}
			seenInLayer[vName] = struct{}{}

			vw := cloneViewSpec(rv)
			vw.Name = vName
			if l.Defaults.TTL > 0 {
				for j := range vw.Records {
					if vw.Records[j].TTL == 0 {
						vw.Records[j].TTL = l.Defaults.TTL
					}
				}
			}

			idx, exists := viewIdx[vName]
			if !exists {
				viewIdx[vName] = len(merged.Views)
				merged.Views = append(merged.Views, vw)
				continue
			}

			// Existing view: inherit Match and Fallback when overlay omits them.
			if len(vw.Match.ACLs) > 0 || len(vw.Match.Prefixes) > 0 {
				merged.Views[idx].Match = vw.Match
			}
			if strings.TrimSpace(vw.Fallback) != "" {
				merged.Views[idx].Fallback = strings.TrimSpace(vw.Fallback)
			}

			// Merge RRsets by (fqdn, rrtype), preserving untouched base RRsets.
			if len(vw.Records) > 0 {
				mergedRecs, err := mergeRecordSpecs(merged.Views[idx].Records, vw.Records)
				if err != nil {
					return Config{}, fmt.Errorf("layer %q views[%d] (%s): %w", l.Name, i, vName, err)
				}
				merged.Views[idx].Records = mergedRecs
			}
		}
	}

	if len(merged.ACLs) == 0 {
		merged.ACLs = nil
	}
	return merged, nil
}

func rebuildViewIndex(views []ViewSpec) map[string]int {
	idx := make(map[string]int, len(views))
	for i, vw := range views {
		idx[vw.Name] = i
	}
	return idx
}

func filterDeletedRecords(existing []RecordSpec, specs []RecordDeleteSpec) ([]RecordSpec, error) {
	deleteExact := make(map[recordKey]struct{})
	deleteAllName := make(map[string]struct{})

	for i, d := range specs {
		fqdn, err := normalizeFQDN(d.Name)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		if strings.TrimSpace(d.Type) == "" {
			deleteAllName[fqdn] = struct{}{}
			continue
		}
		rrtype, err := parseRRType(d.Type)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		deleteExact[recordKey{name: fqdn, qtype: rrtype}] = struct{}{}
	}

	out := make([]RecordSpec, 0, len(existing))
	for _, rec := range existing {
		fqdn, err := normalizeFQDN(rec.Name)
		if err != nil {
			out = append(out, rec)
			continue
		}
		rrtype, err := parseRRType(rec.Type)
		if err != nil {
			out = append(out, rec)
			continue
		}
		if _, dropAll := deleteAllName[fqdn]; dropAll {
			continue
		}
		if _, dropExact := deleteExact[recordKey{name: fqdn, qtype: rrtype}]; dropExact {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func mergeRecordSpecs(base, overlay []RecordSpec) ([]RecordSpec, error) {
	overlayKeys := make(map[recordKey]struct{}, len(overlay))
	for i, rec := range overlay {
		fqdn, err := normalizeFQDN(rec.Name)
		if err != nil {
			return nil, fmt.Errorf("records[%d]: %w", i, err)
		}
		rrtype, err := parseRRType(rec.Type)
		if err != nil {
			return nil, fmt.Errorf("records[%d]: %w", i, err)
		}
		key := recordKey{name: fqdn, qtype: rrtype}
		if _, dup := overlayKeys[key]; dup {
			return nil, fmt.Errorf("records[%d]: duplicate %s RRset for %q in layer; combine multiple entries using 'values'", i, dnsTypeName(rrtype), fqdn)
		}
		overlayKeys[key] = struct{}{}
	}

	out := make([]RecordSpec, 0, len(base)+len(overlay))
	for _, rec := range base {
		fqdn, err := normalizeFQDN(rec.Name)
		if err != nil {
			out = append(out, rec)
			continue
		}
		rrtype, err := parseRRType(rec.Type)
		if err != nil {
			out = append(out, rec)
			continue
		}
		if _, replaced := overlayKeys[recordKey{name: fqdn, qtype: rrtype}]; replaced {
			continue
		}
		out = append(out, rec)
	}

	out = append(out, overlay...)
	return out, nil
}

func resolveLayerScope(l Layer, scopes map[string]SourceScope) (SourceScope, bool) {
	if len(scopes) == 0 {
		return SourceScope{}, false
	}
	if sc, ok := scopes[l.Name]; ok {
		return sc, true
	}
	if l.Kind == LayerKindDynamic {
		if sc, ok := scopes["*"]; ok {
			return sc, true
		}
	}
	return SourceScope{}, false
}

func summarizeLayer(l Layer, scope *SourceScope, st *sourceState) SourceSummary {
	recCount := 0
	for _, vw := range l.Views {
		for _, r := range vw.Records {
			if len(r.Values) > 0 {
				recCount += len(r.Values)
			} else if r.Value != "" {
				recCount++
			}
		}
	}
	var scopeTokens []string
	if scope != nil && !scope.IsZero() {
		scopeTokens = scope.Tokens()
	} else {
		scopeTokens = AllScope().Tokens()
	}
	summary := SourceSummary{
		Name:      l.Name,
		Kind:      l.Kind,
		Priority:  l.Priority,
		Scopes:    scopeTokens,
		Healthy:   true,
		UpdatedAt: l.UpdatedAt,
		ACLs:      len(l.ACLs),
		Views:     len(l.Views),
		Records:   recCount,
	}
	if st != nil {
		summary.Digest = st.digest
		summary.Healthy = st.healthy
		summary.Quarantined = st.quarantined
		summary.LastSuccess = st.lastSuccess
		summary.LastError = st.lastError
	}
	return summary
}
