package views

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrScopeViolation is returned when a configuration layer attempts to modify
// a section, view, or zone outside its configured SourceScope.
var ErrScopeViolation = errors.New("scope violation")

// SourceScope defines least-privilege boundaries for what a configuration
// source is allowed to contribute.
type SourceScope struct {
	AllowDefaults bool     `yaml:"allow_defaults,omitempty" json:"allow_defaults,omitempty"`
	AllowACLs     bool     `yaml:"allow_acls,omitempty" json:"allow_acls,omitempty"`
	AllowMatch    bool     `yaml:"allow_match,omitempty" json:"allow_match,omitempty"`
	AllowRecords  bool     `yaml:"allow_records,omitempty" json:"allow_records,omitempty"`
	Views         []string `yaml:"views,omitempty" json:"views,omitempty"`
	Zones         []string `yaml:"zones,omitempty" json:"zones,omitempty"`
}

// AllScope returns an unconstrained scope permitting all sections, views, and zones.
func AllScope() SourceScope {
	return SourceScope{
		AllowDefaults: true,
		AllowACLs:     true,
		AllowMatch:    true,
		AllowRecords:  true,
	}
}

// IsZero reports whether no capability or filter fields are populated.
func (s SourceScope) IsZero() bool {
	return !s.AllowDefaults && !s.AllowACLs && !s.AllowMatch && !s.AllowRecords && len(s.Views) == 0 && len(s.Zones) == 0
}

// Tokens returns a deterministic, human-readable list of scope tokens
// (matching Corefile syntax) for inspection APIs.
func (s SourceScope) Tokens() []string {
	var out []string
	if s.AllowDefaults && s.AllowACLs && s.AllowMatch && s.AllowRecords {
		out = append(out, "all")
	} else {
		if s.AllowDefaults {
			out = append(out, "defaults")
		}
		if s.AllowACLs {
			out = append(out, "acls")
		}
		if s.AllowMatch && s.AllowRecords {
			out = append(out, "views")
		} else {
			if s.AllowMatch {
				out = append(out, "match")
			}
			if s.AllowRecords {
				out = append(out, "records")
			}
		}
	}
	for _, v := range s.Views {
		out = append(out, "view:"+v)
	}
	for _, z := range s.Zones {
		out = append(out, "zone:"+z)
	}
	return out
}

// ParseSourceScope parses Corefile scope tokens into a SourceScope.
// Supported capability tokens: all, defaults, acls, views, match, records.
// Supported filter tokens: view:<name>, zone:<domain>.
// An empty token list defaults to AllScope().
func ParseSourceScope(tokens []string) (SourceScope, error) {
	if len(tokens) == 0 {
		return AllScope(), nil
	}

	var scope SourceScope
	hasCapability := false

	for _, raw := range tokens {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}

		lower := strings.ToLower(tok)
		switch {
		case lower == "all":
			scope.AllowDefaults = true
			scope.AllowACLs = true
			scope.AllowMatch = true
			scope.AllowRecords = true
			hasCapability = true

		case lower == "defaults":
			scope.AllowDefaults = true
			hasCapability = true

		case lower == "acls":
			scope.AllowACLs = true
			hasCapability = true

		case lower == "views":
			scope.AllowMatch = true
			scope.AllowRecords = true
			hasCapability = true

		case lower == "match":
			scope.AllowMatch = true
			hasCapability = true

		case lower == "records":
			scope.AllowRecords = true
			hasCapability = true

		case strings.HasPrefix(lower, "view:"):
			vName := strings.TrimSpace(tok[len("view:"):])
			if vName == "" {
				return SourceScope{}, fmt.Errorf("scope token %q: view name must not be empty", tok)
			}
			if !slices.Contains(scope.Views, vName) {
				scope.Views = append(scope.Views, vName)
			}

		case strings.HasPrefix(lower, "zone:"):
			zRaw := strings.TrimSpace(tok[len("zone:"):])
			zFQDN, err := normalizeFQDN(zRaw)
			if err != nil {
				return SourceScope{}, fmt.Errorf("scope token %q: %w", tok, err)
			}
			if !slices.Contains(scope.Zones, zFQDN) {
				scope.Zones = append(scope.Zones, zFQDN)
			}

		default:
			return SourceScope{}, fmt.Errorf("unknown scope token %q (supported: all, defaults, acls, views, match, records, view:<name>, zone:<domain>)", tok)
		}
	}

	// If only view:/zone: filters were provided, default capabilities to all.
	if !hasCapability {
		scope.AllowDefaults = true
		scope.AllowACLs = true
		scope.AllowMatch = true
		scope.AllowRecords = true
	}

	return scope, nil
}

// ValidateLayerScope verifies that layer l only contributes sections, views,
// and DNS zones permitted by scope. existingViews holds the names of views
// already defined by lower-priority layers.
func ValidateLayerScope(l Layer, scope SourceScope, existingViews map[string]int) error {
	if scope.IsZero() {
		return nil
	}

	if (l.Defaults.TTL > 0 || l.Defaults.FallbackView != "" || len(l.Defaults.NS) > 0 || l.Defaults.SOA != nil) && !scope.AllowDefaults {
		return fmt.Errorf("%w: source %q is not permitted to set defaults", ErrScopeViolation, l.Name)
	}

	if (len(l.ACLs) > 0 || len(l.DeleteACLs) > 0) && !scope.AllowACLs {
		return fmt.Errorf("%w: source %q is not permitted to modify acls", ErrScopeViolation, l.Name)
	}

	if len(l.DeleteViews) > 0 {
		if !scope.AllowMatch {
			return fmt.Errorf("%w: source %q is not permitted to delete views", ErrScopeViolation, l.Name)
		}
		for _, vName := range l.DeleteViews {
			name := strings.TrimSpace(vName)
			if len(scope.Views) > 0 && !slices.Contains(scope.Views, name) {
				return fmt.Errorf("%w: source %q is not permitted to delete view %q", ErrScopeViolation, l.Name, name)
			}
		}
	}

	if len(l.DeleteRecords) > 0 {
		if !scope.AllowRecords {
			return fmt.Errorf("%w: source %q is not permitted to delete records", ErrScopeViolation, l.Name)
		}
		for vName, specs := range l.DeleteRecords {
			name := strings.TrimSpace(vName)
			if len(scope.Views) > 0 && !slices.Contains(scope.Views, name) {
				return fmt.Errorf("%w: source %q is not permitted to modify view %q", ErrScopeViolation, l.Name, name)
			}
			for _, spec := range specs {
				if len(scope.Zones) > 0 {
					fqdn, err := normalizeFQDN(spec.Name)
					if err != nil {
						return err
					}
					if !matchesAnyZone(fqdn, scope.Zones) {
						return fmt.Errorf("%w: source %q cannot delete record %q outside permitted zones %v", ErrScopeViolation, l.Name, fqdn, scope.Zones)
					}
				}
			}
		}
	}

	for _, vw := range l.Views {
		vName := strings.TrimSpace(vw.Name)
		if !scope.AllowMatch && !scope.AllowRecords {
			return fmt.Errorf("%w: source %q is not permitted to contribute views or records", ErrScopeViolation, l.Name)
		}
		if len(scope.Views) > 0 && !slices.Contains(scope.Views, vName) {
			return fmt.Errorf("%w: source %q is not permitted to modify view %q", ErrScopeViolation, l.Name, vName)
		}

		hasMatch := len(vw.Match.ACLs) > 0 || len(vw.Match.Prefixes) > 0 || strings.TrimSpace(vw.Fallback) != ""
		if hasMatch && !scope.AllowMatch {
			return fmt.Errorf("%w: source %q is not permitted to set matchers or fallback on view %q", ErrScopeViolation, l.Name, vName)
		}

		if !scope.AllowMatch {
			if _, exists := existingViews[vName]; !exists {
				return fmt.Errorf("%w: source %q (records-only) cannot create new view %q", ErrScopeViolation, l.Name, vName)
			}
		}

		if len(vw.Records) > 0 && !scope.AllowRecords {
			return fmt.Errorf("%w: source %q is not permitted to modify records on view %q", ErrScopeViolation, l.Name, vName)
		}

		if len(scope.Zones) > 0 {
			for _, rec := range vw.Records {
				fqdn, err := normalizeFQDN(rec.Name)
				if err != nil {
					return err
				}
				if !matchesAnyZone(fqdn, scope.Zones) {
					return fmt.Errorf("%w: source %q cannot set record %q outside permitted zones %v", ErrScopeViolation, l.Name, fqdn, scope.Zones)
				}
			}
		}
	}

	return nil
}

func matchesAnyZone(fqdn string, zones []string) bool {
	for _, z := range zones {
		normZone, err := normalizeFQDN(z)
		if err != nil {
			continue
		}
		if normZone == "." || fqdn == normZone || strings.HasSuffix(fqdn, "."+normZone) {
			return true
		}
	}
	return false
}
