package views

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

const (
	// SchemaVersion is the supported configuration schema version.
	SchemaVersion = 1

	// TypeA represents the DNS A record type.
	TypeA = "A"
	// TypeAAAA represents the DNS AAAA record type.
	TypeAAAA = "AAAA"
	// TypeCNAME represents the DNS CNAME record type.
	TypeCNAME = "CNAME"
	// TypeTXT represents the DNS TXT record type.
	TypeTXT = "TXT"
	// TypeSOA represents the DNS SOA record type.
	TypeSOA = "SOA"
	// TypeNS represents the DNS NS record type.
	TypeNS = "NS"

	// ClassINET represents the DNS IN class.
	ClassINET = "IN"

	// SchemaYAML identifies a local YAML configuration source.
	SchemaYAML = "yaml"
	// SchemaJSON identifies a local JSON configuration source.
	SchemaJSON = "json"
	// SchemaHTTP identifies an HTTP or HTTPS configuration source.
	SchemaHTTP = "http"

	// DefaultRecordTTL is applied when neither Defaults.TTL nor RecordSpec.TTL is set.
	DefaultRecordTTL uint32 = 300
	// DefaultNegativeTTL is the RFC 2308 SOA negative caching TTL used when omitted.
	DefaultNegativeTTL uint32 = 60
)

// Config is the top-level version 1 view-centric configuration document.
type Config struct {
	Schema   string              `yaml:"$schema,omitempty" json:"$schema,omitempty"`
	Version  int                 `yaml:"version,omitempty" json:"version,omitempty"`
	Defaults Defaults            `yaml:"defaults,omitempty" json:"defaults,omitempty"`
	ACLs     map[string][]string `yaml:"acls,omitempty" json:"acls,omitempty"`
	Views    []ViewSpec          `yaml:"views" json:"views"`
}

// Defaults defines fallback settings inherited by records, views, and authoritative replies.
type Defaults struct {
	TTL          uint32     `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	FallbackView string     `yaml:"fallback_view,omitempty" json:"fallback_view,omitempty"`
	NS           []string   `yaml:"ns,omitempty" json:"ns,omitempty"`
	SOA          *SOAConfig `yaml:"soa,omitempty" json:"soa,omitempty"`
}

// SOAConfig customizes the RFC 1035/2308 SOA record returned on direct apex
// SOA queries and in the Authority section of authoritative NODATA/NXDOMAIN replies.
type SOAConfig struct {
	MName       string `yaml:"mname,omitempty" json:"mname,omitempty"`
	RName       string `yaml:"rname,omitempty" json:"rname,omitempty"`
	Serial      uint32 `yaml:"serial,omitempty" json:"serial,omitempty"`
	Refresh     uint32 `yaml:"refresh,omitempty" json:"refresh,omitempty"`
	Retry       uint32 `yaml:"retry,omitempty" json:"retry,omitempty"`
	Expire      uint32 `yaml:"expire,omitempty" json:"expire,omitempty"`
	NegativeTTL uint32 `yaml:"negative_ttl,omitempty" json:"negative_ttl,omitempty"`
}

// ViewSpec defines a single split-horizon view, co-locating its client matcher
// and DNS resource record overrides.
type ViewSpec struct {
	Name     string       `yaml:"name" json:"name"`
	Fallback string       `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	Match    ClientMatch  `yaml:"match" json:"match"`
	Records  []RecordSpec `yaml:"records,omitempty" json:"records,omitempty"`
}

// ClientMatch specifies which client IP addresses match a view via reusable
// named ACL references and/or inline CIDR prefixes (or single IPs).
type ClientMatch struct {
	ACLs     []string `yaml:"acls,omitempty" json:"acls,omitempty"`
	Prefixes []string `yaml:"prefixes,omitempty" json:"prefixes,omitempty"`
}

// RecordSpec defines an RFC 2181 RRset for a (name, type) pair inside a view.
// Callers provide either Value (single record) or Values (one or more records
// sharing TTL), never both.
type RecordSpec struct {
	Name   string   `yaml:"name" json:"name"`
	TTL    uint32   `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	Type   string   `yaml:"type" json:"type"`
	Value  string   `yaml:"value,omitempty" json:"value,omitempty"`
	Values []string `yaml:"values,omitempty" json:"values,omitempty"`
}

// RecordPatch represents a surgical update to a single view's records via PATCH.
type RecordPatch struct {
	Schema string             `yaml:"$schema,omitempty" json:"$schema,omitempty"`
	Upsert []RecordSpec       `yaml:"upsert,omitempty" json:"upsert,omitempty"`
	Delete []RecordDeleteSpec `yaml:"delete,omitempty" json:"delete,omitempty"`
}

// RecordDeleteSpec identifies RRsets to delete from a view. When Type is empty,
// all record types matching Name are removed.
type RecordDeleteSpec struct {
	Name string `yaml:"name" json:"name"`
	Type string `yaml:"type,omitempty" json:"type,omitempty"`
}

// SOA represents an RFC 1035 SOA record used by Origin zone file generation.
type SOA struct {
	MName            string
	RName            string
	Serial           uint32
	Refresh          uint32
	Retry            uint32
	Expire           uint32
	NegativeCacheTTL uint32
}

// Record represents a single resource record entry used by Origin zone file generation.
type Record struct {
	Name   string
	TTL    uint32
	QType  string
	QClass string
	Value  string
}

// normalizeFQDN converts a domain name into a canonical lowercase FQDN ending with a dot.
// Wildcard names (RFC 4592) are permitted only when "*" is the sole leftmost label.
func normalizeFQDN(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("domain name must not be empty")
	}
	fqdn := dns.Fqdn(strings.ToLower(trimmed))
	if strings.Contains(fqdn, "*") {
		if !strings.HasPrefix(fqdn, "*.") || strings.Contains(fqdn[2:], "*") {
			return "", fmt.Errorf("invalid wildcard domain %q (wildcard '*' must be the sole leftmost label)", name)
		}
	}
	return fqdn, nil
}

// isWildcardFQDN reports whether a normalized FQDN is an RFC 4592 wildcard.
func isWildcardFQDN(fqdn string) bool {
	return strings.HasPrefix(fqdn, "*.")
}

// parsePrefix parses either a CIDR prefix (e.g. 192.168.1.0/24) or a single IP
// address (normalized to /32 for IPv4 or /128 for IPv6), unmapping IPv4-mapped IPv6.
func parsePrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("prefix must not be empty")
	}

	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR prefix %q: %w", raw, err)
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped IPv6 prefix %q", raw)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		return p.Masked(), nil
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR prefix %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// parseRRType converts a string record type into its miekg/dns type constant.
func parseRRType(raw string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case TypeA:
		return dns.TypeA, nil
	case TypeAAAA:
		return dns.TypeAAAA, nil
	case TypeCNAME:
		return dns.TypeCNAME, nil
	case TypeTXT:
		return dns.TypeTXT, nil
	case TypeNS:
		return dns.TypeNS, nil
	default:
		return 0, fmt.Errorf("unsupported record type %q (supported: A, AAAA, CNAME, TXT, NS)", raw)
	}
}

// extractRecordValues validates that exactly one of Value or Values is set.
func extractRecordValues(spec RecordSpec) ([]string, error) {
	hasSingle := spec.Value != ""
	hasMulti := len(spec.Values) > 0

	switch {
	case hasSingle && hasMulti:
		return nil, fmt.Errorf("record %q: specify either 'value' or 'values', not both", spec.Name)
	case !hasSingle && !hasMulti:
		return nil, fmt.Errorf("record %q: either 'value' or 'values' must be set", spec.Name)
	case hasSingle:
		return []string{spec.Value}, nil
	default:
		return spec.Values, nil
	}
}

// buildRRset validates a RecordSpec and builds its immutable dns.RR slice,
// returning the normalized FQDN, DNS type, and canonical RecordSpec.
func buildRRset(spec RecordSpec, defaultTTL uint32) ([]dns.RR, string, uint16, RecordSpec, error) {
	fqdn, err := normalizeFQDN(spec.Name)
	if err != nil {
		return nil, "", 0, RecordSpec{}, fmt.Errorf("invalid record name: %w", err)
	}

	rrtype, err := parseRRType(spec.Type)
	if err != nil {
		return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q: %w", spec.Name, err)
	}

	rawValues, err := extractRecordValues(spec)
	if err != nil {
		return nil, "", 0, RecordSpec{}, err
	}

	if rrtype == dns.TypeCNAME && len(rawValues) != 1 {
		return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (CNAME): must have exactly one target value", spec.Name)
	}

	ttl := spec.TTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	if ttl == 0 {
		ttl = DefaultRecordTTL
	}

	rrs := make([]dns.RR, 0, len(rawValues))
	canonicalVals := make([]string, 0, len(rawValues))

	for i, val := range rawValues {
		hdr := dns.RR_Header{
			Name:   fqdn,
			Rrtype: rrtype,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		}

		switch rrtype {
		case dns.TypeA:
			addr, err := netip.ParseAddr(strings.TrimSpace(val))
			if err != nil || !addr.Unmap().Is4() {
				return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (A) value[%d]: invalid IPv4 address %q", spec.Name, i, val)
			}
			v4 := addr.Unmap().As4()
			rr := &dns.A{Hdr: hdr, A: net.IP(v4[:])}
			rrs = append(rrs, rr)
			canonicalVals = append(canonicalVals, rr.A.String())

		case dns.TypeAAAA:
			addr, err := netip.ParseAddr(strings.TrimSpace(val))
			if err != nil || !addr.Is6() || addr.Is4In6() {
				return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (AAAA) value[%d]: invalid IPv6 address %q", spec.Name, i, val)
			}
			v6 := addr.As16()
			rr := &dns.AAAA{Hdr: hdr, AAAA: net.IP(v6[:])}
			rrs = append(rrs, rr)
			canonicalVals = append(canonicalVals, rr.AAAA.String())

		case dns.TypeCNAME:
			target, err := normalizeFQDN(val)
			if err != nil {
				return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (CNAME): invalid target: %w", spec.Name, err)
			}
			if isWildcardFQDN(target) {
				return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (CNAME): target %q must not be a wildcard", spec.Name, val)
			}
			rr := &dns.CNAME{Hdr: hdr, Target: target}
			rrs = append(rrs, rr)
			canonicalVals = append(canonicalVals, target)

		case dns.TypeTXT:
			rr := &dns.TXT{Hdr: hdr, Txt: splitTXT(val)}
			rrs = append(rrs, rr)
			canonicalVals = append(canonicalVals, val)

		case dns.TypeNS:
			nsHost, err := normalizeFQDN(val)
			if err != nil {
				return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (NS) value[%d]: invalid nameserver: %w", spec.Name, i, err)
			}
			if isWildcardFQDN(nsHost) {
				return nil, "", 0, RecordSpec{}, fmt.Errorf("record %q (NS) value[%d]: nameserver %q must not be a wildcard", spec.Name, i, val)
			}
			rr := &dns.NS{Hdr: hdr, Ns: nsHost}
			rrs = append(rrs, rr)
			canonicalVals = append(canonicalVals, nsHost)
		}
	}

	canonical := RecordSpec{
		Name: fqdn,
		TTL:  ttl,
		Type: dns.TypeToString[rrtype],
	}
	if len(canonicalVals) == 1 {
		canonical.Value = canonicalVals[0]
	} else {
		canonical.Values = canonicalVals
	}

	return rrs, fqdn, rrtype, canonical, nil
}

// splitTXT splits a TXT record string into chunks of at most 255 bytes per RFC 1035.
func splitTXT(s string) []string {
	if len(s) <= 255 {
		return []string{s}
	}
	chunks := make([]string, 0, (len(s)+254)/255)
	for len(s) > 255 {
		chunks = append(chunks, s[:255])
		s = s[255:]
	}
	if len(s) > 0 {
		chunks = append(chunks, s)
	}
	return chunks
}

func cloneSOAConfig(in *SOAConfig) *SOAConfig {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}
