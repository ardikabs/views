package views

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type recordKey struct {
	name  string
	qtype uint16
}

// ViewZone holds the indexed, immutable DNS records (exact and wildcard) for a
// single named view.
type ViewZone struct {
	Name      string
	Fallback  string
	Records   map[recordKey][]dns.RR
	CNAMEs    map[string]*dns.CNAME
	Names     map[string]struct{}
	Wildcards map[string]struct{}
	Count     int
}

// Snapshot is an immutable, validated point-in-time representation of the
// entire views configuration. It is swapped atomically on reload or overlay updates.
type Snapshot struct {
	Version   uint64
	UpdatedAt time.Time
	Source    string
	Trie      *prefixTrie
	Views     map[string]*ViewZone
	Config    Config
}

// BuildSnapshot validates a version 1 Config and builds an immutable Snapshot
// with an O(bitlen) binary radix trie for longest-prefix matching and RFC 4592
// wildcard support.
func BuildSnapshot(version uint64, source string, cfg Config) (*Snapshot, error) {
	if cfg.Version != 0 && cfg.Version != SchemaVersion {
		return nil, fmt.Errorf("unsupported schema version %d (supported: %d)", cfg.Version, SchemaVersion)
	}

	defaultTTL := cfg.Defaults.TTL
	if defaultTTL == 0 {
		defaultTTL = DefaultRecordTTL
	}

	var cleanNS []string
	if len(cfg.Defaults.NS) > 0 {
		cleanNS = make([]string, 0, len(cfg.Defaults.NS))
		for i, rawNS := range cfg.Defaults.NS {
			nsHost, err := normalizeFQDN(rawNS)
			if err != nil {
				return nil, fmt.Errorf("defaults.ns[%d]: %w", i, err)
			}
			if isWildcardFQDN(nsHost) {
				return nil, fmt.Errorf("defaults.ns[%d]: nameserver %q must not be a wildcard", i, rawNS)
			}
			cleanNS = append(cleanNS, nsHost)
		}
	}

	var cleanSOA *SOAConfig
	if cfg.Defaults.SOA != nil {
		sc := *cfg.Defaults.SOA
		if sc.MName != "" {
			norm, err := normalizeFQDN(sc.MName)
			if err != nil {
				return nil, fmt.Errorf("defaults.soa.mname: %w", err)
			}
			sc.MName = norm
		}
		if sc.RName != "" {
			norm, err := normalizeFQDN(sc.RName)
			if err != nil {
				return nil, fmt.Errorf("defaults.soa.rname: %w", err)
			}
			sc.RName = norm
		}
		cleanSOA = &sc
	}

	// 1. Validate and normalize reusable named ACLs in deterministic key order.
	parsedACLs := make(map[string][]netip.Prefix, len(cfg.ACLs))
	cleanACLs := make(map[string][]string, len(cfg.ACLs))

	aclNames := slices.Sorted(maps.Keys(cfg.ACLs))
	for _, rawName := range aclNames {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, fmt.Errorf("acls: ACL name must not be empty")
		}
		if _, dup := parsedACLs[name]; dup {
			return nil, fmt.Errorf("acls: duplicate ACL name %q", name)
		}

		rawPrefixes := cfg.ACLs[rawName]
		parsed := make([]netip.Prefix, 0, len(rawPrefixes))
		norm := make([]string, 0, len(rawPrefixes))
		for i, rawPrefix := range rawPrefixes {
			p, err := parsePrefix(rawPrefix)
			if err != nil {
				return nil, fmt.Errorf("acls.%s[%d]: %w", name, i, err)
			}
			parsed = append(parsed, p)
			norm = append(norm, p.String())
		}
		parsedACLs[name] = parsed
		cleanACLs[name] = norm
	}

	// 2. Validate views (co-located matchers + RRsets) in declaration order.
	seenViews := make(map[string]struct{}, len(cfg.Views))
	cleanViews := make([]ViewSpec, 0, len(cfg.Views))
	viewZones := make(map[string]*ViewZone, len(cfg.Views))
	trie := &prefixTrie{}
	order := 0

	for i, rv := range cfg.Views {
		name := strings.TrimSpace(rv.Name)
		if name == "" {
			return nil, fmt.Errorf("views[%d]: view name must not be empty", i)
		}
		if _, exists := seenViews[name]; exists {
			return nil, fmt.Errorf("views[%d]: duplicate view %q", i, name)
		}
		seenViews[name] = struct{}{}

		// Resolve referenced ACLs.
		var cleanACLRefs []string
		for j, ref := range rv.Match.ACLs {
			aclName := strings.TrimSpace(ref)
			prefixes, ok := parsedACLs[aclName]
			if !ok {
				return nil, fmt.Errorf("views[%d] (%s) match.acls[%d]: unknown ACL %q", i, name, j, ref)
			}
			for _, p := range prefixes {
				trie.insert(p, name, order)
				order++
			}
			cleanACLRefs = append(cleanACLRefs, aclName)
		}

		// Parse inline CIDR prefixes.
		var cleanPrefixes []string
		for j, rawPrefix := range rv.Match.Prefixes {
			p, err := parsePrefix(rawPrefix)
			if err != nil {
				return nil, fmt.Errorf("views[%d] (%s) match.prefixes[%d]: %w", i, name, j, err)
			}
			trie.insert(p, name, order)
			order++
			cleanPrefixes = append(cleanPrefixes, p.String())
		}

		// Validate and index DNS RRsets for this view.
		vz := &ViewZone{
			Name:      name,
			Records:   make(map[recordKey][]dns.RR, len(rv.Records)),
			CNAMEs:    make(map[string]*dns.CNAME),
			Names:     make(map[string]struct{}, len(rv.Records)),
			Wildcards: make(map[string]struct{}),
		}

		cleanRecords := make([]RecordSpec, 0, len(rv.Records))
		for j, recSpec := range rv.Records {
			rrs, fqdn, rrtype, canonical, err := buildRRset(recSpec, defaultTTL)
			if err != nil {
				return nil, fmt.Errorf("views[%d] (%s) records[%d]: %w", i, name, j, err)
			}

			key := recordKey{name: fqdn, qtype: rrtype}
			if _, dupRRset := vz.Records[key]; dupRRset {
				return nil, fmt.Errorf("views[%d] (%s): duplicate %s RRset for %q; combine multiple entries using 'values'", i, name, dns.TypeToString[rrtype], fqdn)
			}

			if rrtype == dns.TypeCNAME {
				if _, hasOther := vz.Names[fqdn]; hasOther {
					return nil, fmt.Errorf("views[%d] (%s): CNAME for %q cannot coexist with other record types", i, name, fqdn)
				}
				vz.CNAMEs[fqdn] = rrs[0].(*dns.CNAME)
			} else {
				if _, hasCNAME := vz.CNAMEs[fqdn]; hasCNAME {
					return nil, fmt.Errorf("views[%d] (%s): record %s for %q cannot coexist with CNAME", i, name, dns.TypeToString[rrtype], fqdn)
				}
			}

			vz.Records[key] = rrs
			vz.Names[fqdn] = struct{}{}
			if isWildcardFQDN(fqdn) {
				vz.Wildcards[fqdn] = struct{}{}
			}
			vz.Count += len(rrs)
			cleanRecords = append(cleanRecords, canonical)
		}

		viewZones[name] = vz
		cleanViews = append(cleanViews, ViewSpec{
			Name:     name,
			Fallback: strings.TrimSpace(rv.Fallback),
			Match: ClientMatch{
				ACLs:     cleanACLRefs,
				Prefixes: cleanPrefixes,
			},
			Records: cleanRecords,
		})
	}

	// 3. Validate fallback_view and per-view fallback references + detect cycles.
	defaultFallback := strings.TrimSpace(cfg.Defaults.FallbackView)
	if defaultFallback != "" {
		if _, ok := viewZones[defaultFallback]; !ok {
			return nil, fmt.Errorf("defaults.fallback_view: unknown view %q", defaultFallback)
		}
	}

	for i, vw := range cleanViews {
		fb := vw.Fallback
		if fb != "" {
			if fb == vw.Name {
				return nil, fmt.Errorf("views[%d] (%s): fallback cannot reference itself", i, vw.Name)
			}
			if _, ok := viewZones[fb]; !ok {
				return nil, fmt.Errorf("views[%d] (%s): unknown fallback view %q", i, vw.Name, fb)
			}
			viewZones[vw.Name].Fallback = fb
		} else if defaultFallback != "" && vw.Name != defaultFallback {
			viewZones[vw.Name].Fallback = defaultFallback
		}
	}

	for _, vw := range cleanViews {
		visited := map[string]struct{}{vw.Name: {}}
		cur := viewZones[vw.Name].Fallback
		for cur != "" {
			if _, seen := visited[cur]; seen {
				return nil, fmt.Errorf("view %q: fallback cycle detected at %q", vw.Name, cur)
			}
			visited[cur] = struct{}{}
			cur = viewZones[cur].Fallback
		}
	}

	cleanCfg := Config{
		Version: SchemaVersion,
		Defaults: Defaults{
			TTL:          defaultTTL,
			FallbackView: defaultFallback,
			NS:           cleanNS,
			SOA:          cleanSOA,
		},
		Views: cleanViews,
	}
	if len(cleanACLs) > 0 {
		cleanCfg.ACLs = cleanACLs
	}

	return &Snapshot{
		Version:   version,
		UpdatedAt: time.Now().UTC(),
		Source:    source,
		Trie:      trie,
		Views:     viewZones,
		Config:    cleanCfg,
	}, nil
}

// MatchClient returns the view name and matched prefix for ip using O(bitlen)
// longest-prefix match (with declaration order breaking equal-length ties).
func (s *Snapshot) MatchClient(ip netip.Addr) (string, netip.Prefix, bool) {
	if s == nil || s.Trie == nil || !ip.IsValid() {
		return "", netip.Prefix{}, false
	}
	return s.Trie.lookup(ip)
}

// TotalRecords returns the total number of resource records across all views.
func (s *Snapshot) TotalRecords() int {
	if s == nil {
		return 0
	}
	total := 0
	for _, vz := range s.Views {
		total += vz.Count
	}
	return total
}

// BuildAuthoritySOA builds an RFC 1035/2308 SOA RR for direct apex SOA queries
// and authoritative NODATA / NXDOMAIN Authority sections.
//
// Serial precedence (restart-safe for multi-replica fleets):
//  1. Explicit defaults.soa.serial (> 0), controlled by the control plane.
//  2. Unix timestamp of Snapshot.UpdatedAt (monotonic across restarts).
//  3. Fallback constant 1.
func (s *Snapshot) BuildAuthoritySOA(zone string) *dns.SOA {
	apex := dns.Fqdn(strings.ToLower(strings.TrimSpace(zone)))
	if apex == "" {
		apex = "."
	}

	var (
		mname       = "ns1." + apex
		rname       = "hostmaster." + apex
		serial      = uint32(1)
		refresh     = uint32(3600)
		retry       = uint32(600)
		expire      = uint32(86400)
		negativeTTL = DefaultNegativeTTL
		defaultTTL  = DefaultRecordTTL
	)
	if apex == "." {
		mname = "ns1.localhost."
		rname = "hostmaster.localhost."
	}

	if s != nil {
		if !s.UpdatedAt.IsZero() && s.UpdatedAt.Unix() > 0 {
			serial = uint32(s.UpdatedAt.Unix())
		}
		if s.Config.Defaults.TTL > 0 {
			defaultTTL = s.Config.Defaults.TTL
		}
		if sc := s.Config.Defaults.SOA; sc != nil {
			if sc.MName != "" {
				mname = sc.MName
			}
			if sc.RName != "" {
				rname = sc.RName
			}
			if sc.Serial > 0 {
				serial = sc.Serial
			}
			if sc.Refresh > 0 {
				refresh = sc.Refresh
			}
			if sc.Retry > 0 {
				retry = sc.Retry
			}
			if sc.Expire > 0 {
				expire = sc.Expire
			}
			if sc.NegativeTTL > 0 {
				negativeTTL = sc.NegativeTTL
			}
		}
	}

	hdrTTL := negativeTTL
	if defaultTTL < hdrTTL {
		hdrTTL = defaultTTL
	}

	return &dns.SOA{
		Hdr: dns.RR_Header{
			Name:   apex,
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    hdrTTL,
		},
		Ns:      mname,
		Mbox:    rname,
		Serial:  serial,
		Refresh: refresh,
		Retry:   retry,
		Expire:  expire,
		Minttl:  negativeTTL,
	}
}

// BuildAuthorityNS builds RFC 1035 NS records for a zone apex using defaults.ns,
// falling back to the SOA primary nameserver (mname) when defaults.ns is omitted.
func (s *Snapshot) BuildAuthorityNS(zone, qnameOrig string) []dns.RR {
	apex := dns.Fqdn(strings.ToLower(strings.TrimSpace(zone)))
	if apex == "" {
		apex = "."
	}
	name := qnameOrig
	if name == "" {
		name = apex
	}

	ttl := DefaultRecordTTL
	var hosts []string
	if s != nil {
		if s.Config.Defaults.TTL > 0 {
			ttl = s.Config.Defaults.TTL
		}
		if len(s.Config.Defaults.NS) > 0 {
			hosts = s.Config.Defaults.NS
		}
	}
	if len(hosts) == 0 {
		soa := s.BuildAuthoritySOA(apex)
		hosts = []string{soa.Ns}
	}

	out := make([]dns.RR, len(hosts))
	for i, h := range hosts {
		out[i] = &dns.NS{
			Hdr: dns.RR_Header{
				Name:   name,
				Rrtype: dns.TypeNS,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			Ns: h,
		}
	}
	return out
}

// CloneConfig returns a deep copy of the canonical Config.
func (s *Snapshot) CloneConfig() Config {
	if s == nil {
		return Config{
			Version:  SchemaVersion,
			Defaults: Defaults{TTL: DefaultRecordTTL},
			Views:    []ViewSpec{},
		}
	}

	out := Config{
		Version: s.Config.Version,
		Defaults: Defaults{
			TTL:          s.Config.Defaults.TTL,
			FallbackView: s.Config.Defaults.FallbackView,
			NS:           slices.Clone(s.Config.Defaults.NS),
			SOA:          cloneSOAConfig(s.Config.Defaults.SOA),
		},
		Views: make([]ViewSpec, len(s.Config.Views)),
	}
	if len(s.Config.ACLs) > 0 {
		out.ACLs = make(map[string][]string, len(s.Config.ACLs))
		for k, v := range s.Config.ACLs {
			out.ACLs[k] = slices.Clone(v)
		}
	}
	for i, vw := range s.Config.Views {
		out.Views[i] = cloneViewSpec(vw)
	}
	return out
}

// FindView returns a deep copy of the named ViewSpec if present.
func (s *Snapshot) FindView(name string) (ViewSpec, bool) {
	if s == nil {
		return ViewSpec{}, false
	}
	cfg := s.CloneConfig()
	for _, vw := range cfg.Views {
		if vw.Name == name {
			return vw, true
		}
	}
	return ViewSpec{}, false
}

// matchName resolves qnameLower against exact entries first, then walks parent
// labels for the most specific RFC 4592 wildcard ("*.parent.") if present.
func (vz *ViewZone) matchName(qnameLower string) (string, bool) {
	if _, exact := vz.Names[qnameLower]; exact {
		return qnameLower, true
	}
	if len(vz.Wildcards) == 0 {
		return "", false
	}

	// Walk parent labels from most specific to least specific.
	offset, end := dns.NextLabel(qnameLower, 0)
	for !end {
		candidate := "*." + qnameLower[offset:]
		if _, ok := vz.Wildcards[candidate]; ok {
			return candidate, true
		}
		offset, end = dns.NextLabel(qnameLower, offset)
	}
	if _, ok := vz.Wildcards["*."]; ok {
		return "*.", true
	}
	return "", false
}

// lookupRRs returns cloned copies of matching RRs for matchedKey, rewriting
// Header().Name to the caller's exact query name casing (per RFC 4592 for wildcards).
func (vz *ViewZone) lookupRRs(matchedKey, qnameOrig string, qtype uint16) []dns.RR {
	if qtype == dns.TypeANY {
		var out []dns.RR
		for _, rt := range []uint16{dns.TypeCNAME, dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeNS} {
			for _, rr := range vz.Records[recordKey{name: matchedKey, qtype: rt}] {
				cp := dns.Copy(rr)
				cp.Header().Name = qnameOrig
				out = append(out, cp)
			}
		}
		return out
	}

	rrs := vz.Records[recordKey{name: matchedKey, qtype: qtype}]
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		cp := dns.Copy(rr)
		cp.Header().Name = qnameOrig
		out[i] = cp
	}
	return out
}
