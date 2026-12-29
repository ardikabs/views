package views

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestBuildSnapshot_LongestPrefixMatchWithACLsAndInlinePrefixes(t *testing.T) {
	cfg := Config{
		Version:  1,
		Defaults: Defaults{TTL: 120},
		ACLs: map[string][]string{
			"corp":     {"10.0.0.0/8"},
			"dc2-net":  {"10.10.0.0/16"},
			"v6-broad": {"2001:db8::/32"},
		},
		Views: []ViewSpec{
			{Name: "default", Match: ClientMatch{Prefixes: []string{"0.0.0.0/0", "::/0"}}},
			{Name: "corp", Match: ClientMatch{ACLs: []string{"corp"}}},
			{Name: "dc2", Match: ClientMatch{ACLs: []string{"dc2-net"}}},
			{Name: "dc2-canary", Match: ClientMatch{Prefixes: []string{"10.10.1.50"}}},
			{Name: "tie-first", Match: ClientMatch{Prefixes: []string{"192.168.10.0/24"}}},
			{Name: "tie-second", Match: ClientMatch{Prefixes: []string{"192.168.10.0/24"}}},
			{Name: "v6-broad", Match: ClientMatch{ACLs: []string{"v6-broad"}}},
			{Name: "v6-narrow", Match: ClientMatch{Prefixes: []string{"2001:db8:1::/48"}}},
		},
	}

	snap, err := BuildSnapshot(1, "test", cfg)
	if err != nil {
		t.Fatalf("BuildSnapshot failed: %v", err)
	}

	tests := []struct {
		name     string
		ip       string
		wantView string
		wantOK   bool
	}{
		{"host /32 beats /16 and /8", "10.10.1.50", "dc2-canary", true},
		{"/16 beats /8", "10.10.1.51", "dc2", true},
		{"/8 beats /0", "10.99.0.1", "corp", true},
		{"fallback /0 matches public IP", "203.0.113.5", "default", true},
		{"IPv4-mapped IPv6 unmaps to IPv4 /16", "::ffff:10.10.2.3", "dc2", true},
		{"equal-length tie uses view declaration order", "192.168.10.5", "tie-first", true},
		{"IPv6 /48 beats /32", "2001:db8:1::42", "v6-narrow", true},
		{"IPv6 /32 beats ::/0", "2001:db8:2::42", "v6-broad", true},
		{"IPv6 fallback ::/0", "2606:4700::1111", "default", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			gotView, _, ok := snap.MatchClient(addr)
			if ok != tc.wantOK || gotView != tc.wantView {
				t.Fatalf("MatchClient(%s) = (%q, %v), want (%q, %v)", tc.ip, gotView, ok, tc.wantView, tc.wantOK)
			}
		})
	}
}

func TestBuildSnapshot_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "unsupported schema version",
			cfg:  Config{Version: 2},
		},
		{
			name: "empty ACL name",
			cfg:  Config{ACLs: map[string][]string{"  ": {"10.0.0.0/8"}}},
		},
		{
			name: "invalid ACL CIDR",
			cfg:  Config{ACLs: map[string][]string{"dc1": {"not-a-cidr"}}},
		},
		{
			name: "empty view name",
			cfg:  Config{Views: []ViewSpec{{Name: "  "}}},
		},
		{
			name: "duplicate view name",
			cfg: Config{Views: []ViewSpec{
				{Name: "dc1", Match: ClientMatch{Prefixes: []string{"10.0.0.0/8"}}},
				{Name: "dc1", Match: ClientMatch{Prefixes: []string{"192.168.0.0/16"}}},
			}},
		},
		{
			name: "unknown ACL reference",
			cfg: Config{Views: []ViewSpec{
				{Name: "dc1", Match: ClientMatch{ACLs: []string{"missing-acl"}}},
			}},
		},
		{
			name: "invalid inline prefix",
			cfg: Config{Views: []ViewSpec{
				{Name: "dc1", Match: ClientMatch{Prefixes: []string{"999.999.0.0/24"}}},
			}},
		},
		{
			name: "both value and values set",
			cfg: Config{Views: []ViewSpec{{
				Name: "dc1",
				Records: []RecordSpec{{
					Name: "api.example.internal", Type: "A", Value: "10.0.0.1", Values: []string{"10.0.0.2"},
				}},
			}}},
		},
		{
			name: "neither value nor values set",
			cfg: Config{Views: []ViewSpec{{
				Name:    "dc1",
				Records: []RecordSpec{{Name: "api.example.internal", Type: "A"}},
			}}},
		},
		{
			name: "unsupported record type",
			cfg: Config{Views: []ViewSpec{{
				Name:    "dc1",
				Records: []RecordSpec{{Name: "a.example.internal", Type: "MX", Value: "mail.example.internal"}},
			}}},
		},
		{
			name: "invalid IPv4 for A record",
			cfg: Config{Views: []ViewSpec{{
				Name:    "dc1",
				Records: []RecordSpec{{Name: "a.example.internal", Type: "A", Value: "2001:db8::1"}},
			}}},
		},
		{
			name: "invalid IPv6 for AAAA record",
			cfg: Config{Views: []ViewSpec{{
				Name:    "dc1",
				Records: []RecordSpec{{Name: "a.example.internal", Type: "AAAA", Value: "192.168.1.1"}},
			}}},
		},
		{
			name: "CNAME with multiple values",
			cfg: Config{Views: []ViewSpec{{
				Name: "dc1",
				Records: []RecordSpec{{
					Name: "db.example.internal", Type: "CNAME", Values: []string{"a.example.internal", "b.example.internal"},
				}},
			}}},
		},
		{
			name: "CNAME cannot coexist with A",
			cfg: Config{Views: []ViewSpec{{
				Name: "dc1",
				Records: []RecordSpec{
					{Name: "db.example.internal", Type: "CNAME", Value: "db-dc1.example.internal"},
					{Name: "db.example.internal", Type: "A", Value: "10.0.0.1"},
				},
			}}},
		},
		{
			name: "duplicate A RRset in same view",
			cfg: Config{Views: []ViewSpec{{
				Name: "dc1",
				Records: []RecordSpec{
					{Name: "api.example.internal", Type: "A", Value: "10.0.0.1"},
					{Name: "api.example.internal", Type: "A", Value: "10.0.0.2"},
				},
			}}},
		},
		{
			name: "unknown defaults.fallback_view",
			cfg: Config{
				Defaults: Defaults{FallbackView: "missing"},
				Views:    []ViewSpec{{Name: "dc1", Match: ClientMatch{Prefixes: []string{"10.0.0.0/8"}}}},
			},
		},
		{
			name: "view fallback cycle",
			cfg: Config{
				Views: []ViewSpec{
					{Name: "a", Fallback: "b", Match: ClientMatch{Prefixes: []string{"10.1.0.0/16"}}},
					{Name: "b", Fallback: "a", Match: ClientMatch{Prefixes: []string{"10.2.0.0/16"}}},
				},
			},
		},
		{
			name: "wildcard NS rejected",
			cfg: Config{
				Defaults: Defaults{NS: []string{"*.example.internal"}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildSnapshot(1, "test", tc.cfg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBuildRRset_DefaultTTLAndLongTXT(t *testing.T) {
	longVal := strings.Repeat("a", 300)
	rrs, fqdn, rrtype, canonical, err := buildRRset(RecordSpec{
		Name:  "Info.Example.Internal",
		Type:  "txt",
		Value: longVal,
	}, 180)
	if err != nil {
		t.Fatalf("buildRRset failed: %v", err)
	}
	if fqdn != "info.example.internal." || rrtype != dns.TypeTXT || len(rrs) != 1 {
		t.Fatalf("unexpected result: fqdn=%q type=%d len=%d", fqdn, rrtype, len(rrs))
	}
	if rrs[0].Header().Ttl != 180 || canonical.TTL != 180 {
		t.Fatalf("ttl = %d, want inherited defaults.ttl 180", rrs[0].Header().Ttl)
	}
	txt := rrs[0].(*dns.TXT)
	if len(txt.Txt) != 2 || len(txt.Txt[0]) != 255 || len(txt.Txt[1]) != 45 {
		t.Fatalf("unexpected TXT chunks: %d chunks (lens %d, %d)", len(txt.Txt), len(txt.Txt[0]), len(txt.Txt[1]))
	}
}
