package views

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestPrefixTrie_EdgeCases(t *testing.T) {
	tr := &prefixTrie{}
	tr.insert(netip.MustParsePrefix("0.0.0.0/0"), "v4-default", 0)
	tr.insert(netip.MustParsePrefix("::/0"), "v6-default", 1)
	tr.insert(netip.MustParsePrefix("10.0.0.0/8"), "corp", 2)
	tr.insert(netip.MustParsePrefix("10.10.0.0/16"), "dc2", 3)
	tr.insert(netip.MustParsePrefix("10.10.1.50/32"), "host-first", 4)
	tr.insert(netip.MustParsePrefix("10.10.1.50/32"), "host-second", 5)
	tr.insert(netip.MustParsePrefix("2001:db8::/32"), "v6-dc", 6)
	tr.insert(netip.MustParsePrefix("2001:db8::1/128"), "v6-host", 7)

	tests := []struct {
		ip   string
		want string
	}{
		{"10.10.1.50", "host-first"},
		{"10.10.1.51", "dc2"},
		{"10.99.9.9", "corp"},
		{"8.8.8.8", "v4-default"},
		{"::ffff:10.10.1.50", "host-first"},
		{"2001:db8::1", "v6-host"},
		{"2001:db8::2", "v6-dc"},
		{"2606:4700::1111", "v6-default"},
	}

	for _, tc := range tests {
		got, _, ok := tr.lookup(netip.MustParseAddr(tc.ip))
		if !ok || got != tc.want {
			t.Fatalf("lookup(%s) = (%q, %v), want (%q, true)", tc.ip, got, ok, tc.want)
		}
	}
}

func BenchmarkMatchClient_10kPrefixes(b *testing.B) {
	tr := &prefixTrie{}
	tr.insert(netip.MustParsePrefix("0.0.0.0/0"), "default", 0)
	for i := 0; i < 10_000; i++ {
		a := (i >> 8) & 0xff
		c := i & 0xff
		p := netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", a, c))
		tr.insert(p, fmt.Sprintf("view-%d", i%16), i+1)
	}
	target := netip.MustParseAddr("10.35.120.42")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		view, _, ok := tr.lookup(target)
		if !ok || view == "" {
			b.Fatal("expected match")
		}
	}
}
