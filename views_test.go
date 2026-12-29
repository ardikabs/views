package views

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"

	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/pkg/fall"
	"github.com/coredns/coredns/plugin/test"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

type fakeResponseWriter struct {
	test.ResponseWriter
	remoteAddr net.Addr
}

func (f *fakeResponseWriter) RemoteAddr() net.Addr {
	return f.remoteAddr
}

func newTestRecorder(ip string) *dnstest.Recorder {
	return dnstest.NewRecorder(&fakeResponseWriter{
		remoteAddr: &net.UDPAddr{IP: net.ParseIP(ip), Port: 53000},
	})
}

func newTestViews(t *testing.T, fallthroughZones []string) *Views {
	t.Helper()
	v := &Views{
		Zones: []string{"example.internal."},
		Next: test.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{
				test.A(fmt.Sprintf("%s 60 IN A 100.64.0.100", r.Question[0].Name)),
			}
			_ = w.WriteMsg(m)
			return dns.RcodeSuccess, nil
		}),
	}
	if len(fallthroughZones) > 0 {
		v.Fall = fall.F{Zones: fallthroughZones}
	}

	cfg := Config{
		Version: 1,
		Defaults: Defaults{
			TTL: 300,
			SOA: &SOAConfig{
				MName:       "ns1.example.internal",
				RName:       "hostmaster.example.internal",
				NegativeTTL: 45,
			},
		},
		ACLs: map[string][]string{
			"dc1-net": {"192.168.1.0/24"},
			"dc2-net": {"10.10.0.0/16"},
		},
		Views: []ViewSpec{
			{
				Name:  "dc1",
				Match: ClientMatch{ACLs: []string{"dc1-net"}},
				Records: []RecordSpec{
					{Name: "api.example.internal", TTL: 60, Type: "A", Values: []string{"100.64.1.10", "100.64.1.11"}},
					{Name: "*.svc.example.internal", TTL: 60, Type: "A", Value: "100.64.1.200"},
					{Name: "*.example.internal", TTL: 60, Type: "A", Value: "100.64.1.250"},
					{Name: "env.example.internal", TTL: 120, Type: "TXT", Value: "dc=dc1"},
					{Name: "alias.example.internal", Type: "CNAME", Value: "api.example.internal"},
					{Name: "loop-a.example.internal", TTL: 60, Type: "CNAME", Value: "loop-b.example.internal"},
					{Name: "loop-b.example.internal", TTL: 60, Type: "CNAME", Value: "loop-a.example.internal"},
				},
			},
			{
				Name:  "dc2",
				Match: ClientMatch{ACLs: []string{"dc2-net"}},
				Records: []RecordSpec{
					{Name: "api.example.internal", TTL: 60, Type: "AAAA", Value: "2001:db8:2::10"},
					{Name: "env.example.internal", TTL: 120, Type: "TXT", Value: "dc=dc2"},
				},
			},
		},
	}

	if _, err := v.ApplyConfig("test", cfg, false); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	return v
}

func TestServeDNS_SplitHorizonRecords(t *testing.T) {
	v := newTestViews(t, []string{"."})
	ctx := context.Background()

	t.Run("dc1 multi-A RRset with mixed case QNAME", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.42")
		req := new(dns.Msg)
		req.SetQuestion("API.Example.Internal.", dns.TypeA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR", rc, err)
		}
		if len(rec.Msg.Answer) != 2 {
			t.Fatalf("got %d answers, want 2: %v", len(rec.Msg.Answer), rec.Msg.Answer)
		}
		if rec.Msg.Answer[0].Header().Name != "API.Example.Internal." {
			t.Fatalf("name casing not preserved: %q", rec.Msg.Answer[0].Header().Name)
		}
		if rec.Msg.Answer[0].(*dns.A).A.String() != "100.64.1.10" ||
			rec.Msg.Answer[1].(*dns.A).A.String() != "100.64.1.11" {
			t.Fatalf("unexpected A answers: %v", rec.Msg.Answer)
		}
	})

	t.Run("dc2 AAAA record", func(t *testing.T) {
		rec := newTestRecorder("10.10.5.9")
		req := new(dns.Msg)
		req.SetQuestion("api.example.internal.", dns.TypeAAAA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR", rc, err)
		}
		if len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8:2::10" {
			t.Fatalf("unexpected AAAA answers: %v", rec.Msg.Answer)
		}
	})

	t.Run("dc1 TXT record preserves exact value without trailing dot", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.10")
		req := new(dns.Msg)
		req.SetQuestion("env.example.internal.", dns.TypeTXT)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR", rc, err)
		}
		txt := rec.Msg.Answer[0].(*dns.TXT)
		if len(txt.Txt) != 1 || txt.Txt[0] != "dc=dc1" {
			t.Fatalf("unexpected TXT: %v", txt.Txt)
		}
	})

	t.Run("dc1 intra-view CNAME chasing inherits defaults.ttl", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.10")
		req := new(dns.Msg)
		req.SetQuestion("alias.example.internal.", dns.TypeA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR", rc, err)
		}
		if len(rec.Msg.Answer) != 3 {
			t.Fatalf("expected CNAME + 2 A records, got %d: %v", len(rec.Msg.Answer), rec.Msg.Answer)
		}
		if rec.Msg.Answer[0].Header().Ttl != 300 {
			t.Fatalf("CNAME TTL = %d, want 300", rec.Msg.Answer[0].Header().Ttl)
		}
		if rec.Msg.Answer[0].(*dns.CNAME).Target != "api.example.internal." {
			t.Fatalf("unexpected CNAME target: %v", rec.Msg.Answer[0])
		}
	})

	t.Run("dc1 CNAME loop terminates safely", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.10")
		req := new(dns.Msg)
		req.SetQuestion("loop-a.example.internal.", dns.TypeA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR", rc, err)
		}
		if len(rec.Msg.Answer) != 2 {
			t.Fatalf("expected 2 CNAME hops before loop break, got %d", len(rec.Msg.Answer))
		}
	})

	t.Run("NODATA includes RFC 2308 SOA in Authority section", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.10")
		req := new(dns.Msg)
		req.SetQuestion("api.example.internal.", dns.TypeAAAA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR (NODATA)", rc, err)
		}
		if len(rec.Msg.Answer) != 0 {
			t.Fatalf("expected empty NODATA answer, got %v", rec.Msg.Answer)
		}
		if len(rec.Msg.Ns) != 1 {
			t.Fatalf("expected 1 SOA in Authority section, got %v", rec.Msg.Ns)
		}
		soa, ok := rec.Msg.Ns[0].(*dns.SOA)
		if !ok || soa.Minttl != 45 || soa.Ns != "ns1.example.internal." {
			t.Fatalf("unexpected NODATA SOA: %+v", rec.Msg.Ns[0])
		}
	})

	t.Run("wildcard matching prefers exact then most-specific wildcard with RFC 4592 casing", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.10")
		req := new(dns.Msg)
		req.SetQuestion("Pay.SVC.Example.Internal.", dns.TypeA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS wildcard = (%d, %v)", rc, err)
		}
		if len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != "100.64.1.200" {
			t.Fatalf("expected deeper wildcard 100.64.1.200, got %v", rec.Msg.Answer)
		}
		if rec.Msg.Answer[0].Header().Name != "Pay.SVC.Example.Internal." {
			t.Fatalf("wildcard did not rewrite RR name to queried name: %q", rec.Msg.Answer[0].Header().Name)
		}

		// Broader wildcard catches unmatched direct child of example.internal.
		rec2 := newTestRecorder("192.168.1.10")
		req2 := new(dns.Msg)
		req2.SetQuestion("random.example.internal.", dns.TypeA)
		if rc, err := v.ServeDNS(ctx, rec2, req2); err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS broader wildcard = (%d, %v)", rc, err)
		}
		if rec2.Msg.Answer[0].(*dns.A).A.String() != "100.64.1.250" {
			t.Fatalf("expected broader wildcard 100.64.1.250, got %v", rec2.Msg.Answer)
		}
	})

	t.Run("unmatched client falls through to next plugin", func(t *testing.T) {
		rec := newTestRecorder("203.0.113.99")
		req := new(dns.Msg)
		req.SetQuestion("api.example.internal.", dns.TypeA)

		rc, err := v.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeSuccess {
			t.Fatalf("ServeDNS = (%d, %v), want NOERROR from next", rc, err)
		}
		if len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != "100.64.0.100" {
			t.Fatalf("expected fallback answer 100.64.0.100, got %v", rec.Msg.Answer)
		}
	})

	t.Run("without fallthrough unmatched name returns NXDOMAIN with SOA", func(t *testing.T) {
		vNoFall := newTestViews(t, nil)
		rec := newTestRecorder("10.10.5.9")
		req := new(dns.Msg)
		req.SetQuestion("missing.example.internal.", dns.TypeA)

		rc, err := vNoFall.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeNameError {
			t.Fatalf("ServeDNS = (%d, %v), want NXDOMAIN", rc, err)
		}
		if len(rec.Msg.Ns) != 1 {
			t.Fatalf("expected RFC 2308 SOA on NXDOMAIN, got %v", rec.Msg.Ns)
		}
	})

	t.Run("fallthrough with no next plugin gracefully returns NXDOMAIN instead of SERVFAIL", func(t *testing.T) {
		vStandalone := newTestViews(t, []string{"."})
		vStandalone.Next = nil
		rec := newTestRecorder("10.10.5.9")
		req := new(dns.Msg)
		req.SetQuestion("missing.example.internal.", dns.TypeA)

		rc, err := vStandalone.ServeDNS(ctx, rec, req)
		if err != nil || rc != dns.RcodeNameError {
			t.Fatalf("ServeDNS = (%d, %v), want NXDOMAIN (never SERVFAIL)", rc, err)
		}
		if len(rec.Msg.Ns) != 1 {
			t.Fatalf("expected RFC 2308 SOA on NXDOMAIN, got %v", rec.Msg.Ns)
		}
	})
}

func TestServeDNS_StandaloneApexComplianceAndFallbackView(t *testing.T) {
	v := &Views{
		Zones: []string{"example.internal."},
	}

	cfg := Config{
		Version: 1,
		Defaults: Defaults{
			TTL:          300,
			FallbackView: "default",
			NS:           []string{"ns1.example.internal", "ns2.example.internal"},
			SOA: &SOAConfig{
				MName:       "ns1.example.internal",
				RName:       "hostmaster.example.internal",
				Serial:      2026123001,
				NegativeTTL: 60,
			},
		},
		Views: []ViewSpec{
			{
				Name:  "dc1",
				Match: ClientMatch{Prefixes: []string{"192.168.1.0/24"}},
				Records: []RecordSpec{
					{Name: "db.example.internal", TTL: 60, Type: "A", Value: "100.64.1.100"},
					{Name: "alias.example.internal", TTL: 60, Type: "CNAME", Value: "ntp.example.internal"},
				},
			},
			{
				Name:  "default",
				Match: ClientMatch{Prefixes: []string{"0.0.0.0/0", "::/0"}},
				Records: []RecordSpec{
					{Name: "example.internal", TTL: 300, Type: "A", Value: "100.64.0.10"},
					{Name: "db.example.internal", TTL: 60, Type: "AAAA", Value: "2001:db8::100"},
					{Name: "ntp.example.internal", TTL: 300, Type: "A", Value: "100.64.0.123"},
				},
			},
		},
	}

	if _, err := v.ApplyConfig("test", cfg, false); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	ctx := context.Background()

	t.Run("direct apex SOA returns control-plane serial", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.5")
		q := new(dns.Msg)
		q.SetQuestion("example.internal.", dns.TypeSOA)
		rc, err := v.ServeDNS(ctx, rec, q)
		if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 1 {
			t.Fatalf("apex SOA = (%d, %v, ans=%v)", rc, err, rec.Msg.Answer)
		}
		soa := rec.Msg.Answer[0].(*dns.SOA)
		if soa.Serial != 2026123001 || soa.Ns != "ns1.example.internal." {
			t.Fatalf("unexpected apex SOA: %+v", soa)
		}
	})

	t.Run("direct apex NS returns defaults.ns", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.5")
		q := new(dns.Msg)
		q.SetQuestion("example.internal.", dns.TypeNS)
		rc, err := v.ServeDNS(ctx, rec, q)
		if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 2 {
			t.Fatalf("apex NS = (%d, %v, ans=%v)", rc, err, rec.Msg.Answer)
		}
		if rec.Msg.Answer[0].(*dns.NS).Ns != "ns1.example.internal." || rec.Msg.Answer[1].(*dns.NS).Ns != "ns2.example.internal." {
			t.Fatalf("unexpected apex NS: %v", rec.Msg.Answer)
		}
	})

	t.Run("dc1 inherits baseline records and apex A from fallback_view default", func(t *testing.T) {
		for _, tc := range []struct {
			qname string
			want  string
		}{
			{"ntp.example.internal.", "100.64.0.123"},
			{"example.internal.", "100.64.0.10"},
		} {
			rec := newTestRecorder("192.168.1.5")
			q := new(dns.Msg)
			q.SetQuestion(tc.qname, dns.TypeA)
			rc, err := v.ServeDNS(ctx, rec, q)
			if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 1 {
				t.Fatalf("query %s = (%d, %v, ans=%v)", tc.qname, rc, err, rec.Msg.Answer)
			}
			if rec.Msg.Answer[0].(*dns.A).A.String() != tc.want {
				t.Fatalf("query %s = %s, want %s", tc.qname, rec.Msg.Answer[0].(*dns.A).A.String(), tc.want)
			}
		}
	})

	t.Run("dc1 CNAME chases target defined in fallback_view default", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.5")
		q := new(dns.Msg)
		q.SetQuestion("alias.example.internal.", dns.TypeA)
		rc, err := v.ServeDNS(ctx, rec, q)
		if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 2 {
			t.Fatalf("cross-view CNAME = (%d, %v, ans=%v)", rc, err, rec.Msg.Answer)
		}
		if rec.Msg.Answer[1].(*dns.A).A.String() != "100.64.0.123" {
			t.Fatalf("expected chased target 100.64.0.123, got %v", rec.Msg.Answer[1])
		}
	})

	t.Run("dc1 overridden db A does NOT leak default db AAAA (NODATA isolation)", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.5")
		q := new(dns.Msg)
		q.SetQuestion("db.example.internal.", dns.TypeAAAA)
		rc, err := v.ServeDNS(ctx, rec, q)
		if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 0 {
			t.Fatalf("expected NODATA for overridden name, got (%d, %v, ans=%v)", rc, err, rec.Msg.Answer)
		}
		if len(rec.Msg.Ns) != 1 {
			t.Fatalf("expected Authority SOA on NODATA")
		}
	})

	t.Run("RFC 8020 apex missing type returns NODATA never NXDOMAIN", func(t *testing.T) {
		rec := newTestRecorder("192.168.1.5")
		q := new(dns.Msg)
		q.SetQuestion("example.internal.", dns.TypeAAAA)
		rc, err := v.ServeDNS(ctx, rec, q)
		if err != nil || rc != dns.RcodeSuccess || len(rec.Msg.Answer) != 0 || len(rec.Msg.Ns) != 1 {
			t.Fatalf("expected apex NODATA + SOA, got (%d, %v, ans=%v, ns=%v)", rc, err, rec.Msg.Answer, rec.Msg.Ns)
		}
	})

	t.Run("RFC 1034 apex CNAME rejected", func(t *testing.T) {
		badCfg := Config{
			Version: 1,
			Views: []ViewSpec{{
				Name:    "dc1",
				Match:   ClientMatch{Prefixes: []string{"192.168.1.0/24"}},
				Records: []RecordSpec{{Name: "example.internal", Type: "CNAME", Value: "target.example.internal"}},
			}},
		}
		if _, err := v.ApplyConfig("bad-apex", badCfg, false); err == nil {
			t.Fatalf("expected RFC 1034 error for CNAME at zone apex")
		}
	})

	t.Run("omitted defaults.soa.serial falls back to monotonic Unix timestamp", func(t *testing.T) {
		snap, err := BuildSnapshot(1, "test", Config{Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		soa := snap.BuildAuthoritySOA("example.internal.")
		if soa.Serial < 1_700_000_000 {
			t.Fatalf("expected Unix timestamp serial fallback, got %d", soa.Serial)
		}
	})
}

func TestMetadataAndReadiness(t *testing.T) {
	v := &Views{}
	if v.Ready() {
		t.Fatalf("expected Ready() == false before initial snapshot")
	}

	v = newTestViews(t, nil)
	if !v.Ready() {
		t.Fatalf("expected Ready() == true after ApplyConfig")
	}

	ctx := metadata.ContextWithMetadata(context.Background())
	req := new(dns.Msg)
	req.SetQuestion("api.example.internal.", dns.TypeA)
	state := request.Request{
		W:   &fakeResponseWriter{remoteAddr: &net.UDPAddr{IP: net.ParseIP("192.168.1.5"), Port: 1234}},
		Req: req,
	}
	ctx = v.Metadata(ctx, state)
	fn := metadata.ValueFunc(ctx, "views/name")
	if fn == nil || fn() != "dc1" {
		t.Fatalf("metadata views/name = %q, want dc1", fn())
	}
}

func TestServeDNS_ConcurrentReadsAndUpdates(t *testing.T) {
	v := newTestViews(t, []string{"."})
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				rec := newTestRecorder("192.168.1.15")
				req := new(dns.Msg)
				req.SetQuestion("api.example.internal.", dns.TypeA)
				if _, err := v.ServeDNS(ctx, rec, req); err != nil {
					t.Errorf("ServeDNS error: %v", err)
					return
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			ip := fmt.Sprintf("100.64.1.%d", (j%200)+1)
			_, found, err := v.PatchViewRecords("test", "dc1", RecordPatch{
				Upsert: []RecordSpec{
					{Name: "api.example.internal", TTL: 60, Type: "A", Value: ip},
				},
			}, false)
			if err != nil || !found {
				t.Errorf("PatchViewRecords error: found=%v err=%v", found, err)
				return
			}
		}
	}()

	wg.Wait()
}
