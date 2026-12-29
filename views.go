package views

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metrics"
	"github.com/coredns/coredns/plugin/pkg/fall"
	"github.com/coredns/coredns/plugin/pkg/upstream"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

const (
	pluginName    = "views"
	maxCNAMEDepth = 8
)

type cnameDepthKey struct{}

// ExternalPullSource defines a named Corefile `source <name> <path|url> [scopes...]` pull overlay.
type ExternalPullSource struct {
	Name     string
	Location string
	Schema   string
	Priority int
	Scope    SourceScope
}

// SourceAuthConfig defines optional HTTP authentication for a pull source.
type SourceAuthConfig struct {
	BearerToken string
}

// SourceTLSConfig defines optional custom CA and mTLS client cert for a pull source.
type SourceTLSConfig struct {
	CAFile   string
	CertFile string
	KeyFile  string
}

type registeredSource struct {
	source Source
	scope  SourceScope
}

type sourceState struct {
	etag        string
	digest      string
	lastSuccess time.Time
	lastError   string
	healthy     bool
	quarantined bool
}

// Views implements an authoritative CoreDNS plugin providing BIND9-style
// split-horizon views with O(bitlen) longest-prefix CIDR matching, layered
// least-privilege configuration sources, and optional webhook API.
type Views struct {
	Next     plugin.Handler
	Zones    []string
	Fall     fall.F
	Upstream *upstream.Upstream

	// Base pull source configuration: either unified ConfigSource, or split ViewsSource (+ optional ACLsSource)
	ConfigSource string
	ConfigSchema string
	ACLsSource   string
	ACLsSchema   string
	ViewsSource  string
	ViewsSchema  string

	// Additional Corefile pull overlay sources (`source <name> <path|url> [scopes...]`)
	ExtraSources []ExternalPullSource

	// Optional least-privilege scope policies for dynamic webhook sources
	// (`source_policy <name|*> <scopes...>`).
	SourcePolicies map[string]SourceScope

	// Optional per-source HTTP pull authentication & TLS (`source_auth`, `source_tls`)
	PullAuth map[string]SourceAuthConfig
	PullTLS  map[string]SourceTLSConfig

	ReloadInterval time.Duration
	HTTPTimeout    time.Duration

	// Webhook configuration
	WebhookAddr        string
	WebhookReadOnly    bool
	WebhookSecret      string
	WebhookPersist     bool
	WebhookPersistPath string

	httpClient    *http.Client
	sourceClients map[string]*http.Client
	webhookServer *http.Server

	writeMu          sync.Mutex
	customSources    []registeredSource     // programmatically registered Go Source providers
	layers           map[string]Layer       // all active layers (pull + dynamic), keyed by layer name
	sourceStates     map[string]sourceState // per-source ETag, digest, health, and quarantine metadata
	persistedPending bool                   // retry LoadPersistedOverlays once initial pull succeeds
	snapshot         atomic.Pointer[Snapshot]
	ready            atomic.Bool
}

// Name implements plugin.Handler.
func (v *Views) Name() string { return pluginName }

// Snapshot returns the currently active immutable configuration snapshot.
func (v *Views) Snapshot() *Snapshot {
	return v.snapshot.Load()
}

// ServeDNS implements plugin.Handler. It is panic-safe and lock-free on the hot path.
func (v *Views) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (rcode int, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Errorf("recovered panic in ServeDNS: %v", rec)
			rcode = dns.RcodeServerFailure
			err = fmt.Errorf("views: internal error")
		}
	}()

	state := request.Request{W: w, Req: r}
	qnameOrig := state.QName()
	qname := strings.ToLower(qnameOrig)
	qtype := state.QType()

	// Scope check against configured plugin zones.
	matchedZone := ""
	if len(v.Zones) > 0 {
		matchedZone = plugin.Zones(v.Zones).Matches(qname)
		if matchedZone == "" {
			return plugin.NextOrFailure(v.Name(), v.Next, ctx, w, r)
		}
	}

	snap := v.snapshot.Load()
	if snap == nil {
		return v.miss(ctx, w, r, snap, matchedZone, qname, "")
	}

	isApex := matchedZone != "" && qname == matchedZone
	standalone := v.Next == nil || !v.Fall.Through(qname)

	clientIP, parseErr := netip.ParseAddr(state.IP())
	viewName := ""
	if parseErr == nil {
		if vn, _, matched := snap.MatchClient(clientIP); matched {
			viewName = vn
		}
	}

	// RFC 1034/1035: Direct SOA query at zone apex.
	if isApex && qtype == dns.TypeSOA && (standalone || snap.Config.Defaults.SOA != nil) {
		soa := snap.BuildAuthoritySOA(matchedZone)
		soa.Hdr.Name = qnameOrig
		return v.writeReply(ctx, w, r, snap, matchedZone, viewName, dns.RcodeSuccess, []dns.RR{soa})
	}

	// Walk the matched view and its configured fallback chain (e.g. dc1 -> default).
	chain := v.viewChain(snap, viewName)

	// RFC 1034/1035: Direct NS query at zone apex checks explicit view/fallback NS first,
	// then falls back to defaults.ns (or SOA MName) when authoritative.
	if isApex && qtype == dns.TypeNS {
		for _, vz := range chain {
			if rrs := vz.lookupRRs(qname, qnameOrig, dns.TypeNS); len(rrs) > 0 {
				return v.writeReply(ctx, w, r, snap, matchedZone, viewName, dns.RcodeSuccess, rrs)
			}
		}
		if standalone || len(snap.Config.Defaults.NS) > 0 || snap.Config.Defaults.SOA != nil {
			nsRRs := snap.BuildAuthorityNS(matchedZone, qnameOrig)
			return v.writeReply(ctx, w, r, snap, matchedZone, viewName, dns.RcodeSuccess, nsRRs)
		}
		return v.miss(ctx, w, r, snap, matchedZone, qname, viewName)
	}

	// Standard lookup across view chain: first view containing qname is authoritative
	// for that hostname (preserving NODATA isolation so overridden names do not leak).
	for i, vz := range chain {
		matchedKey, exists := vz.matchName(qname)
		if !exists {
			continue
		}
		answers, rc := v.resolveInViewChain(ctx, state, chain[i:], matchedKey, qname, qnameOrig, qtype)
		if isApex && qtype == dns.TypeANY {
			soa := snap.BuildAuthoritySOA(matchedZone)
			soa.Hdr.Name = qnameOrig
			answers = append(answers, soa)
			if len(vz.lookupRRs(qname, qnameOrig, dns.TypeNS)) == 0 {
				answers = append(answers, snap.BuildAuthorityNS(matchedZone, qnameOrig)...)
			}
		}
		return v.writeReply(ctx, w, r, snap, matchedZone, viewName, rc, answers)
	}

	// RFC 8020: A zone apex exists because SOA/NS live there. When acting authoritatively
	// (no downstream fallback plugin), return NODATA (NOERROR + Authority SOA) rather than
	// NXDOMAIN so recursive resolvers never blacklist the entire zone subtree.
	if isApex && standalone {
		if qtype == dns.TypeANY {
			soa := snap.BuildAuthoritySOA(matchedZone)
			soa.Hdr.Name = qnameOrig
			answers := append([]dns.RR{soa}, snap.BuildAuthorityNS(matchedZone, qnameOrig)...)
			return v.writeReply(ctx, w, r, snap, matchedZone, viewName, dns.RcodeSuccess, answers)
		}
		return v.writeReply(ctx, w, r, snap, matchedZone, viewName, dns.RcodeSuccess, nil)
	}

	return v.miss(ctx, w, r, snap, matchedZone, qname, viewName)
}

func (v *Views) viewChain(snap *Snapshot, viewName string) []*ViewZone {
	if snap == nil || viewName == "" {
		return nil
	}
	var chain []*ViewZone
	visited := make(map[string]struct{}, 4)
	cur := viewName
	for cur != "" {
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}
		vz, ok := snap.Views[cur]
		if !ok {
			break
		}
		chain = append(chain, vz)
		cur = vz.Fallback
	}
	return chain
}

func (v *Views) resolveInViewChain(
	ctx context.Context,
	state request.Request,
	chain []*ViewZone,
	matchedKey, qnameLower, qnameOrig string,
	qtype uint16,
) ([]dns.RR, int) {
	vz := chain[0]
	if cname, isCNAME := vz.CNAMEs[matchedKey]; isCNAME {
		cp := dns.Copy(cname).(*dns.CNAME)
		cp.Hdr.Name = qnameOrig
		answers := []dns.RR{cp}

		if qtype == dns.TypeCNAME {
			return answers, dns.RcodeSuccess
		}

		// Chase CNAME chain: within the view chain (current view -> fallback views) first, then upstream.
		visited := map[string]struct{}{qnameLower: {}}
		target := strings.ToLower(cname.Target)
		targetOrig := cname.Target

		for depth := 0; depth < maxCNAMEDepth; depth++ {
			if _, seen := visited[target]; seen {
				break
			}
			visited[target] = struct{}{}

			var targetVZ *ViewZone
			var targetKey string
			for _, candidate := range chain {
				if key, ok := candidate.matchName(target); ok {
					targetVZ = candidate
					targetKey = key
					break
				}
			}

			if targetVZ != nil {
				if nextCNAME, ok := targetVZ.CNAMEs[targetKey]; ok {
					nextCopy := dns.Copy(nextCNAME).(*dns.CNAME)
					nextCopy.Hdr.Name = targetOrig
					answers = append(answers, nextCopy)
					targetOrig = nextCNAME.Target
					target = strings.ToLower(nextCNAME.Target)
					continue
				}
				answers = append(answers, targetVZ.lookupRRs(targetKey, targetOrig, qtype)...)
				return answers, dns.RcodeSuccess
			}

			// Final target is outside the view chain; resolve via CoreDNS upstream.
			if v.Upstream != nil {
				curDepth := cnameDepthFromContext(ctx)
				if curDepth < maxCNAMEDepth {
					upCtx := context.WithValue(ctx, cnameDepthKey{}, curDepth+1)
					m, err := v.Upstream.Lookup(upCtx, state, targetOrig, qtype)
					if err == nil && m != nil {
						if len(m.Answer) > 0 {
							answers = append(answers, m.Answer...)
						}
						if m.Rcode == dns.RcodeNameError && len(m.Answer) == 0 {
							return answers, dns.RcodeNameError
						}
					}
				}
			}
			return answers, dns.RcodeSuccess
		}

		return answers, dns.RcodeSuccess
	}

	// Direct RR lookup (A, AAAA, TXT, NS, or ANY). Because matchedKey exists in vz,
	// an empty slice is an authoritative NODATA response.
	answers := vz.lookupRRs(matchedKey, qnameOrig, qtype)
	return answers, dns.RcodeSuccess
}

func (v *Views) miss(
	ctx context.Context,
	w dns.ResponseWriter,
	r *dns.Msg,
	snap *Snapshot,
	matchedZone, qname, viewName string,
) (int, error) {
	if v.Next != nil && v.Fall.Through(qname) {
		return plugin.NextOrFailure(v.Name(), v.Next, ctx, w, r)
	}
	return v.writeReply(ctx, w, r, snap, matchedZone, viewName, dns.RcodeNameError, nil)
}

func (v *Views) writeReply(
	ctx context.Context,
	w dns.ResponseWriter,
	r *dns.Msg,
	snap *Snapshot,
	matchedZone, viewName string,
	rcode int,
	answers []dns.RR,
) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Rcode = rcode
	m.Answer = answers

	// RFC 2308: include authoritative SOA in Authority section on NODATA and NXDOMAIN.
	if (rcode == dns.RcodeNameError) || (rcode == dns.RcodeSuccess && len(answers) == 0) {
		apex := matchedZone
		if apex == "" && len(r.Question) > 0 {
			apex = r.Question[0].Name
		}
		m.Ns = []dns.RR{snap.BuildAuthoritySOA(apex)}
	}

	if err := w.WriteMsg(m); err != nil {
		log.Errorf("failed writing DNS response: %v", err)
		return dns.RcodeServerFailure, err
	}

	server := metrics.WithServer(ctx)
	requestCount.WithLabelValues(server, viewName, dns.RcodeToString[rcode]).Inc()
	return rcode, nil
}

func cnameDepthFromContext(ctx context.Context) int {
	if val, ok := ctx.Value(cnameDepthKey{}).(int); ok {
		return val
	}
	return 0
}
