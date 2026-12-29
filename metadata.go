package views

import (
	"context"
	"net/netip"

	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/request"
)

// Metadata implements the metadata.Provider interface, publishing the matched
// view name under the "views/name" key for downstream plugins such as log.
func (v *Views) Metadata(ctx context.Context, state request.Request) context.Context {
	metadata.SetValueFunc(ctx, pluginName+"/name", func() string {
		snap := v.snapshot.Load()
		if snap == nil {
			return ""
		}
		ip, err := netip.ParseAddr(state.IP())
		if err != nil {
			return ""
		}
		viewName, _, ok := snap.MatchClient(ip)
		if !ok {
			return ""
		}
		return viewName
	})
	return ctx
}
