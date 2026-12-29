package views

import (
	"github.com/coredns/coredns/plugin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	requestCount = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "requests_total",
		Help:      "Counter of DNS requests handled by the views plugin.",
	}, []string{"server", "view", "rcode"})

	reloadTimestamp = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "reload_timestamp_seconds",
		Help:      "Unix timestamp of the last successful views configuration reload or overlay update.",
	})

	reloadErrors = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "reload_errors_total",
		Help:      "Counter of failed views configuration reloads.",
	})

	snapshotVersion = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "snapshot_version",
		Help:      "Monotonically increasing version number of the active views snapshot.",
	})

	aclsCount = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "acls_total",
		Help:      "Number of reusable named ACL groups in the active views snapshot.",
	})

	viewsCount = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "views_total",
		Help:      "Number of views in the active views snapshot.",
	})

	sourcesCount = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "sources_total",
		Help:      "Number of active configuration layers by kind (pull or dynamic).",
	}, []string{"kind"})

	sourceLastSuccess = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "source_last_success_timestamp_seconds",
		Help:      "Unix timestamp of the last successful refresh or update per configuration source.",
	}, []string{"source", "kind"})

	sourceErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "source_errors_total",
		Help:      "Counter of fetch, validation, or scope errors per configuration source.",
	}, []string{"source"})

	sourceHealthy = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "source_healthy",
		Help:      "Health status per configuration source (1 = healthy, 0 = unhealthy or quarantined).",
	}, []string{"source", "kind"})

	recordsCount = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "records_total",
		Help:      "Number of DNS resource records configured per view.",
	}, []string{"view"})
)

func observeSnapshot(snap *Snapshot, layers map[string]Layer, states map[string]sourceState) {
	if snap != nil {
		reloadTimestamp.Set(float64(snap.UpdatedAt.Unix()))
		snapshotVersion.Set(float64(snap.Version))
		aclsCount.Set(float64(len(snap.Config.ACLs)))
		viewsCount.Set(float64(len(snap.Views)))

		recordsCount.Reset()
		for name, vz := range snap.Views {
			recordsCount.WithLabelValues(name).Set(float64(vz.Count))
		}
	}

	observeSourceStates(layers, states)
}

func observeSourceStates(layers map[string]Layer, states map[string]sourceState) {
	var pullN, dynN float64
	sourceHealthy.Reset()

	for name, l := range layers {
		if l.Kind == LayerKindPull {
			pullN++
		} else {
			dynN++
		}
		st, ok := states[name]
		healthyVal := 1.0
		if ok && !st.healthy {
			healthyVal = 0
		}
		sourceHealthy.WithLabelValues(name, string(l.Kind)).Set(healthyVal)
		if ok && !st.lastSuccess.IsZero() {
			sourceLastSuccess.WithLabelValues(name, string(l.Kind)).Set(float64(st.lastSuccess.Unix()))
		}
	}

	// Also report unhealthy/quarantined sources not currently in active layers.
	for name, st := range states {
		if _, active := layers[name]; active {
			continue
		}
		if !st.healthy {
			sourceHealthy.WithLabelValues(name, string(LayerKindPull)).Set(0)
		}
	}

	sourcesCount.WithLabelValues(string(LayerKindPull)).Set(pullN)
	sourcesCount.WithLabelValues(string(LayerKindDynamic)).Set(dynN)
}
