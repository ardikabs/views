package views

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultReloadInterval = 30 * time.Second
	defaultHTTPTimeout    = 10 * time.Second
	maxConfigBytes        = 16 << 20 // 16 MiB
)

var (
	// ErrACLInUse is returned when deleting an ACL still referenced by an active view.
	ErrACLInUse = errors.New("ACL is still referenced by one or more views")
	// ErrPullSourceImmutable is returned when a dynamic mutation targets a pull-managed layer.
	ErrPullSourceImmutable = errors.New("cannot mutate a pull-managed source via dynamic API")
)

type pullJob struct {
	name     string
	priority int
	load     func(ctx context.Context, prevETag, prevDigest string) (Layer, string, string, bool, error)
}

type pullResult struct {
	name        string
	priority    int
	layer       Layer
	etag        string
	digest      string
	notModified bool
	err         error
}

func (v *Views) hasBasePullSource() bool {
	return v.ConfigSource != "" || v.ViewsSource != ""
}

func (v *Views) hasPullSource() bool {
	v.writeMu.Lock()
	customN := len(v.customSources)
	v.writeMu.Unlock()
	return v.hasBasePullSource() || len(v.ExtraSources) > 0 || customN > 0
}

func (v *Views) getHTTPClient() *http.Client {
	if v.httpClient != nil {
		return v.httpClient
	}
	timeout := v.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return &http.Client{Timeout: timeout}
}

func (v *Views) getSourceHTTPClient(sourceName string) (*http.Client, error) {
	v.writeMu.Lock()
	if c, ok := v.sourceClients[sourceName]; ok {
		v.writeMu.Unlock()
		return c, nil
	}
	tlsCfg, hasTLS := v.PullTLS[sourceName]
	v.writeMu.Unlock()

	if !hasTLS {
		return v.getHTTPClient(), nil
	}

	client, err := buildTLSHTTPClient(tlsCfg, v.HTTPTimeout)
	if err != nil {
		return nil, err
	}

	v.writeMu.Lock()
	if v.sourceClients == nil {
		v.sourceClients = make(map[string]*http.Client)
	}
	v.sourceClients[sourceName] = client
	v.writeMu.Unlock()
	return client, nil
}

func buildTLSHTTPClient(cfg SourceTLSConfig, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if cfg.CAFile != "" {
		pemData, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file %q: %w", cfg.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("parse CA PEM %q: no certificates found", cfg.CAFile)
		}
		tlsConf.RootCAs = pool
	}

	if cfg.CertFile != "" || cfg.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client keypair (%q, %q): %w", cfg.CertFile, cfg.KeyFile, err)
		}
		tlsConf.Certificates = []tls.Certificate{cert}
	}

	baseTransport := http.DefaultTransport.(*http.Transport).Clone()
	baseTransport.TLSClientConfig = tlsConf
	return &http.Client{
		Timeout:   timeout,
		Transport: baseTransport,
	}, nil
}

// RegisterSource attaches a pluggable Go Source provider with full scope.
func (v *Views) RegisterSource(src Source) error {
	return v.RegisterScopedSource(src, AllScope())
}

// RegisterScopedSource attaches a pluggable Go Source provider constrained by scope.
func (v *Views) RegisterScopedSource(src Source, scope SourceScope) error {
	if src == nil {
		return fmt.Errorf("source must not be nil")
	}
	name := strings.TrimSpace(src.Name())
	if name == "" || name == "*" || name == BaseSourceName || name == WebhookSourceName {
		return fmt.Errorf("invalid custom source name %q", src.Name())
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if v.isPullSourceNameLocked(name) {
		return fmt.Errorf("pull source %q is already registered", name)
	}
	if scope.IsZero() {
		scope = AllScope()
	}
	v.customSources = append(v.customSources, registeredSource{
		source: src,
		scope:  scope,
	})
	return nil
}

// SetSourcePolicy configures a least-privilege SourceScope for a dynamic source
// name (or "*" as the default policy for unlisted dynamic sources).
func (v *Views) SetSourcePolicy(name string, scope SourceScope) error {
	clean := strings.TrimSpace(name)
	if clean == "" || clean == BaseSourceName {
		return fmt.Errorf("invalid source policy name %q", name)
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if clean != "*" && v.isPullSourceNameLocked(clean) {
		return fmt.Errorf("cannot set dynamic policy for pull source %q", clean)
	}
	if v.SourcePolicies == nil {
		v.SourcePolicies = make(map[string]SourceScope)
	}
	v.SourcePolicies[clean] = scope
	return nil
}

// ListSources returns summaries of all known layers (including quarantined
// sources) in deterministic merge order.
func (v *Views) ListSources() []SourceSummary {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	scopes := v.effectiveScopesLocked()
	all := make([]Layer, 0, len(v.layers))
	seen := make(map[string]struct{}, len(v.layers))
	for name, l := range v.layers {
		all = append(all, l)
		seen[name] = struct{}{}
	}
	sorted := sortLayers(all)

	out := make([]SourceSummary, 0, len(sorted)+len(v.sourceStates))
	for _, l := range sorted {
		var sp *SourceScope
		if sc, ok := resolveLayerScope(l, scopes); ok {
			scCopy := sc
			sp = &scCopy
		}
		var stPtr *sourceState
		if st, ok := v.sourceStates[l.Name]; ok {
			stCopy := st
			stPtr = &stCopy
		}
		out = append(out, summarizeLayer(l, sp, stPtr))
	}

	// Include quarantined pull/dynamic sources that are currently excluded from active layers.
	var extraNames []string
	for name := range v.sourceStates {
		if _, ok := seen[name]; !ok {
			extraNames = append(extraNames, name)
		}
	}
	slices.Sort(extraNames)
	for _, name := range extraNames {
		st := v.sourceStates[name]
		l := Layer{Name: name, Kind: LayerKindPull}
		var sp *SourceScope
		if sc, ok := resolveLayerScope(l, scopes); ok {
			scCopy := sc
			sp = &scCopy
		}
		out = append(out, summarizeLayer(l, sp, &st))
	}

	return out
}

// GetLayer returns a deep copy of the named active layer if present.
func (v *Views) GetLayer(name string) (Layer, bool) {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	l, ok := v.layers[strings.TrimSpace(name)]
	if !ok {
		return Layer{}, false
	}
	return CloneLayer(l), true
}

// Reload refreshes all configured pull sources concurrently with per-source
// fault isolation, ETag/SHA-256 no-op detection, and priority-ordered quarantine.
func (v *Views) Reload(ctx context.Context) (*Snapshot, error) {
	return v.ReloadSource(ctx, "")
}

// ReloadSource refreshes either all pull sources (when sourceName is empty) or
// a single named pull source. Failed sources keep their last-known-good layer
// without blocking healthy sources; layers incompatible with an updated base
// are quarantined until they recover.
func (v *Views) ReloadSource(ctx context.Context, sourceName string) (*Snapshot, error) {
	target := strings.TrimSpace(sourceName)

	v.writeMu.Lock()
	customCopy := slices.Clone(v.customSources)
	prevStates := make(map[string]sourceState, len(v.sourceStates))
	for k, st := range v.sourceStates {
		prevStates[k] = st
	}
	v.writeMu.Unlock()

	if !v.hasBasePullSource() && len(v.ExtraSources) == 0 && len(customCopy) == 0 {
		return nil, fmt.Errorf("no pull source configured (set config, views, or source)")
	}

	var jobs []pullJob

	if v.hasBasePullSource() && (target == "" || target == BaseSourceName) {
		jobs = append(jobs, pullJob{
			name:     BaseSourceName,
			priority: baseLayerPriority,
			load: func(ctx context.Context, prevETag, prevDigest string) (Layer, string, string, bool, error) {
				return v.loadBaseLayer(ctx, prevETag, prevDigest)
			},
		})
	}

	for _, ext := range v.ExtraSources {
		if target != "" && target != ext.Name {
			continue
		}
		ext := ext
		jobs = append(jobs, pullJob{
			name:     ext.Name,
			priority: ext.Priority,
			load: func(ctx context.Context, prevETag, prevDigest string) (Layer, string, string, bool, error) {
				var l Layer
				etag, digest, notMod, err := v.loadDocumentWithMeta(ctx, ext.Name, ext.Location, ext.Schema, prevETag, prevDigest, &l)
				if err != nil || notMod {
					return Layer{}, etag, digest, notMod, err
				}
				l.Name = ext.Name
				l.Kind = LayerKindPull
				if l.Priority == 0 {
					l.Priority = ext.Priority
				}
				l.UpdatedAt = time.Now().UTC()
				return l, etag, digest, false, nil
			},
		})
	}

	for i, cs := range customCopy {
		name := strings.TrimSpace(cs.source.Name())
		if target != "" && target != name {
			continue
		}
		cs := cs
		prio := pullSourceBasePriority + (len(v.ExtraSources)+i)*pullSourcePriorityStep
		jobs = append(jobs, pullJob{
			name:     name,
			priority: prio,
			load: func(ctx context.Context, _, prevDigest string) (Layer, string, string, bool, error) {
				l, err := cs.source.Load(ctx)
				if err != nil {
					return Layer{}, "", "", false, err
				}
				l.Name = name
				l.Kind = LayerKindPull
				if l.Priority == 0 {
					l.Priority = prio
				}
				digest := layerDigest(l)
				if prevDigest != "" && digest == prevDigest {
					return Layer{}, "", digest, true, nil
				}
				l.UpdatedAt = time.Now().UTC()
				return l, "", digest, false, nil
			},
		})
	}

	if target != "" && len(jobs) == 0 {
		return nil, fmt.Errorf("pull source %q not found", target)
	}

	// Fetch all targeted pull sources concurrently with panic recovery.
	results := make([]pullResult, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func(idx int, j pullJob) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					results[idx] = pullResult{
						name:     j.name,
						priority: j.priority,
						err:      fmt.Errorf("panic loading source %q: %v", j.name, rec),
					}
				}
			}()
			prev := prevStates[j.name]
			l, etag, digest, notMod, err := j.load(ctx, prev.etag, prev.digest)
			results[idx] = pullResult{
				name:        j.name,
				priority:    j.priority,
				layer:       l,
				etag:        etag,
				digest:      digest,
				notModified: notMod,
				err:         err,
			}
		}(i, job)
	}
	wg.Wait()

	v.writeMu.Lock()
	if v.layers == nil {
		v.layers = make(map[string]Layer)
	}
	if v.sourceStates == nil {
		v.sourceStates = make(map[string]sourceState)
	}

	now := time.Now().UTC()
	updatedLayers := make(map[string]Layer)
	pendingETags := make(map[string]string)
	pendingDigests := make(map[string]string)
	fetchErrors := make(map[string]error)
	anyChanged := false
	anyDegraded := false
	for _, st := range v.sourceStates {
		if st.quarantined || !st.healthy {
			anyDegraded = true
			break
		}
	}

	for _, res := range results {
		st := v.sourceStates[res.name]
		if res.err != nil {
			fetchErrors[res.name] = res.err
			st.healthy = false
			st.lastError = res.err.Error()
			v.sourceStates[res.name] = st
			sourceErrors.WithLabelValues(res.name).Inc()
			reloadErrors.Inc()
			log.Errorf("pull source %q failed (preserving last known good): %v", res.name, res.err)
			continue
		}

		if res.notModified {
			st.lastSuccess = now
			if !st.quarantined {
				st.healthy = true
				st.lastError = ""
			}
			v.sourceStates[res.name] = st
			continue
		}

		// Hold ETag/digest until merge + validation succeeds for this source.
		pendingETags[res.name] = res.etag
		pendingDigests[res.name] = res.digest
		updatedLayers[res.name] = res.layer
		anyChanged = true
	}

	// Fast no-op path: nothing changed, nothing degraded/quarantined, and a snapshot already exists.
	if !anyChanged && !anyDegraded && v.snapshot.Load() != nil {
		observeSourceStates(v.layers, v.sourceStates)
		snap := v.snapshot.Load()
		var retErr error
		if target != "" {
			retErr = fetchErrors[target]
		} else if len(fetchErrors) == len(results) {
			retErr = firstError(fetchErrors)
		}
		v.writeMu.Unlock()
		return snap, retErr
	}

	// If every single job failed on cold start (no snapshot yet), report failure.
	if len(updatedLayers) == 0 && len(v.layers) == 0 {
		observeSourceStates(v.layers, v.sourceStates)
		retErr := firstError(fetchErrors)
		v.writeMu.Unlock()
		return nil, retErr
	}

	label := "reload"
	if target != "" {
		label = "reload:" + target
	} else if v.ConfigSource != "" && len(v.ExtraSources) == 0 && len(customCopy) == 0 {
		label = v.ConfigSchema
	}

	snap, mergeErrors, err := v.mergeWithIsolationLocked(label, updatedLayers, fetchErrors, pendingETags, pendingDigests, now)
	if err != nil {
		reloadErrors.Inc()
		observeSourceStates(v.layers, v.sourceStates)
		v.writeMu.Unlock()
		return nil, err
	}

	retryPersisted := v.persistedPending
	if retryPersisted {
		v.persistedPending = false
	}

	var retErr error
	if target != "" {
		if fe, ok := fetchErrors[target]; ok {
			retErr = fe
		} else if me, ok := mergeErrors[target]; ok {
			retErr = me
		}
	}
	v.writeMu.Unlock()

	// Replay persisted dynamic overlays if startup pull previously failed.
	if retryPersisted {
		if err := v.LoadPersistedOverlays(); err != nil {
			log.Errorf("deferred LoadPersistedOverlays failed: %v", err)
		} else {
			snap = v.Snapshot()
		}
	}

	return snap, retErr
}

// mergeWithIsolationLocked evaluates layers in priority order (base -> pull -> dynamic).
// When a newly updated layer fails validation or scope checks:
//  1. If its previous known-good version still validates against current lower layers, keep it.
//  2. Otherwise (e.g., base deleted a view the overlay still references), quarantine only that
//     overlay so base and all healthy sources continue publishing.
func (v *Views) mergeWithIsolationLocked(
	label string,
	updated map[string]Layer,
	fetchErrors map[string]error,
	pendingETags, pendingDigests map[string]string,
	now time.Time,
) (*Snapshot, map[string]error, error) {
	scopes := v.effectiveScopesLocked()
	mergeErrors := make(map[string]error)

	candidateNames := make(map[string]struct{}, len(v.layers)+len(updated))
	for name := range v.layers {
		candidateNames[name] = struct{}{}
	}
	for name := range updated {
		candidateNames[name] = struct{}{}
	}

	var ordered []Layer
	for name := range candidateNames {
		if l, ok := updated[name]; ok {
			ordered = append(ordered, l)
		} else {
			ordered = append(ordered, v.layers[name])
		}
	}
	ordered = sortLayers(ordered)

	accepted := make(map[string]Layer, len(ordered))
	var acceptedList []Layer
	var bestSnap *Snapshot

	for _, cand := range ordered {
		trialList := append(slices.Clone(acceptedList), cand)
		snap, err := v.compileLayersLocked(label, trialList, scopes)
		if err == nil {
			accepted[cand.Name] = cand
			acceptedList = trialList
			bestSnap = snap
			st := v.sourceStates[cand.Name]
			if _, wasUpdated := updated[cand.Name]; wasUpdated {
				if etag := pendingETags[cand.Name]; etag != "" {
					st.etag = etag
				}
				if dig := pendingDigests[cand.Name]; dig != "" {
					st.digest = dig
				}
				st.lastSuccess = now
			}
			if _, hadFetchErr := fetchErrors[cand.Name]; !hadFetchErr {
				st.healthy = true
				st.lastError = ""
			}
			st.quarantined = false
			v.sourceStates[cand.Name] = st
			continue
		}

		// Candidate failed validation or scope check.
		mergeErrors[cand.Name] = err
		sourceErrors.WithLabelValues(cand.Name).Inc()
		reloadErrors.Inc()

		// Try falling back to this source's previous known-good layer if updated.
		if _, wasUpdated := updated[cand.Name]; wasUpdated {
			if prev, hasPrev := v.layers[cand.Name]; hasPrev {
				fallbackList := append(slices.Clone(acceptedList), prev)
				if fbSnap, fbErr := v.compileLayersLocked(label, fallbackList, scopes); fbErr == nil {
					accepted[cand.Name] = prev
					acceptedList = fallbackList
					bestSnap = fbSnap
					st := v.sourceStates[cand.Name]
					st.healthy = false
					st.quarantined = false
					st.lastError = err.Error()
					v.sourceStates[cand.Name] = st
					log.Errorf("source %q rejected (preserving previous known good): %v", cand.Name, err)
					continue
				}
			}
		}

		// Neither candidate nor previous layer is compatible with current lower layers: quarantine it.
		st := v.sourceStates[cand.Name]
		st.healthy = false
		st.quarantined = true
		st.lastError = err.Error()
		v.sourceStates[cand.Name] = st
		log.Warningf("source %q quarantined due to incompatibility with lower layers: %v", cand.Name, err)
	}

	if bestSnap == nil {
		// No layer succeeded (for example, base itself failed on cold start).
		return nil, mergeErrors, firstError(mergeErrors)
	}

	v.layers = accepted
	v.publishLocked(bestSnap)
	return bestSnap, mergeErrors, nil
}

func (v *Views) compileLayersLocked(label string, list []Layer, scopes map[string]SourceScope) (*Snapshot, error) {
	merged, err := MergeLayersWithScopes(list, scopes)
	if err != nil {
		return nil, err
	}
	snap, err := BuildSnapshot(v.nextVersionLocked(), label, merged)
	if err != nil {
		return nil, err
	}
	// RFC 1034: CNAME is forbidden at any authoritative zone apex (where SOA/NS reside).
	if len(v.Zones) > 0 {
		for _, z := range v.Zones {
			apex := dns.Fqdn(strings.ToLower(strings.TrimSpace(z)))
			if apex == "" || apex == "." {
				continue
			}
			for viewName, vz := range snap.Views {
				if _, hasApexCNAME := vz.CNAMEs[apex]; hasApexCNAME {
					return nil, fmt.Errorf("view %q: CNAME is not permitted at zone apex %q (RFC 1034)", viewName, apex)
				}
			}
		}
	}
	return snap, nil
}

func (v *Views) loadBaseLayer(ctx context.Context, prevETag, prevDigest string) (Layer, string, string, bool, error) {
	var cfg Config
	var etag, digest string

	if v.ConfigSource != "" {
		var notMod bool
		var err error
		etag, digest, notMod, err = v.loadDocumentWithMeta(ctx, BaseSourceName, v.ConfigSource, v.ConfigSchema, prevETag, prevDigest, &cfg)
		if err != nil || notMod {
			return Layer{}, etag, digest, notMod, err
		}
	} else {
		var combinedHash strings.Builder
		if v.ACLsSource != "" {
			var acls map[string][]string
			_, d1, _, err := v.loadDocumentWithMeta(ctx, BaseSourceName, v.ACLsSource, v.ACLsSchema, "", "", &acls)
			if err != nil {
				return Layer{}, "", "", false, fmt.Errorf("load acls %q: %w", v.ACLsSource, err)
			}
			cfg.ACLs = acls
			combinedHash.WriteString(d1)
		}
		var viewList []ViewSpec
		_, d2, _, err := v.loadDocumentWithMeta(ctx, BaseSourceName, v.ViewsSource, v.ViewsSchema, "", "", &viewList)
		if err != nil {
			return Layer{}, "", "", false, fmt.Errorf("load views %q: %w", v.ViewsSource, err)
		}
		cfg.Version = SchemaVersion
		cfg.Views = viewList
		combinedHash.WriteString(d2)
		digest = sha256Digest([]byte(combinedHash.String()))
		if prevDigest != "" && digest == prevDigest {
			return Layer{}, "", digest, true, nil
		}
	}

	return Layer{
		Name:      BaseSourceName,
		Priority:  baseLayerPriority,
		Kind:      LayerKindPull,
		UpdatedAt: time.Now().UTC(),
		Version:   cfg.Version,
		Defaults:  cfg.Defaults,
		ACLs:      cfg.ACLs,
		Views:     cfg.Views,
	}, etag, digest, false, nil
}

// LoadPersistedOverlays loads saved dynamic overlay layers from WebhookPersistPath
// if the file exists. Missing file is not an error.
func (v *Views) LoadPersistedOverlays() error {
	if !v.WebhookPersist || v.WebhookPersistPath == "" {
		return nil
	}

	data, err := os.ReadFile(v.WebhookPersistPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read persisted overlays %q: %w", v.WebhookPersistPath, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}

	schema, err := detectSchema(v.WebhookPersistPath)
	if err != nil || schema == SchemaHTTP {
		schema = SchemaYAML
	}

	var store OverlayStore
	if err := decodePayload(data, schema, &store); err != nil {
		return fmt.Errorf("decode persisted overlays %q: %w", v.WebhookPersistPath, err)
	}
	if store.Version != 0 && store.Version != SchemaVersion {
		return fmt.Errorf("unsupported overlay store version %d", store.Version)
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if v.sourceStates == nil {
		v.sourceStates = make(map[string]sourceState)
	}
	candidate := v.cloneLayersLocked()
	for _, l := range store.Layers {
		name := strings.TrimSpace(l.Name)
		if name == "" || v.isPullSourceNameLocked(name) {
			continue
		}
		l.Name = name
		l.Kind = LayerKindDynamic
		if l.Priority == 0 {
			l.Priority = defaultDynamicPriority
		}
		candidate[name] = CloneLayer(l)
	}

	snap, err := v.buildMergedSnapshotLocked("persisted", candidate)
	if err != nil {
		return fmt.Errorf("validate persisted overlays: %w", err)
	}

	now := time.Now().UTC()
	for _, l := range store.Layers {
		name := strings.TrimSpace(l.Name)
		if name == "" || v.isPullSourceNameLocked(name) {
			continue
		}
		v.sourceStates[name] = sourceState{
			digest:      layerDigest(candidate[name]),
			lastSuccess: now,
			healthy:     true,
		}
	}

	v.layers = candidate
	v.publishLocked(snap)
	return nil
}

// SetLayer atomically creates or replaces a named dynamic overlay layer and
// publishes the re-merged Snapshot.
func (v *Views) SetLayer(layer Layer, persist bool) (*Snapshot, error) {
	name := strings.TrimSpace(layer.Name)
	if name == "" {
		return nil, fmt.Errorf("layer name must not be empty")
	}

	snap, _, err := v.mutateDynamicLayer(name, persist, func(_ Layer, _ Config) (Layer, bool, error) {
		next := CloneLayer(layer)
		next.Name = name
		next.Kind = LayerKindDynamic
		if next.Priority == 0 {
			next.Priority = defaultDynamicPriority
		}
		if next.Version == 0 {
			next.Version = SchemaVersion
		}
		next.UpdatedAt = time.Now().UTC()
		return next, true, nil
	})
	return snap, err
}

// DeleteLayer removes a named dynamic overlay layer and re-merges the remaining
// layers. Returns found=false if absent, or ErrPullSourceImmutable for pull sources.
func (v *Views) DeleteLayer(name string, persist bool) (*Snapshot, bool, error) {
	target := strings.TrimSpace(name)
	if target == "" {
		return nil, false, fmt.Errorf("layer name must not be empty")
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if v.isPullSourceNameLocked(target) {
		return nil, true, fmt.Errorf("%w: %q", ErrPullSourceImmutable, target)
	}
	if _, exists := v.layers[target]; !exists {
		return v.snapshot.Load(), false, nil
	}

	candidate := v.cloneLayersLocked()
	delete(candidate, target)

	snap, err := v.buildMergedSnapshotLocked("delete:"+target, candidate)
	if err != nil {
		return nil, true, err
	}
	if persist {
		if err := v.persistOverlaysLocked(candidate); err != nil {
			return nil, true, fmt.Errorf("persist overlays: %w", err)
		}
	}
	delete(v.sourceStates, target)
	v.layers = candidate
	v.publishLocked(snap)
	return snap, true, nil
}

// ApplyConfig sets the target dynamic layer (defaulting to "webhook") to cfg.
func (v *Views) ApplyConfig(layerName string, cfg Config, persist bool) (*Snapshot, error) {
	name := normalizeDynamicSourceName(layerName)
	snap, _, err := v.mutateDynamicLayer(name, persist, func(cur Layer, _ Config) (Layer, bool, error) {
		prio := cur.Priority
		if prio == 0 {
			prio = defaultDynamicPriority
		}
		return Layer{
			Name:      name,
			Priority:  prio,
			Kind:      LayerKindDynamic,
			UpdatedAt: time.Now().UTC(),
			Version:   cfg.Version,
			Defaults: Defaults{
				TTL:          cfg.Defaults.TTL,
				FallbackView: cfg.Defaults.FallbackView,
				NS:           slices.Clone(cfg.Defaults.NS),
				SOA:          cloneSOAConfig(cfg.Defaults.SOA),
			},
			ACLs:  cloneACLMap(cfg.ACLs),
			Views: cloneViewSpecs(cfg.Views),
		}, true, nil
	})
	return snap, err
}

// ApplyACLs replaces all ACLs owned by the target dynamic layer while preserving
// base/other layers and views.
func (v *Views) ApplyACLs(layerName string, acls map[string][]string, persist bool) (*Snapshot, error) {
	name := normalizeDynamicSourceName(layerName)
	snap, _, err := v.mutateDynamicLayer(name, persist, func(cur Layer, _ Config) (Layer, bool, error) {
		cur.ACLs = cloneACLMap(acls)
		cur.DeleteACLs = nil
		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
	return snap, err
}

// UpsertACL adds or replaces a single named ACL inside the target dynamic layer.
func (v *Views) UpsertACL(layerName, aclName string, prefixes []string, persist bool) (*Snapshot, error) {
	targetLayer := normalizeDynamicSourceName(layerName)
	cleanACL := strings.TrimSpace(aclName)
	if cleanACL == "" {
		return nil, fmt.Errorf("ACL name must not be empty")
	}

	snap, _, err := v.mutateDynamicLayer(targetLayer, persist, func(cur Layer, _ Config) (Layer, bool, error) {
		if cur.ACLs == nil {
			cur.ACLs = make(map[string][]string)
		}
		cur.ACLs[cleanACL] = slices.Clone(prefixes)
		cur.DeleteACLs = removeString(cur.DeleteACLs, cleanACL)
		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
	return snap, err
}

// DeleteACL removes an ACL from the effective configuration via the target dynamic
// layer. Returns found=false if absent, or ErrACLInUse if referenced by any active view.
func (v *Views) DeleteACL(layerName, aclName string, persist bool) (*Snapshot, bool, error) {
	targetLayer := normalizeDynamicSourceName(layerName)
	cleanACL := strings.TrimSpace(aclName)

	return v.mutateDynamicLayer(targetLayer, persist, func(cur Layer, effective Config) (Layer, bool, error) {
		if _, exists := effective.ACLs[cleanACL]; !exists {
			return cur, false, nil
		}
		for _, vw := range effective.Views {
			if slices.Contains(vw.Match.ACLs, cleanACL) {
				return cur, true, fmt.Errorf("%w: referenced by view %q", ErrACLInUse, vw.Name)
			}
		}

		delete(cur.ACLs, cleanACL)
		if v.existsACLInOtherLayersLocked(targetLayer, cleanACL) && !slices.Contains(cur.DeleteACLs, cleanACL) {
			cur.DeleteACLs = append(cur.DeleteACLs, cleanACL)
		}
		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
}

// ApplyViews replaces all views owned by the target dynamic layer.
func (v *Views) ApplyViews(layerName string, views []ViewSpec, persist bool) (*Snapshot, error) {
	targetLayer := normalizeDynamicSourceName(layerName)
	snap, _, err := v.mutateDynamicLayer(targetLayer, persist, func(cur Layer, _ Config) (Layer, bool, error) {
		cur.Views = cloneViewSpecs(views)
		cur.DeleteViews = nil
		cur.DeleteRecords = nil
		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
	return snap, err
}

// UpsertView creates or replaces a single ViewSpec inside the target dynamic layer.
func (v *Views) UpsertView(layerName string, view ViewSpec, persist bool) (*Snapshot, error) {
	targetLayer := normalizeDynamicSourceName(layerName)
	vName := strings.TrimSpace(view.Name)
	if vName == "" {
		return nil, fmt.Errorf("view name must not be empty")
	}
	view.Name = vName

	snap, _, err := v.mutateDynamicLayer(targetLayer, persist, func(cur Layer, _ Config) (Layer, bool, error) {
		replaced := false
		for i := range cur.Views {
			if cur.Views[i].Name == vName {
				cur.Views[i] = cloneViewSpec(view)
				replaced = true
				break
			}
		}
		if !replaced {
			cur.Views = append(cur.Views, cloneViewSpec(view))
		}
		cur.DeleteViews = removeString(cur.DeleteViews, vName)
		delete(cur.DeleteRecords, vName)
		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
	return snap, err
}

// DeleteView removes a view from the effective configuration via the target dynamic layer.
func (v *Views) DeleteView(layerName, viewName string, persist bool) (*Snapshot, bool, error) {
	targetLayer := normalizeDynamicSourceName(layerName)
	vName := strings.TrimSpace(viewName)

	return v.mutateDynamicLayer(targetLayer, persist, func(cur Layer, effective Config) (Layer, bool, error) {
		exists := false
		for _, vw := range effective.Views {
			if vw.Name == vName {
				exists = true
				break
			}
		}
		if !exists {
			return cur, false, nil
		}

		kept := make([]ViewSpec, 0, len(cur.Views))
		for _, vw := range cur.Views {
			if vw.Name == vName {
				continue
			}
			kept = append(kept, vw)
		}
		cur.Views = kept
		delete(cur.DeleteRecords, vName)

		if v.existsViewInOtherLayersLocked(targetLayer, vName) && !slices.Contains(cur.DeleteViews, vName) {
			cur.DeleteViews = append(cur.DeleteViews, vName)
		}
		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
}

// PatchViewRecords applies surgical RRset upsert and delete operations to an
// existing view via the target dynamic layer, inheriting the view's matchers
// from base/lower layers when not overridden.
func (v *Views) PatchViewRecords(layerName, viewName string, patch RecordPatch, persist bool) (*Snapshot, bool, error) {
	targetLayer := normalizeDynamicSourceName(layerName)
	vName := strings.TrimSpace(viewName)

	return v.mutateDynamicLayer(targetLayer, persist, func(cur Layer, effective Config) (Layer, bool, error) {
		viewExists := false
		for _, vw := range effective.Views {
			if vw.Name == vName {
				viewExists = true
				break
			}
		}
		if !viewExists {
			return cur, false, nil
		}

		defaultTTL := effective.Defaults.TTL
		if defaultTTL == 0 {
			defaultTTL = DefaultRecordTTL
		}

		upsertKeys := make(map[recordKey]struct{}, len(patch.Upsert))
		for i, spec := range patch.Upsert {
			_, fqdn, rrtype, _, err := buildRRset(spec, defaultTTL)
			if err != nil {
				return cur, true, fmt.Errorf("upsert[%d]: %w", i, err)
			}
			key := recordKey{name: fqdn, qtype: rrtype}
			if _, dup := upsertKeys[key]; dup {
				return cur, true, fmt.Errorf("upsert[%d]: duplicate %s RRset for %q in patch", i, dnsTypeName(rrtype), fqdn)
			}
			upsertKeys[key] = struct{}{}
		}

		for i, d := range patch.Delete {
			if _, err := normalizeFQDN(d.Name); err != nil {
				return cur, true, fmt.Errorf("delete[%d]: %w", i, err)
			}
			if strings.TrimSpace(d.Type) != "" {
				if _, err := parseRRType(d.Type); err != nil {
					return cur, true, fmt.Errorf("delete[%d]: %w", i, err)
				}
			}
		}

		idx := -1
		for i := range cur.Views {
			if cur.Views[i].Name == vName {
				idx = i
				break
			}
		}
		if idx < 0 {
			idx = len(cur.Views)
			cur.Views = append(cur.Views, ViewSpec{Name: vName})
		}

		filtered, err := filterDeletedRecords(cur.Views[idx].Records, patch.Delete)
		if err != nil {
			return cur, true, err
		}

		if len(patch.Upsert) > 0 {
			filtered, err = mergeRecordSpecs(filtered, patch.Upsert)
			if err != nil {
				return cur, true, err
			}
		}
		cur.Views[idx].Records = filtered

		var tombstones []RecordDeleteSpec
		if cur.DeleteRecords != nil {
			for _, td := range cur.DeleteRecords[vName] {
				if tombstoneOverriddenByUpsert(td, upsertKeys) {
					continue
				}
				tombstones = append(tombstones, td)
			}
		}
		if len(patch.Delete) > 0 && v.existsViewInOtherLayersLocked(targetLayer, vName) {
			tombstones = append(tombstones, patch.Delete...)
		}
		if len(tombstones) > 0 {
			if cur.DeleteRecords == nil {
				cur.DeleteRecords = make(map[string][]RecordDeleteSpec)
			}
			cur.DeleteRecords[vName] = tombstones
		} else if cur.DeleteRecords != nil {
			delete(cur.DeleteRecords, vName)
		}

		cur.UpdatedAt = time.Now().UTC()
		return cur, true, nil
	})
}

func (v *Views) mutateDynamicLayer(
	layerName string,
	persist bool,
	mutate func(cur Layer, effective Config) (Layer, bool, error),
) (*Snapshot, bool, error) {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if v.isPullSourceNameLocked(layerName) {
		return nil, true, fmt.Errorf("%w: %q", ErrPullSourceImmutable, layerName)
	}

	effective := v.snapshot.Load().CloneConfig()
	cur, ok := v.layers[layerName]
	if ok {
		cur = CloneLayer(cur)
	} else {
		cur = Layer{
			Name:     layerName,
			Priority: defaultDynamicPriority,
			Kind:     LayerKindDynamic,
			Version:  SchemaVersion,
		}
	}

	nextLayer, found, err := mutate(cur, effective)
	if err != nil {
		return nil, found, err
	}
	if !found {
		return v.snapshot.Load(), false, nil
	}

	candidate := v.cloneLayersLocked()
	candidate[layerName] = nextLayer

	snap, err := v.buildMergedSnapshotLocked(layerName, candidate)
	if err != nil {
		sourceErrors.WithLabelValues(layerName).Inc()
		return nil, true, err
	}
	if persist {
		if err := v.persistOverlaysLocked(candidate); err != nil {
			return nil, true, fmt.Errorf("persist overlays: %w", err)
		}
	}

	if v.sourceStates == nil {
		v.sourceStates = make(map[string]sourceState)
	}
	v.sourceStates[layerName] = sourceState{
		digest:      layerDigest(nextLayer),
		lastSuccess: time.Now().UTC(),
		healthy:     true,
	}

	v.layers = candidate
	v.publishLocked(snap)
	return snap, true, nil
}

func (v *Views) buildMergedSnapshotLocked(source string, layers map[string]Layer) (*Snapshot, error) {
	list := make([]Layer, 0, len(layers))
	for _, l := range layers {
		list = append(list, l)
	}
	return v.compileLayersLocked(source, list, v.effectiveScopesLocked())
}

func (v *Views) effectiveScopesLocked() map[string]SourceScope {
	scopes := make(map[string]SourceScope, len(v.SourcePolicies)+len(v.ExtraSources)+len(v.customSources))
	for name, sc := range v.SourcePolicies {
		scopes[name] = sc
	}
	for _, ext := range v.ExtraSources {
		if !ext.Scope.IsZero() {
			scopes[ext.Name] = ext.Scope
		}
	}
	for _, cs := range v.customSources {
		if !cs.scope.IsZero() {
			scopes[strings.TrimSpace(cs.source.Name())] = cs.scope
		}
	}
	return scopes
}

func (v *Views) isPullSourceNameLocked(name string) bool {
	if name == BaseSourceName {
		return true
	}
	for _, ext := range v.ExtraSources {
		if ext.Name == name {
			return true
		}
	}
	for _, cs := range v.customSources {
		if strings.TrimSpace(cs.source.Name()) == name {
			return true
		}
	}
	return false
}

func (v *Views) cloneLayersLocked() map[string]Layer {
	out := make(map[string]Layer, len(v.layers))
	for k, l := range v.layers {
		out[k] = CloneLayer(l)
	}
	return out
}

func (v *Views) existsACLInOtherLayersLocked(excludeLayer, aclName string) bool {
	for name, l := range v.layers {
		if name == excludeLayer {
			continue
		}
		if _, ok := l.ACLs[aclName]; ok {
			return true
		}
	}
	return false
}

func (v *Views) existsViewInOtherLayersLocked(excludeLayer, viewName string) bool {
	for name, l := range v.layers {
		if name == excludeLayer {
			continue
		}
		for _, vw := range l.Views {
			if vw.Name == viewName {
				return true
			}
		}
	}
	return false
}

func tombstoneOverriddenByUpsert(td RecordDeleteSpec, upsertKeys map[recordKey]struct{}) bool {
	fqdn, err := normalizeFQDN(td.Name)
	if err != nil {
		return false
	}
	if strings.TrimSpace(td.Type) == "" {
		for k := range upsertKeys {
			if k.name == fqdn {
				return true
			}
		}
		return false
	}
	rrtype, err := parseRRType(td.Type)
	if err != nil {
		return false
	}
	_, ok := upsertKeys[recordKey{name: fqdn, qtype: rrtype}]
	return ok
}

func normalizeDynamicSourceName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return WebhookSourceName
	}
	return s
}

func cloneACLMap(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = slices.Clone(v)
	}
	return out
}

func cloneViewSpecs(in []ViewSpec) []ViewSpec {
	if in == nil {
		return nil
	}
	out := make([]ViewSpec, len(in))
	for i, vw := range in {
		out[i] = cloneViewSpec(vw)
	}
	return out
}

func removeString(slice []string, target string) []string {
	if len(slice) == 0 {
		return slice
	}
	out := make([]string, 0, len(slice))
	for _, s := range slice {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func dnsTypeName(rrtype uint16) string {
	switch rrtype {
	case 1:
		return TypeA
	case 2:
		return TypeNS
	case 5:
		return TypeCNAME
	case 16:
		return TypeTXT
	case 28:
		return TypeAAAA
	default:
		return fmt.Sprintf("TYPE%d", rrtype)
	}
}

func (v *Views) nextVersionLocked() uint64 {
	if cur := v.snapshot.Load(); cur != nil {
		return cur.Version + 1
	}
	return 1
}

func (v *Views) publishLocked(snap *Snapshot) {
	v.snapshot.Store(snap)
	v.ready.Store(true)
	observeSnapshot(snap, v.layers, v.sourceStates)
}

func (v *Views) loadDocumentWithMeta(
	ctx context.Context,
	sourceName, location, schema, prevETag, prevDigest string,
	out any,
) (string, string, bool, error) {
	switch schema {
	case SchemaYAML, SchemaJSON:
		data, err := os.ReadFile(location)
		if err != nil {
			return "", "", false, err
		}
		digest := sha256Digest(data)
		if prevDigest != "" && digest == prevDigest {
			return "", digest, true, nil
		}
		if err := decodePayload(data, schema, out); err != nil {
			return "", "", false, err
		}
		return "", digest, false, nil

	case SchemaHTTP:
		return v.fetchHTTPWithMeta(ctx, sourceName, location, prevETag, prevDigest, out)

	default:
		return "", "", false, fmt.Errorf("unsupported schema %q", schema)
	}
}

func (v *Views) fetchHTTPWithMeta(
	ctx context.Context,
	sourceName, endpoint, prevETag, prevDigest string,
	out any,
) (string, string, bool, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", "", false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("Accept", "application/yaml, application/json;q=0.9")

	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}

	v.writeMu.Lock()
	authCfg, hasAuth := v.PullAuth[sourceName]
	v.writeMu.Unlock()
	if hasAuth && authCfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+authCfg.BearerToken)
	}

	client, err := v.getSourceHTTPClient(sourceName)
	if err != nil {
		return "", "", false, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return prevETag, prevDigest, true, nil
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", "", false, fmt.Errorf("unexpected HTTP status %d from %s", resp.StatusCode, endpoint)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxConfigBytes))
	if err != nil {
		return "", "", false, err
	}

	etag := resp.Header.Get("ETag")
	digest := sha256Digest(body)
	if prevDigest != "" && digest == prevDigest {
		return etag, digest, true, nil
	}

	respSchema, err := detectMediaSchema(resp.Header.Get("Content-Type"))
	if err != nil {
		// Fall back to YAML 1.2 (which parses both YAML and JSON) for servers returning text/plain or untyped payloads.
		respSchema = SchemaYAML
	}
	if err := decodePayload(body, respSchema, out); err != nil {
		return "", "", false, err
	}
	return etag, digest, false, nil
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func layerDigest(l Layer) string {
	cp := CloneLayer(l)
	cp.UpdatedAt = time.Time{}
	b, err := json.Marshal(cp)
	if err != nil {
		return ""
	}
	return sha256Digest(b)
}

func firstError(errs map[string]error) error {
	if len(errs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(errs))
	for k := range errs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return errs[keys[0]]
}

// persistOverlaysLocked atomically persists all dynamic overlay layers to
// WebhookPersistPath without touching base pull config files.
func (v *Views) persistOverlaysLocked(layers map[string]Layer) error {
	if !v.WebhookPersist {
		return nil
	}
	if v.WebhookPersistPath == "" {
		return fmt.Errorf("webhook_persist requires an explicit file path")
	}

	var dyn []Layer
	for _, l := range layers {
		if l.Kind == LayerKindDynamic {
			dyn = append(dyn, l)
		}
	}
	store := OverlayStore{
		Version: SchemaVersion,
		Layers:  sortLayers(dyn),
	}

	schema, err := detectSchema(v.WebhookPersistPath)
	if err != nil || schema == SchemaHTTP {
		schema = SchemaYAML
	}
	return writeFileAtomic(v.WebhookPersistPath, store, schema)
}

func writeFileAtomic(path string, payload any, schema string) error {
	data, err := encodePayload(payload, schema)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".views-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func detectSchema(src string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(src))
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return SchemaHTTP, nil
	case strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"):
		return SchemaYAML, nil
	case strings.HasSuffix(lower, ".json"):
		return SchemaJSON, nil
	default:
		return "", fmt.Errorf("unsupported source schema %q (expected .yaml, .yml, .json, http://, or https://)", src)
	}
}
