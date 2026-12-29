package views

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/plugin/pkg/upstream"
)

var log = clog.NewWithPlugin(pluginName)

func init() { plugin.Register(pluginName, setup) }

func setup(c *caddy.Controller) error {
	v, err := parse(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}

	serverCfg := dnsserver.GetConfig(c)
	ctx, cancel := context.WithCancel(context.Background())
	reloadDone := make(chan struct{})

	c.OnStartup(func() error {
		// Warn loudly if CoreDNS's cache plugin is configured in the same server block:
		// cache does not key by client IP and will leak split-horizon answers across views.
		if serverCfg != nil && serverCfg.Handler("cache") != nil {
			log.Warning("CoreDNS 'cache' plugin detected in the same server block as 'views'; cache is not view-aware and can leak answers across client views. Run 'views' in an authoritative server block without 'cache'.")
		}

		pullFailed := false
		if v.hasPullSource() {
			if _, err := v.Reload(ctx); err != nil {
				pullFailed = true
				log.Errorf("initial config load failed (will retry on reload): %v", err)
			}
		}

		if err := v.LoadPersistedOverlays(); err != nil {
			log.Errorf("load persisted overlays failed: %v", err)
			if pullFailed {
				// Retry once initial pull source recovers (e.g. overlays reference base ACLs/views).
				v.writeMu.Lock()
				v.persistedPending = true
				v.writeMu.Unlock()
			}
		}

		if !v.hasPullSource() && v.Snapshot() == nil {
			v.writeMu.Lock()
			emptySnap, _ := BuildSnapshot(0, WebhookSourceName, Config{Version: SchemaVersion})
			v.publishLocked(emptySnap)
			v.writeMu.Unlock()
		}

		if v.WebhookAddr != "" {
			if err := v.startWebhook(); err != nil {
				cancel()
				close(reloadDone)
				return err
			}
		}

		if v.hasPullSource() && v.ReloadInterval > 0 {
			go v.reloadLoop(ctx, reloadDone)
		} else {
			close(reloadDone)
		}

		return nil
	})

	c.OnShutdown(func() error {
		cancel()
		<-reloadDone

		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		return v.stopWebhook(shutdownCtx)
	})

	serverCfg.AddPlugin(func(next plugin.Handler) plugin.Handler {
		v.Next = next
		return v
	})

	return nil
}

func (v *Views) reloadLoop(ctx context.Context, done chan struct{}) {
	defer close(done)

	timer := time.NewTimer(jitteredInterval(v.ReloadInterval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			v.safeReload(ctx)
			timer.Reset(jitteredInterval(v.ReloadInterval))
		}
	}
}

func (v *Views) safeReload(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Errorf("recovered panic during periodic reload: %v", rec)
		}
	}()
	if _, err := v.Reload(ctx); err != nil {
		log.Errorf("periodic reload failed (keeping previous snapshot): %v", err)
	}
}

// jitteredInterval adds +/-10% jitter to avoid synchronized control-plane storms
// across multi-replica CoreDNS fleets.
func jitteredInterval(base time.Duration) time.Duration {
	if base <= 0 {
		return time.Second
	}
	spread := base / 10
	if spread <= 0 {
		return base
	}
	offset := time.Duration(rand.Int64N(int64(2*spread)+1)) - spread
	return base + offset
}

func parse(c *caddy.Controller) (*Views, error) {
	v := &Views{
		ReloadInterval: defaultReloadInterval,
		HTTPTimeout:    defaultHTTPTimeout,
		Upstream:       upstream.New(),
		SourcePolicies: make(map[string]SourceScope),
		PullAuth:       make(map[string]SourceAuthConfig),
		PullTLS:        make(map[string]SourceTLSConfig),
		layers:         make(map[string]Layer),
		sourceStates:   make(map[string]sourceState),
	}

	seen := false
	seenSources := make(map[string]struct{})
	seenPolicies := make(map[string]struct{})

	for c.Next() {
		if seen {
			return nil, plugin.ErrOnce
		}
		seen = true

		v.Zones = plugin.OriginsFromArgsOrServerBlock(c.RemainingArgs(), c.ServerBlockKeys)

		for c.NextBlock() {
			switch c.Val() {
			case "config":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				src := c.Val()
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				schema, err := detectSchema(src)
				if err != nil {
					return nil, err
				}
				v.ConfigSource = src
				v.ConfigSchema = schema

			case "acls":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				src := c.Val()
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				schema, err := detectSchema(src)
				if err != nil {
					return nil, err
				}
				v.ACLsSource = src
				v.ACLsSchema = schema

			case "views":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				src := c.Val()
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				schema, err := detectSchema(src)
				if err != nil {
					return nil, err
				}
				v.ViewsSource = src
				v.ViewsSchema = schema

			case "source":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				srcName := strings.TrimSpace(c.Val())
				if srcName == "" || srcName == "*" || srcName == BaseSourceName || srcName == WebhookSourceName {
					return nil, fmt.Errorf("invalid source name %q (reserved: %q, %q, %q)", srcName, BaseSourceName, WebhookSourceName, "*")
				}
				if _, dup := seenSources[srcName]; dup {
					return nil, fmt.Errorf("duplicate source %q", srcName)
				}
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				loc := c.Val()
				schema, err := detectSchema(loc)
				if err != nil {
					return nil, err
				}
				scope, err := ParseSourceScope(c.RemainingArgs())
				if err != nil {
					return nil, fmt.Errorf("source %q: %w", srcName, err)
				}
				seenSources[srcName] = struct{}{}
				v.ExtraSources = append(v.ExtraSources, ExternalPullSource{
					Name:     srcName,
					Location: loc,
					Schema:   schema,
					Priority: pullSourceBasePriority + len(v.ExtraSources)*pullSourcePriorityStep,
					Scope:    scope,
				})

			case "source_policy":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				polName := strings.TrimSpace(c.Val())
				if polName == "" || polName == BaseSourceName {
					return nil, fmt.Errorf("invalid source_policy name %q", polName)
				}
				if _, dup := seenPolicies[polName]; dup {
					return nil, fmt.Errorf("duplicate source_policy %q", polName)
				}
				tokens := c.RemainingArgs()
				if len(tokens) == 0 {
					return nil, fmt.Errorf("source_policy %q requires at least one scope token", polName)
				}
				scope, err := ParseSourceScope(tokens)
				if err != nil {
					return nil, fmt.Errorf("source_policy %q: %w", polName, err)
				}
				seenPolicies[polName] = struct{}{}
				v.SourcePolicies[polName] = scope

			case "source_auth":
				args := c.RemainingArgs()
				if len(args) != 3 {
					return nil, fmt.Errorf("source_auth syntax: source_auth <source|base> bearer <token|env:VAR>")
				}
				srcName := strings.TrimSpace(args[0])
				if srcName == "" {
					return nil, fmt.Errorf("source_auth source name must not be empty")
				}
				if !strings.EqualFold(args[1], "bearer") {
					return nil, fmt.Errorf("source_auth %q: unsupported auth type %q (supported: bearer)", srcName, args[1])
				}
				token, err := resolveSecret(args[2])
				if err != nil {
					return nil, fmt.Errorf("source_auth %q: %w", srcName, err)
				}
				v.PullAuth[srcName] = SourceAuthConfig{BearerToken: token}

			case "source_tls":
				args := c.RemainingArgs()
				if len(args) != 2 && len(args) != 4 {
					return nil, fmt.Errorf("source_tls syntax: source_tls <source|base> <ca-file> [cert-file key-file]")
				}
				srcName := strings.TrimSpace(args[0])
				if srcName == "" {
					return nil, fmt.Errorf("source_tls source name must not be empty")
				}
				tlsCfg := SourceTLSConfig{CAFile: args[1]}
				if len(args) == 4 {
					tlsCfg.CertFile = args[2]
					tlsCfg.KeyFile = args[3]
				}
				v.PullTLS[srcName] = tlsCfg

			case "reload":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				d, err := time.ParseDuration(c.Val())
				if err != nil {
					return nil, fmt.Errorf("invalid reload duration %q: %w", c.Val(), err)
				}
				if d < 0 {
					return nil, fmt.Errorf("reload duration must be >= 0, got %s", d)
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				v.ReloadInterval = d

			case "timeout":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				d, err := time.ParseDuration(c.Val())
				if err != nil {
					return nil, fmt.Errorf("invalid timeout duration %q: %w", c.Val(), err)
				}
				if d <= 0 {
					return nil, fmt.Errorf("timeout duration must be > 0, got %s", d)
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				v.HTTPTimeout = d

			case "webhook":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				v.WebhookAddr = c.Val()
				if c.NextArg() {
					mode := strings.ToLower(strings.TrimSpace(c.Val()))
					if mode != "readonly" {
						return nil, fmt.Errorf("unknown webhook option %q (supported: readonly)", c.Val())
					}
					v.WebhookReadOnly = true
					if c.NextArg() {
						return nil, c.ArgErr()
					}
				}

			case "webhook_secret":
				if !c.NextArg() {
					return nil, c.ArgErr()
				}
				secret, err := resolveSecret(c.Val())
				if err != nil {
					return nil, err
				}
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				v.WebhookSecret = secret

			case "webhook_persist":
				if !c.NextArg() {
					return nil, fmt.Errorf("'webhook_persist' requires an explicit local file path (e.g. webhook_persist overlays.yaml)")
				}
				path := c.Val()
				if c.NextArg() {
					return nil, c.ArgErr()
				}
				schema, err := detectSchema(path)
				if err != nil || schema == SchemaHTTP {
					return nil, fmt.Errorf("'webhook_persist' path %q must be a local .yaml, .yml, or .json file", path)
				}
				v.WebhookPersist = true
				v.WebhookPersistPath = path

			case "fallthrough":
				v.Fall.SetZonesFromArgs(c.RemainingArgs())

			default:
				return nil, c.Errf("unknown property %q", c.Val())
			}
		}
	}

	if err := validateSetup(v); err != nil {
		return nil, err
	}

	v.httpClient = &http.Client{Timeout: v.HTTPTimeout}
	return v, nil
}

func validateSetup(v *Views) error {
	hasConfig := v.ConfigSource != ""
	hasACLs := v.ACLsSource != ""
	hasViews := v.ViewsSource != ""
	hasExtra := len(v.ExtraSources) > 0

	if hasConfig && (hasACLs || hasViews) {
		return fmt.Errorf("'config' cannot be combined with 'acls' or 'views'")
	}
	if hasACLs && !hasViews {
		return fmt.Errorf("'acls' requires 'views' to be configured")
	}
	if !hasConfig && !hasViews && !hasExtra && v.WebhookAddr == "" {
		return fmt.Errorf("at least one configuration source is required: set 'config', 'views', 'source', or 'webhook'")
	}
	if v.WebhookSecret != "" && v.WebhookAddr == "" {
		return fmt.Errorf("'webhook_secret' requires 'webhook' to be configured")
	}
	if v.WebhookPersist && v.WebhookAddr == "" {
		return fmt.Errorf("'webhook_persist' requires 'webhook' to be configured")
	}
	if v.WebhookPersist && v.WebhookReadOnly {
		return fmt.Errorf("'webhook_persist' cannot be combined with 'webhook ... readonly'")
	}

	knownPull := make(map[string]struct{}, len(v.ExtraSources)+1)
	if hasConfig || hasViews {
		knownPull[BaseSourceName] = struct{}{}
	}
	for _, ext := range v.ExtraSources {
		knownPull[ext.Name] = struct{}{}
		if _, conflict := v.SourcePolicies[ext.Name]; conflict {
			return fmt.Errorf("source_policy %q conflicts with pull source %q (declare scopes directly on the 'source' directive)", ext.Name, ext.Name)
		}
	}
	for name := range v.PullAuth {
		if _, ok := knownPull[name]; !ok {
			return fmt.Errorf("source_auth references unknown pull source %q", name)
		}
	}
	for name := range v.PullTLS {
		if _, ok := knownPull[name]; !ok {
			return fmt.Errorf("source_tls references unknown pull source %q", name)
		}
	}

	return nil
}

func resolveSecret(raw string) (string, error) {
	if strings.HasPrefix(raw, "env:") {
		envName := strings.TrimPrefix(raw, "env:")
		if envName == "" {
			return "", fmt.Errorf("secret env variable name must not be empty")
		}
		val := os.Getenv(envName)
		if val == "" {
			return "", fmt.Errorf("secret environment variable %q is unset or empty", envName)
		}
		return val, nil
	}
	return raw, nil
}
