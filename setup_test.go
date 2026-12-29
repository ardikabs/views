package views

import (
	"testing"
	"time"

	"github.com/coredns/caddy"
)

func TestParse_ValidConfigurations(t *testing.T) {
	t.Setenv("TEST_VIEWS_SECRET", "s3cr3t")

	tests := []struct {
		name  string
		input string
		check func(t *testing.T, v *Views)
	}{
		{
			name: "split acls and views yaml with reload and fallthrough",
			input: `views {
				acls acls.yaml
				views views-list.yaml
				reload 15s
				fallthrough
			}`,
			check: func(t *testing.T, v *Views) {
				if v.ACLsSource != "acls.yaml" || v.ACLsSchema != SchemaYAML {
					t.Fatalf("unexpected acls source: %q (%q)", v.ACLsSource, v.ACLsSchema)
				}
				if v.ViewsSource != "views-list.yaml" || v.ViewsSchema != SchemaYAML {
					t.Fatalf("unexpected views source: %q (%q)", v.ViewsSource, v.ViewsSchema)
				}
				if v.ReloadInterval != 15*time.Second {
					t.Fatalf("reload = %s, want 15s", v.ReloadInterval)
				}
				if !v.Fall.Through("example.internal.") {
					t.Fatalf("expected fallthrough enabled")
				}
			},
		},
		{
			name: "standalone views file without separate acls file",
			input: `views {
				views views-list.yaml
			}`,
			check: func(t *testing.T, v *Views) {
				if v.ACLsSource != "" || v.ViewsSource != "views-list.yaml" {
					t.Fatalf("unexpected sources: acls=%q views=%q", v.ACLsSource, v.ViewsSource)
				}
			},
		},
		{
			name: "unified yaml config with scoped pull sources, source_policy, webhook secret, and persist",
			input: `views example.internal {
				config config.example.yaml
				source netops https://netops.internal/acls.yaml acls
				source catalog catalog.yaml records view:dc1 zone:svc.example.internal
				source_policy deploy-bot records view:dc1 zone:svc.example.internal
				source_policy * acls
				reload 0s
				timeout 5s
				webhook 127.0.0.1:8053
				webhook_secret env:TEST_VIEWS_SECRET
				webhook_persist overlays.yaml
				fallthrough example.internal
			}`,
			check: func(t *testing.T, v *Views) {
				if v.ConfigSource != "config.example.yaml" || v.ConfigSchema != SchemaYAML {
					t.Fatalf("unexpected config source: %q (%q)", v.ConfigSource, v.ConfigSchema)
				}
				if len(v.ExtraSources) != 2 || !v.ExtraSources[0].Scope.AllowACLs || v.ExtraSources[0].Scope.AllowRecords {
					t.Fatalf("unexpected netops source scope: %+v", v.ExtraSources)
				}
				if !v.ExtraSources[1].Scope.AllowRecords || v.ExtraSources[1].Scope.AllowMatch {
					t.Fatalf("unexpected catalog source scope: %+v", v.ExtraSources[1].Scope)
				}
				if _, ok := v.SourcePolicies["deploy-bot"]; !ok {
					t.Fatalf("missing deploy-bot source_policy")
				}
				if _, ok := v.SourcePolicies["*"]; !ok {
					t.Fatalf("missing wildcard source_policy")
				}
				if v.ReloadInterval != 0 {
					t.Fatalf("reload = %s, want 0s", v.ReloadInterval)
				}
				if v.HTTPTimeout != 5*time.Second {
					t.Fatalf("timeout = %s, want 5s", v.HTTPTimeout)
				}
				if v.WebhookAddr != "127.0.0.1:8053" || v.WebhookSecret != "s3cr3t" || !v.WebhookPersist || v.WebhookPersistPath != "overlays.yaml" {
					t.Fatalf("unexpected webhook config: addr=%q secret=%q persist=%v path=%q", v.WebhookAddr, v.WebhookSecret, v.WebhookPersist, v.WebhookPersistPath)
				}
			},
		},
		{
			name: "webhook-only mode with explicit persist file",
			input: `views {
				webhook :8053
				webhook_persist /tmp/views.yaml
			}`,
			check: func(t *testing.T, v *Views) {
				if v.hasPullSource() {
					t.Fatalf("expected no pull source in webhook-only mode")
				}
				if v.WebhookPersistPath != "/tmp/views.yaml" {
					t.Fatalf("persist path = %q, want /tmp/views.yaml", v.WebhookPersistPath)
				}
			},
		},
		{
			name: "HTTP pull sources with source_auth, source_tls, and readonly webhook",
			input: `views {
				config https://config.example.internal/views.yaml
				source netops https://netops.example.internal/acls.yaml acls
				source_auth base bearer env:TEST_VIEWS_SECRET
				source_auth netops bearer literal-token
				source_tls netops /etc/ssl/ca.pem /etc/ssl/client.crt /etc/ssl/client.key
				webhook :8053 readonly
			}`,
			check: func(t *testing.T, v *Views) {
				if !v.WebhookReadOnly {
					t.Fatalf("expected WebhookReadOnly == true")
				}
				if v.PullAuth[BaseSourceName].BearerToken != "s3cr3t" || v.PullAuth["netops"].BearerToken != "literal-token" {
					t.Fatalf("unexpected PullAuth: %+v", v.PullAuth)
				}
				if tlsCfg := v.PullTLS["netops"]; tlsCfg.CAFile != "/etc/ssl/ca.pem" || tlsCfg.CertFile != "/etc/ssl/client.crt" {
					t.Fatalf("unexpected PullTLS: %+v", tlsCfg)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := caddy.NewTestController("dns", tc.input)
			v, err := parse(c)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			tc.check(t, v)
		})
	}
}

func TestParse_InvalidConfigurations(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"empty block", `views {}`},
		{"missing config argument", `views { config }`},
		{"missing acls argument", `views { acls }`},
		{"missing views argument", `views { views }`},
		{"missing reload argument", `views { reload }`},
		{"invalid reload duration", `views { config a.yaml; reload nope }`},
		{"negative reload duration", `views { config a.yaml; reload -5s }`},
		{"zero timeout duration", `views { config a.yaml; timeout 0s }`},
		{"config combined with acls", `views { config a.yaml; acls b.yaml }`},
		{"config combined with views", `views { config a.yaml; views b.yaml }`},
		{"acls without views", `views { acls a.yaml }`},
		{"unsupported schema", `views { config views.toml }`},
		{"webhook_secret without webhook", `views { config a.yaml; webhook_secret abc }`},
		{"webhook_persist without path", `views { config a.yaml; webhook :8053; webhook_persist }`},
		{"webhook_persist without webhook", `views { config a.yaml; webhook_persist overlays.yaml }`},
		{"webhook_persist with http url", `views { webhook :8053; webhook_persist https://x/overlays.yaml }`},
		{"webhook_persist with readonly webhook", `views { config a.yaml; webhook :8053 readonly; webhook_persist overlays.yaml }`},
		{"unknown webhook option", `views { config a.yaml; webhook :8053 bogus }`},
		{"source_auth unknown source", `views { config a.yaml; source_auth missing bearer tok }`},
		{"source_auth unsupported scheme", `views { config a.yaml; source_auth base basic tok }`},
		{"source_tls unknown source", `views { config a.yaml; source_tls missing /ca.pem }`},
		{"source_tls bad arg count", `views { config a.yaml; source_tls base /ca.pem /cert.pem }`},
		{"reserved source name base", `views { source base a.yaml }`},
		{"reserved source name webhook", `views { source webhook a.yaml }`},
		{"duplicate source name", `views { source netops a.yaml; source netops b.yaml }`},
		{"missing source location", `views { source netops }`},
		{"invalid source scope token", `views { source netops a.yaml bogus }`},
		{"source_policy missing scopes", `views { webhook :8053; source_policy deploy-bot }`},
		{"source_policy reserved base", `views { webhook :8053; source_policy base acls }`},
		{"source_policy conflicts with pull source", `views { source netops a.yaml acls; source_policy netops acls }`},
		{"duplicate source_policy", `views { webhook :8053; source_policy bot acls; source_policy bot records }`},
		{"unset env webhook_secret", `views { webhook :8053; webhook_secret env:UNSET_VIEWS_VAR_12345 }`},
		{"unknown property", `views { config a.yaml; bogus 123 }`},
		{"duplicate views block", "views { webhook :8053 }\nviews { webhook :8054 }"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := caddy.NewTestController("dns", tc.input)
			if _, err := parse(c); err == nil {
				t.Fatalf("expected parse error for %s, got nil", tc.name)
			}
		})
	}
}
