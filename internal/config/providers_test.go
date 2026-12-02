package config

import (
	"strings"
	"testing"
)

func TestProvidersSchemaAdmissionAndEffectiveJSON(t *testing.T) {
	rawProviders := map[string]any{
		"runtime_provider": map[string]any{
			"executable":      "/usr/local/bin/figantheon",
			"args":            []any{"--strict"},
			"timeout_seconds": 45,
			"enabled":         true,
			"env":             map[string]any{"FIG_MODE": "test"},
		},
		"session_host": map[string]any{
			"executable": "figantuary",
		},
	}

	for _, schema := range []int{SchemaVersion5, SchemaVersion7, StartupVerificationSchemaVersion, SchemaVersion12} {
		cfg, err := Parse(map[string]any{
			"schema_version": schema,
			"skills_root":    "./skills",
			"projects":       map[string]any{},
			"providers":      rawProviders,
		}, "fixture.json")
		if err != nil {
			t.Fatalf("schema %d failed: %v", schema, err)
		}
		if len(cfg.Providers) != 2 {
			t.Fatalf("schema %d providers count=%d want 2", schema, len(cfg.Providers))
		}
		rp := cfg.Providers[ProviderRoleRuntimeProvider]
		if rp.Executable != "/usr/local/bin/figantheon" || !rp.IsEnabled() || rp.EffectiveTimeoutSeconds() != 45 || rp.Env["FIG_MODE"] != "test" {
			t.Fatalf("unexpected runtime_provider: %+v", rp)
		}
		sh := cfg.Providers[ProviderRoleSessionHost]
		if !sh.IsEnabled() || sh.EffectiveTimeoutSeconds() != DefaultProviderTimeoutSeconds {
			t.Fatalf("unexpected session_host defaults: %+v", sh)
		}
		if _, ok := cfg.EffectiveJSON()["providers"]; !ok {
			t.Fatalf("schema %d EffectiveJSON missing providers", schema)
		}
	}

	// Negative: schema_version 1 rejects providers
	if _, err := Parse(map[string]any{
		"schema_version": 1,
		"skills_root":    "./skills",
		"projects":       map[string]any{},
		"providers":      rawProviders,
	}, "fixture.json"); err == nil {
		t.Fatal("expected schema_version 1 to reject providers")
	}

	// Negative: unknown provider role rejected
	if _, err := Parse(map[string]any{
		"schema_version": SchemaVersion12,
		"skills_root":    "./skills",
		"projects":       map[string]any{},
		"providers": map[string]any{
			"unknown_role": map[string]any{"executable": "foo"},
		},
	}, "fixture.json"); err == nil || !strings.Contains(err.Error(), "unknown_provider_role") {
		t.Fatalf("expected unknown_provider_role error, got %v", err)
	}

	// Negative: parent traversal & shell metacharacters rejected
	for _, badExe := range []string{"../evil", "/opt/../bin/evil", "foo; rm -rf /", "foo | bar", "", "  spaces  "} {
		if _, err := Parse(map[string]any{
			"schema_version": SchemaVersion12,
			"skills_root":    "./skills",
			"projects":       map[string]any{},
			"providers": map[string]any{
				"runtime_provider": map[string]any{"executable": badExe},
			},
		}, "fixture.json"); err == nil || !strings.Contains(err.Error(), "invalid_provider_executable") {
			t.Fatalf("expected invalid_provider_executable for %q, got %v", badExe, err)
		}
	}

	// Negative: timeout bounds & unknown field rejected
	if _, err := Parse(map[string]any{
		"schema_version": SchemaVersion12,
		"skills_root":    "./skills",
		"projects":       map[string]any{},
		"providers": map[string]any{
			"runtime_provider": map[string]any{"executable": "haligward-pantheon", "timeout_seconds": 999},
		},
	}, "fixture.json"); err == nil {
		t.Fatal("expected out-of-range timeout_seconds to be rejected")
	}
	if _, err := Parse(map[string]any{
		"schema_version": SchemaVersion12,
		"skills_root":    "./skills",
		"projects":       map[string]any{},
		"providers": map[string]any{
			"runtime_provider": map[string]any{"executable": "haligward-pantheon", "extra_knob": true},
		},
	}, "fixture.json"); err == nil {
		t.Fatal("expected unknown field under provider entry to be rejected")
	}
}
