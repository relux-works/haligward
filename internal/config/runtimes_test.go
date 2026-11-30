package config

import (
	"strings"
	"testing"
)

func runtimeConfig(schema int, runtimes any) map[string]any {
	data := map[string]any{"schema_version": schema, "skills_root": "skills", "projects": map[string]any{}}
	if runtimes != nil {
		data["runtimes"] = runtimes
	}
	return data
}

func TestRuntimeSchemaAdmissionAndEffectiveJSON(t *testing.T) {
	for _, schema := range []int{SchemaVersion, SchemaVersion2, SchemaVersion3} {
		if _, err := Parse(runtimeConfig(schema, map[string]any{}), "config"); err == nil || !strings.Contains(err.Error(), "requires manager-config schema_version 5") {
			t.Fatalf("schema %d accepted runtimes: %v", schema, err)
		}
	}
	for _, schema := range []int{SchemaVersion5, SchemaVersion7, StartupVerificationSchemaVersion} {
		cfg, err := Parse(runtimeConfig(schema, map[string]any{"codex_cli": map[string]any{"enabled": true}}), "config")
		if err != nil {
			t.Fatalf("schema %d: %v", schema, err)
		}
		if _, ok := cfg.EffectiveJSON()["runtimes"]; !ok {
			t.Fatalf("schema %d omitted runtimes", schema)
		}
	}
	for _, schema := range []int{SchemaVersion, SchemaVersion2, SchemaVersion3, SchemaVersion5} {
		cfg, err := Parse(runtimeConfig(schema, nil), "config")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.EffectiveJSON()["runtimes"]; ok {
			t.Fatalf("empty/schema %d emitted runtimes", schema)
		}
	}
}

func TestParseRuntimesRejectsInvalidEntries(t *testing.T) {
	cases := []any{
		nil,
		[]any{},
		"x",
		map[string]any{"claude": map[string]any{}},
		map[string]any{"unknown": map[string]any{}},
		map[string]any{"codex_cli": nil},
		map[string]any{"codex_cli": map[string]any{"extra": true}},
		map[string]any{"codex_cli": map[string]any{"enabled": "true"}},
		map[string]any{"codex_cli": map[string]any{"binary": "  "}},
		map[string]any{"codex_cli": map[string]any{"binary": "a\x00b"}},
		map[string]any{"codex_cli": map[string]any{"adapter": ""}},
		map[string]any{"codex_cli": map[string]any{"notes": "bad\x07bell"}},
		map[string]any{"codex_cli": map[string]any{"notes": strings.Repeat("a", 1025)}},
		map[string]any{"codex_cli": map[string]any{"credential_store": "auto"}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": "not-an-array"}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{}}}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{"id": "m", "extra": 1}}}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{"id": "m", "tiers": []any{"unknown"}}}}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{"id": "m", "tiers": []any{"lead", "lead"}}}}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{"id": "m", "reasoning": []any{"high", "high"}}}}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{"id": "m", "notes": "bad\x00nul"}}}},
		map[string]any{"codex_cli": map[string]any{"allowed_models": []any{map[string]any{"id": "m"}, map[string]any{"id": "m"}}}},
	}
	for i, raw := range cases {
		if _, err := parseRuntimes(raw); err == nil {
			t.Errorf("case %d accepted: %#v", i, raw)
		}
	}
}

func TestParseRuntimesNormalizesEmptyListsAndClaudeAuthEquivalence(t *testing.T) {
	parsed, err := parseRuntimes(map[string]any{
		"codex_cli": map[string]any{
			"enabled": true,
			"allowed_models": []any{
				map[string]any{"id": "model-a", "tiers": []any{}, "reasoning": []any{}},
			},
		},
	})
	if err != nil {
		t.Fatalf("parseRuntimes: %v", err)
	}
	model := parsed["codex_cli"].AllowedModels[0]
	if model.Tiers != nil || model.Reasoning != nil {
		t.Fatalf("empty arrays should normalize to nil: %#v", model)
	}
	before := runtimeConfig(SchemaVersion5, nil)
	after := runtimeConfig(SchemaVersion5, map[string]any{})
	if !claudeAuthEquivalent("config", before, after) {
		t.Fatal("claudeAuthEquivalent treated omitted vs empty runtimes differently")
	}
}

func TestParseRuntimeModelSpec(t *testing.T) {
	for _, spec := range []string{"gemini-4-neon-xhigh:lead,flagship:xhigh", "claude-sonnet-5-5:mid", "gpt-6-luna", "gpt-6-luna::medium,high"} {
		if _, err := ParseRuntimeModelSpec(spec); err != nil {
			t.Errorf("%q: %v", spec, err)
		}
	}
	for _, spec := range []string{"", ":lead", "m:", "m::", "m:lead:", "m:unknown", "m:lead,lead", "m::high,high", "m:lead:high:low", "m id:lead"} {
		if _, err := ParseRuntimeModelSpec(spec); err == nil {
			t.Errorf("accepted %q", spec)
		}
	}
}

func TestSystemConfigRejectsRuntimeRegistry(t *testing.T) {
	_, _, err := applySystem(map[string]any{"schema_version": 2, "runtimes": map[string]any{}}, map[string]any{}, "system", nil)
	if err == nil || !strings.Contains(err.Error(), "runtimes") {
		t.Fatalf("system runtimes error = %v", err)
	}
	if LockableKeys["runtimes"] {
		t.Fatal("runtimes became lockable")
	}
	if !managerKeys["runtimes"] {
		t.Fatal("runtimes is not a manager key")
	}
}
