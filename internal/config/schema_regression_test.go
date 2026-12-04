package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSourceSignerKnobSplit(t *testing.T) {
	for _, source := range []string{"github.com/example-org/repo", "gitlab.example.net/a/b/c"} {
		got, err := SplitEnvKnob("source_signers." + source)
		if err != nil || !reflect.DeepEqual(got, []string{"source_signers", source}) {
			t.Fatalf("got %q %v", got, err)
		}
	}
	for _, knob := range []string{"source_signers.", "unknown.github.com/example-org/repo"} {
		if _, err := SplitEnvKnob(knob); err == nil {
			t.Fatalf("accepted %q", knob)
		}
	}
}

func TestModernSchemaWaiverHashVersion(t *testing.T) {
	for _, schema := range []int{SchemaVersion2, StartupVerificationSchemaVersion, SchemaVersion12} {
		for _, version := range []int{2, 3} {
			for _, pinLen := range []int{40, 64} {
				t.Run(fmt.Sprintf("schema%d/version%d/pin%d", schema, version, pinLen), func(t *testing.T) {
					waiver := map[string]any{"pin": strings.Repeat("a", pinLen), "hash_version": version, "file": "context.md", "span": []any{1, 2}, "reason": "reviewed"}
					cfg, err := Parse(map[string]any{"schema_version": schema, "skills_root": "./skills", "projects": map[string]any{}, "environments": map[string]any{"secret_material_waivers": []any{waiver}}}, "fixture.json")
					valid := schema != SchemaVersion2 && version == 2 && pinLen == 64
					if (err == nil) != valid {
						t.Fatalf("valid=%t cfg=%v err=%v", valid, cfg, err)
					}
				})
			}
		}
	}
}

func TestSchema12SystemConfiguration(t *testing.T) {
	user := `{"schema_version":12,"skills_root":"./skills","projects":{},"providers":{"session_host":{"enabled":false,"executable":"session-host-fixture"}},"startup_verification":{"level":3}}`
	system := `{"schema_version":12,"security_posture":"hardened","startup_verification":{"level":4},"environments":{"require_source_signers":true},"locked":["security_posture","startup_verification","environments.require_source_signers"]}`
	cfg, _, err := loadWithSystem(t, user, system)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Schema != SchemaVersion12 || cfg.StartupVerification.Level != 4 || !cfg.Env.RequireSourceSigners || cfg.EffectiveSecurityPosture() != SecurityPostureHardened {
		t.Fatalf("lost system policy or schema: %+v", cfg)
	}
	for _, bad := range []string{
		strings.Replace(system, `"schema_version":12`, `"schema_version":13`, 1),
		strings.Replace(system, `"hardened"`, `"permissive"`, 1),
		strings.Replace(system, `"require_source_signers":true`, `"require_source_signers":false`, 1),
		strings.Replace(system, `"level":4`, `"level":5`, 1),
	} {
		if _, _, err := loadWithSystem(t, user, bad); err == nil {
			t.Fatalf("accepted bad system policy: %s", bad)
		}
	}
}
