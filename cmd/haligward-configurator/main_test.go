package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/machineconfig"
)

func invoke(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHelpAndVersionAreReadOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "never.json")
	for _, argv := range [][]string{
		{"--config", p},
		{"--config", p, "help"},
		{"--config", p, "help", "q"},
		{"--config", p, "help", "m"},
		{"--config", p, "help", "runtime"},
		{"guide", "--help", "--config", p},
		{"runtime", "set", "-h", "--config", p},
		{"version", "--config", p},
	} {
		code, out, errOut := invoke(t, argv...)
		if code != exitOK || strings.TrimSpace(out) == "" {
			t.Fatalf("%v => code=%d out=%q err=%q", argv, code, out, errOut)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%v touched config file", argv)
		}
	}
}

func TestGuideSchemaAndQueryWithoutConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "machine.json")
	code, out, errOut := invoke(t, "guide", "--json", "--config", p)
	if code != exitOK {
		t.Fatalf("guide --json failed: %d %s %s", code, out, errOut)
	}
	var g map[string]any
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if _, ok := g["toc"]; !ok {
		t.Fatalf("expected agentquery guide toc, got %#v", g)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("guide created config file: %v", err)
	}

	code, md, errOut := invoke(t, "--config", p, "guide")
	if code != exitOK || !strings.Contains(md, "# Haligward Configurator Guide") || !strings.Contains(md, "haligward init") {
		t.Fatalf("markdown guide failed: %d %s %s", code, md, errOut)
	}

	code, schemaOut, errOut := invoke(t, "--config", p, "schema", "--format", "json")
	if code != exitOK || !strings.Contains(schemaOut, `"set_credential_store"`) || !strings.Contains(schemaOut, `"guides"`) {
		t.Fatalf("schema failed: %d %s %s", code, schemaOut, errOut)
	}

	code, stOut, errOut := invoke(t, "--config", p, "q", "status()", "--format", "json")
	if code != exitOK || !strings.Contains(stOut, `"exists": false`) {
		t.Fatalf("zero-config status() failed: %d %s %s", code, stOut, errOut)
	}
}

func TestAgentFacingAPIMutationsGuardsAndBatching(t *testing.T) {
	p := writeConfig(t, `{"schema_version":5,"skills_root":"./skills","projects":{}}`)

	// Destructive mutation without --confirm MUST fail with exitUsage!
	code, _, errOut := invoke(t, "--config", p, "m", `unset_runtime(harness="codex")`)
	if code != exitUsage || !strings.Contains(errOut, "--confirm") {
		t.Fatalf("expected exitUsage for unconfirmed destructive mutation: code=%d err=%q", code, errOut)
	}

	// Enum failure MUST return exitFail + structured allowed_values recovery hints!
	code, out, _ := invoke(t, "--config", p, "m", `set_credential_store(harness="codex", store="invalid")`, "--format", "json")
	if code != exitFail || !strings.Contains(out, `"allowed_values"`) {
		t.Fatalf("expected exitFail + allowed_values: code=%d out=%s", code, out)
	}

	// Read inside m refused; mutation inside q refused
	if code, _, _ := invoke(t, "--config", p, "m", `status()`); code != exitUsage {
		t.Fatalf("read op in m should return exitUsage, got %d", code)
	}
	if code, _, _ := invoke(t, "--config", p, "q", `set_top(key="adapter_mode", value="copy")`); code != exitUsage {
		t.Fatalf("mutation op in q should return exitUsage, got %d", code)
	}

	// Dry-run previews without mutating disk
	before, _ := os.ReadFile(p)
	code, out, errOut = invoke(t, "--config", p, "m", `set_credential_store(harness="codex", store="file")`, "--dry-run", "--format", "json")
	if code != exitOK || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("dry-run failed: %d %s %s", code, out, errOut)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("dry-run modified config file")
	}

	// Apply batched mutations & verify via compact q with field projection
	code, out, errOut = invoke(t, "--config", p, "m",
		`set_credential_store(harness="codex", store="file"); set_runtime(harness="codex", enabled="true", models="m1:lead:xhigh|m2:fast:low", notes="test note")`,
		"--format", "json")
	if code != exitOK || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("batch apply failed: %d %s %s", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "q", `runtimes(enabled=true) { id enabled models }`)
	if code != exitOK || !strings.HasPrefix(out, "id,enabled,models\n") || !strings.Contains(out, "codex_cli,true,") {
		t.Fatalf("compact q runtimes failed: %d %q %q", code, out, errOut)
	}

	// Confirmed destructive unset succeeds
	code, out, errOut = invoke(t, "--config", p, "m", `unset_runtime(harness="codex")`, "--confirm", "--format", "json")
	if code != exitOK || !strings.Contains(out, `"unset": "runtimes.codex_cli"`) {
		t.Fatalf("confirmed unset_runtime failed: %d %s %s", code, out, errOut)
	}
}

func TestTopLevelEnvRuntimeAndStartupVerificationEndToEnd(t *testing.T) {
	p := writeConfig(t, `{"schema_version":1,"skills_root":"./skills","projects":{}}`)

	if code, _, errOut := invoke(t, "--config", p, "set", "build_ssh", `{}`); code != exitUsage || strings.TrimSpace(errOut) == "" {
		t.Fatalf("secret key should fail with usage + stderr: %d %q", code, errOut)
	}
	code, out, errOut := invoke(t, "--config", p, "set", "security_posture", "hardened")
	if code != exitOK || strings.TrimSpace(out) != `"hardened"` {
		t.Fatalf("set security_posture: %d %q %q", code, out, errOut)
	}

	code, out, errOut = invoke(t, "--config", p, "set", "environments.credential_store.codex", "file")
	if code != exitOK || strings.TrimSpace(out) != `"file"` {
		t.Fatalf("set environments.credential_store.codex: %d %q %q", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "get", "environments.credential_store.*.codex_cli")
	if code != exitOK || strings.TrimSpace(out) != `"file"` {
		t.Fatalf("get credential_store: %d %q %q", code, out, errOut)
	}

	code, out, errOut = invoke(t, "--config", p, "runtime", "set", "codex",
		"--enabled",
		"--credential-store", "keychain",
		"--model", "model-a:lead,flagship:high,xhigh",
		"--model", "model-b:fast:low",
		"--notes", "local host note")
	if code != exitOK || !strings.Contains(out, `"model-a"`) || !strings.Contains(out, `"model-b"`) {
		t.Fatalf("runtime set --model failed: %d %s %s", code, out, errOut)
	}

	loaded, err := config.Load(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	rtGuide := machineconfig.BuildRuntimeGuide(loaded, false, nil)
	if len(rtGuide.Harnesses) != 1 || rtGuide.Harnesses[0].ID != "codex_cli" || len(rtGuide.Harnesses[0].AllowedModels) != 2 {
		t.Fatalf("cross-CLI runtime guide mismatch: %+v", rtGuide)
	}

	code, out, errOut = invoke(t, "--config", p, "runtime", "set", "claude", "--json", `{"enabled":true,"allowed_models":[{"id":"model-c","tiers":["mid"]}]}`)
	if code != exitOK || !strings.Contains(out, `"model-c"`) {
		t.Fatalf("runtime set --json failed: %d %s %s", code, out, errOut)
	}

	code, out, errOut = invoke(t, "--config", p, "validate", "--json")
	if code != exitOK || !strings.Contains(out, `"valid": true`) || !strings.Contains(out, `"runtimes_count": 2`) {
		t.Fatalf("validate --json: %d %s %s", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "startup-verification", "--level", "3", "--json")
	if code != exitOK || !strings.Contains(out, `"level": 3`) {
		t.Fatalf("startup-verification --level 3: %d %s %s", code, out, errOut)
	}
}

func TestConfiguratorSkillLint(t *testing.T) {
	b, err := os.ReadFile("../../skills/haligward-configurator/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 20 || len(lines) > 45 {
		t.Fatalf("skill has %d lines, want 20..45", len(lines))
	}
	if !strings.HasPrefix(s, "---\nname: haligward-configurator\n") || !strings.Contains(s, "description:") {
		t.Fatal("invalid YAML frontmatter")
	}
	for _, want := range []string{"haligward-configurator guide", "schema()", "haligward-configurator q", "haligward-configurator m", "haligward q 'runtimes()'"} {
		if !strings.Contains(s, want) {
			t.Fatalf("skill missing required directive %q", want)
		}
	}
	for _, bad := range []string{"/Users/", "/home/", "C:\\Users\\"} {
		if strings.Contains(s, bad) {
			t.Fatalf("host-specific leak %q in SKILL.md", bad)
		}
	}
}

func TestConfiguratorProvidersCLIAndAgentQuery(t *testing.T) {
	p := writeConfig(t, `{"schema_version":5,"skills_root":"./skills","projects":{}}`)

	// Default 5 roles visible via q providers()
	code, out, errOut := invoke(t, "--config", p, "q", `providers()`, "--format", "json")
	if code != exitOK || !strings.Contains(out, `"runtime_provider"`) || !strings.Contains(out, `"haligward-pantheon"`) || !strings.Contains(out, `"egress_firewall"`) {
		t.Fatalf("q providers() failed: %d %q %q", code, out, errOut)
	}

	// Mutate via agentquery m set_provider / unset_provider
	code, out, errOut = invoke(t, "--config", p, "m", `set_provider(role="runtime_provider", executable="/usr/local/bin/figantheon", timeout_seconds="45")`, "--format", "json")
	if code != exitOK || !strings.Contains(out, `"/usr/local/bin/figantheon"`) {
		t.Fatalf("m set_provider failed: %d %q %q", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "providers", "list", "--json")
	if code != exitOK || !strings.Contains(out, `"/usr/local/bin/figantheon"`) {
		t.Fatalf("providers list --json failed: %d %q %q", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "providers", "set", "session_host", "--executable", "figantuary", "--enabled", "false", "--json")
	if code != exitOK || !strings.Contains(out, `"figantuary"`) || !strings.Contains(out, `"enabled": false`) {
		t.Fatalf("providers set CLI failed: %d %q %q", code, out, errOut)
	}
	// Negative: unknown role fails closed
	code, _, _ = invoke(t, "--config", p, "providers", "set", "no_such_role", "--executable", "foo")
	if code == exitOK {
		t.Fatal("expected unknown provider role to fail")
	}
	code, out, errOut = invoke(t, "--config", p, "m", `unset_provider(role="runtime_provider")`, "--confirm", "--format", "json")
	if code != exitOK || !strings.Contains(out, `"providers.runtime_provider"`) {
		t.Fatalf("m unset_provider failed: %d %q %q", code, out, errOut)
	}
}
