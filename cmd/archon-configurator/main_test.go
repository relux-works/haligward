package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/archon/internal/config"
	"github.com/relux-works/archon/internal/machineconfig"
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

func TestGuideWithoutConfigAndWithConfiguredHost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "machine.json")
	code, out, errOut := invoke(t, "guide", "--json", "--config", p)
	if code != exitOK {
		t.Fatalf("guide --json failed: %d %s %s", code, out, errOut)
	}
	var g map[string]any
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if g["schema"] != "archon-configurator-guide/v1" {
		t.Fatalf("schema=%v", g["schema"])
	}
	cfgMeta, _ := g["config"].(map[string]any)
	if cfgMeta["exists"] != false {
		t.Fatalf("expected exists=false, got %#v", cfgMeta)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("guide created config file: %v", err)
	}

	code, md, errOut := invoke(t, "--config", p, "guide")
	if code != exitOK || !strings.Contains(md, "# Archon Configurator Guide") || !strings.Contains(md, "archon init") {
		t.Fatalf("markdown guide failed: %d %s %s", code, md, errOut)
	}
}

func TestTopLevelEnvRuntimeAndStartupVerificationEndToEnd(t *testing.T) {
	p := writeConfig(t, `{"schema_version":1,"skills_root":"./skills","projects":{}}`)

	// Top-level set & secret refusal
	if code, _, errOut := invoke(t, "--config", p, "set", "build_ssh", `{}`); code != exitUsage || strings.TrimSpace(errOut) == "" {
		t.Fatalf("secret key should fail with usage + stderr: %d %q", code, errOut)
	}
	code, out, errOut := invoke(t, "--config", p, "set", "security_posture", "hardened")
	if code != exitOK || strings.TrimSpace(out) != `"hardened"` {
		t.Fatalf("set security_posture: %d %q %q", code, out, errOut)
	}

	// environments.* forwarding
	code, out, errOut = invoke(t, "--config", p, "set", "environments.credential_store.codex", "file")
	if code != exitOK || strings.TrimSpace(out) != `"file"` {
		t.Fatalf("set environments.credential_store.codex: %d %q %q", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "get", "environments.credential_store.*.codex_cli")
	if code != exitOK || strings.TrimSpace(out) != `"file"` {
		t.Fatalf("get credential_store: %d %q %q", code, out, errOut)
	}

	// runtime set with repeatable --model, --notes, --credential-store, and --json entry replacement
	code, out, errOut = invoke(t, "--config", p, "runtime", "set", "codex",
		"--enabled",
		"--credential-store", "keychain",
		"--model", "model-a:lead,flagship:high,xhigh",
		"--model", "model-b:fast:low",
		"--notes", "local codex host note")
	if code != exitOK || !strings.Contains(out, `"model-a"`) || !strings.Contains(out, `"model-b"`) {
		t.Fatalf("runtime set --model failed: %d %s %s", code, out, errOut)
	}

	// Cross-engine parity: shared machineconfig.BuildRuntimeGuide (used by archon runtime guide) sees our edit
	loaded, err := config.Load(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	rtGuide := machineconfig.BuildRuntimeGuide(loaded, false, nil)
	if len(rtGuide.Harnesses) != 1 || rtGuide.Harnesses[0].ID != "codex_cli" || len(rtGuide.Harnesses[0].AllowedModels) != 2 {
		t.Fatalf("cross-CLI runtime guide mismatch: %+v", rtGuide)
	}

	// runtime set --json works (was broken when --json was stripped globally)
	code, out, errOut = invoke(t, "--config", p, "runtime", "set", "claude", "--json", `{"enabled":true,"allowed_models":[{"id":"model-c","tiers":["mid"]}]}`)
	if code != exitOK || !strings.Contains(out, `"model-c"`) {
		t.Fatalf("runtime set --json failed: %d %s %s", code, out, errOut)
	}

	// validate --json & show --json
	code, out, errOut = invoke(t, "--config", p, "validate", "--json")
	if code != exitOK || !strings.Contains(out, `"valid": true`) || !strings.Contains(out, `"runtimes_count": 2`) {
		t.Fatalf("validate --json: %d %s %s", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "show", "--json")
	if code != exitOK || !strings.Contains(out, `"security_posture": "hardened"`) {
		t.Fatalf("show --json: %d %s %s", code, out, errOut)
	}

	// runtime list text + guide markdown + startup-verification
	code, out, errOut = invoke(t, "--config", p, "runtime", "list")
	if code != exitOK || !strings.Contains(out, "HARNESS\tENABLED") {
		t.Fatalf("runtime list: %d %s %s", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "startup-verification", "--level", "3", "--json")
	if code != exitOK || !strings.Contains(out, `"level": 3`) {
		t.Fatalf("startup-verification --level 3: %d %s %s", code, out, errOut)
	}
	if code, _, _ = invoke(t, "--config", p, "startup-verification", "--level", "9"); code != exitUsage {
		t.Fatalf("invalid startup-verification level should return exitUsage, got %d", code)
	}

	// unset runtime + env
	code, out, errOut = invoke(t, "--config", p, "runtime", "unset", "claude")
	if code != exitOK || !strings.Contains(out, "unset runtimes.claude_code") {
		t.Fatalf("runtime unset: %d %s %s", code, out, errOut)
	}
	code, out, errOut = invoke(t, "--config", p, "env", "unset", "credential_store.codex")
	if code != exitOK || !strings.Contains(out, "unset credential_store.*.codex_cli") {
		t.Fatalf("env unset: %d %s %s", code, out, errOut)
	}
}

func TestConfiguratorSkillLint(t *testing.T) {
	b, err := os.ReadFile("../../skills/archon-configurator/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 20 || len(lines) > 45 {
		t.Fatalf("skill has %d lines, want 20..45", len(lines))
	}
	if !strings.HasPrefix(s, "---\nname: archon-configurator\n") || !strings.Contains(s, "description:") {
		t.Fatal("invalid YAML frontmatter")
	}
	if !strings.Contains(s, "archon-configurator guide") || !strings.Contains(s, "archon runtime guide") {
		t.Fatal("skill must point to archon-configurator guide and archon runtime guide")
	}
	for _, bad := range []string{"/Users/", "/home/", "C:\\Users\\"} {
		if strings.Contains(s, bad) {
			t.Fatalf("host-specific leak %q in SKILL.md", bad)
		}
	}
}
