package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/envregistry"
)

func TestRuntimeSetEnableDisableUnsetListGuide(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":2,"skills_root":"x","projects":{}}`)
	code, out, errout := runProfile(t, source, "runtime", "set", "claude", "--enabled", "--model", "model-z:lead:high", "--credential-store", "file")
	if code != exitOK {
		t.Fatalf("set: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Schema != 5 || !source.cfg.Runtimes["claude_code"].Enabled || source.cfg.Runtimes["claude_code"].CredentialStore != "file" {
		t.Fatalf("runtime config: %#v schema %d", source.cfg.Runtimes, source.cfg.Schema)
	}
	if code, out, errout = runProfile(t, source, "env", "config", "show", "credential_store.*.claude_code"); code != exitOK || strings.TrimSpace(out) != `"file"` {
		t.Fatalf("store sync: %d %s %s", code, out, errout)
	}
	if code, out, errout = runProfile(t, source, "env", "config", "set", "credential_store.*.claude_code", "keychain"); code != exitOK {
		t.Fatalf("environment store set: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Runtimes["claude_code"].CredentialStore != "keychain" {
		t.Fatal("environment store did not update runtime view")
	}
	if code, out, errout = runProfile(t, source, "env", "config", "unset", "credential_store.*.claude_code"); code != exitOK {
		t.Fatalf("environment store unset: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Runtimes["claude_code"].CredentialStore != "" {
		t.Fatal("unset left runtime credential store in place")
	}
	if code, out, errout = runProfile(t, source, "runtime", "list", "--json", "--enabled"); code != exitOK {
		t.Fatalf("list: %d %s %s", code, out, errout)
	}
	var listing map[string]any
	if json.Unmarshal([]byte(out), &listing) != nil || listing["schema"] != "haligward-runtime-list/v1" {
		t.Fatalf("list JSON: %s", out)
	}
	if code, out, errout = runProfile(t, source, "runtime", "guide", "--json"); code != exitOK {
		t.Fatalf("guide: %d %s %s", code, out, errout)
	}
	var guide map[string]any
	if json.Unmarshal([]byte(out), &guide) != nil || guide["schema"] != "haligward-runtime-guide/v1" {
		t.Fatalf("guide JSON: %s", out)
	}
	if code, out, errout = runProfile(t, source, "runtime", "disable", "claude_code"); code != exitOK {
		t.Fatalf("disable: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Runtimes["claude_code"].Enabled {
		t.Fatal("entry remained enabled")
	}
	if code, out, errout = runProfile(t, source, "runtime", "enable", "claude"); code != exitOK {
		t.Fatalf("enable: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)
	if !source.cfg.Runtimes["claude_code"].Enabled {
		t.Fatal("entry remained disabled")
	}
	if code, out, errout = runProfile(t, source, "runtime", "unset", "claude"); code != exitOK || !strings.Contains(out, "unset runtimes.claude_code") {
		t.Fatalf("unset: %d %s %s", code, out, errout)
	}
	rawObj, err := config.ReadRaw(source.path)
	if err != nil {
		t.Fatalf("ReadRaw after unset: %v", err)
	}
	if _, stillPresent := rawObj["runtimes"]; stillPresent {
		t.Fatalf("unset of last runtime left empty runtimes object on disk: %#v", rawObj["runtimes"])
	}
}

func TestRuntimeGuideMarkdownMetadataAndTierFiltering(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":7,"skills_root":"x","projects":{}}`)
	code, out, errout := runProfile(t, source, "runtime", "set", "antigravity", "--enabled",
		"--credential-store", "keychain",
		"--model", "model-lead:lead,flagship:xhigh",
		"--notes", "isolated app-data dir required")
	if code != exitOK {
		t.Fatalf("set antigravity: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Schema != config.SchemaVersion7 {
		t.Fatalf("schema_version 7 mutated to %d", source.cfg.Schema)
	}
	code, out, errout = runProfile(t, source, "runtime", "set", "codex", "--disabled",
		"--model", "model-disabled:fast:low")
	if code != exitOK {
		t.Fatalf("set disabled codex: %d %s %s", code, out, errout)
	}
	source = reloadSource(t, source)

	code, md, errout := runProfile(t, source, "runtime", "guide")
	if code != exitOK {
		t.Fatalf("guide markdown: %d %s %s", code, md, errout)
	}
	for _, want := range []string{
		"`model-lead` [lead,flagship; reasoning:xhigh]",
		"## Notes",
		"isolated app-data dir required",
		"- **lead:** antigravity:model-lead",
		"- **fast:** (none)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("guide markdown missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "model-disabled") {
		t.Errorf("disabled harness model leaked into default guide:\n%s", md)
	}

	code, js, errout := runProfile(t, source, "runtime", "guide", "--json")
	if code != exitOK {
		t.Fatalf("guide json: %d %s %s", code, js, errout)
	}
	var payload struct {
		Schema     string              `json:"schema"`
		Configured bool                `json:"configured"`
		Harnesses  []map[string]any    `json:"harnesses"`
		Tiers      map[string][]string `json:"tiers"`
	}
	if err := json.Unmarshal([]byte(js), &payload); err != nil {
		t.Fatalf("unmarshal guide json: %v\n%s", err, js)
	}
	if payload.Schema != "haligward-runtime-guide/v1" || !payload.Configured {
		t.Fatalf("unexpected guide header: %+v", payload)
	}
	if len(payload.Harnesses) != 1 {
		t.Fatalf("expected 1 enabled harness, got %d", len(payload.Harnesses))
	}
	if len(payload.Tiers["fast"]) != 0 {
		t.Fatalf("disabled harness leaked into tiers: %+v", payload.Tiers)
	}
}

func TestRuntimeSetFlagsValidationAndSchema11Preserved(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":11,"skills_root":"x","projects":{}}`)
	if code, _, errout := runProfile(t, source, "runtime", "set", "codex"); code != exitUsage || strings.TrimSpace(errout) == "" {
		t.Fatalf("empty runtime set should fail with usage + stderr, got %d %q", code, errout)
	}
	if code, _, errout := runProfile(t, source, "runtime", "set", "codex", "--model", "m1:lead", "--model", "m1:fast"); code != exitUsage || !strings.Contains(errout, "duplicate model") {
		t.Fatalf("duplicate --model should fail cleanly, got %d %q", code, errout)
	}
	if code, _, errout := runProfile(t, source, "runtime", "set", "codex", "--json", "not-json"); code != exitUsage || strings.TrimSpace(errout) == "" {
		t.Fatalf("bad --json should fail with stderr, got %d %q", code, errout)
	}
	if code, _, errout := runProfile(t, source, "runtime", "set", "codex", "--enabled", "--models-json", `[{"id":"m-json","tiers":["mid"],"reasoning":["high"],"notes":"from json"}]`); code != exitOK {
		t.Fatalf("models-json failed: %d %s", code, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Schema != config.StartupVerificationSchemaVersion {
		t.Fatalf("schema 11 downgraded to %d by runtime set", source.cfg.Schema)
	}
	if code, _, errout := runProfile(t, source, "env", "config", "set", "credential_store.*.codex_cli", "file"); code != exitOK {
		t.Fatalf("env config set on schema 11 failed: %d %s", code, errout)
	}
	source = reloadSource(t, source)
	if source.cfg.Schema != config.StartupVerificationSchemaVersion {
		t.Fatalf("schema 11 downgraded to %d by env config set", source.cfg.Schema)
	}
	if code, _, errout := runProfile(t, source, "runtime", "set", "codex", "--clear-models", "--clear-notes"); code != exitOK {
		t.Fatalf("clear flags failed: %d %s", code, errout)
	}
	source = reloadSource(t, source)
	if len(source.cfg.Runtimes["codex_cli"].AllowedModels) != 0 {
		t.Fatalf("models not cleared: %#v", source.cfg.Runtimes["codex_cli"].AllowedModels)
	}
}

func TestRuntimeCredentialStoreMachineFallbackDoesNotMutateConfig(t *testing.T) {
	cfg := &config.Config{Runtimes: map[string]config.RuntimeHarness{"codex_cli": {CredentialStore: envregistry.CredentialStoreFile}}}
	machine := machineFromConfig(cfg)
	if got := machine.CredentialStore[envregistry.CredentialStoreDefaultProfile]["codex_cli"]; got != envregistry.CredentialStoreFile {
		t.Fatalf("machine fallback = %q", got)
	}
	if len(cfg.Env.CredentialStore) != 0 {
		t.Fatalf("config mutated: %#v", cfg.Env.CredentialStore)
	}
}

func TestRuntimeBinaryAvailableUsesHermeticPathOverride(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "host-tool")
	if err := os.WriteFile(binary, []byte("unused"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := dir
	command := cli{providerPathOverride: &path}
	if !command.binaryAvailable("host-tool") || command.binaryAvailable("missing-tool") {
		t.Fatal("path override availability mismatch")
	}
	if !command.binaryAvailable(binary) {
		t.Fatal("absolute path binaryAvailable returned false under providerPathOverride")
	}
}

func TestRuntimeGuideAllAndZeroConfigOutput(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{}}`)
	if code, out, errout := runProfile(t, source, "runtime", "guide"); code != exitOK || !strings.Contains(out, "No harnesses are configured") {
		t.Fatalf("guide: %d %s %s", code, out, errout)
	}
	code, out, errout := runProfile(t, source, "runtime", "guide", "--json", "--all")
	if code != exitOK {
		t.Fatalf("all guide: %d %s %s", code, out, errout)
	}
	var value map[string]any
	if json.Unmarshal([]byte(out), &value) != nil {
		t.Fatalf("invalid guide JSON: %s", out)
	}
	if value["configured"] != false {
		t.Fatalf("expected configured=false, got %#v", value["configured"])
	}
	harnesses, ok := value["harnesses"].([]any)
	if !ok || len(harnesses) == 0 {
		t.Fatalf("all guide harnesses: %#v", value["harnesses"])
	}
	first, _ := harnesses[0].(map[string]any)
	if _, ok := first["allowed_models"].([]any); !ok {
		t.Fatalf("expected non-null allowed_models array, got %#v", first["allowed_models"])
	}
}
