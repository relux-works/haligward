package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAgentAPIGuideSchemaQueryAndInterspersedFormat(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{}}`)
	if code, _, errout := runProfile(t, source, "runtime", "set", "codex", "--enabled", "--credential-store", "file", "--model", "model-lead:lead:xhigh"); code != exitOK {
		t.Fatalf("seed runtime: %d %s", code, errout)
	}
	source = reloadSource(t, source)

	// archon guide (Markdown default & --format json)
	code, out, errout := runProfile(t, source, "guide")
	if code != exitOK || !strings.Contains(out, "# Haligward Agent Guide") || !strings.Contains(out, "## runtimes") {
		t.Fatalf("guide: %d %s %s", code, out, errout)
	}
	code, out, errout = runProfile(t, source, "guide", "--topic", "runtimes", "--format", "json")
	if code != exitOK || !strings.Contains(out, `"topic": "runtimes"`) {
		t.Fatalf("guide json: %d %s %s", code, out, errout)
	}

	// archon schema --format json
	code, out, errout = runProfile(t, source, "schema", "--format", "json")
	if code != exitOK {
		t.Fatalf("schema: %d %s %s", code, out, errout)
	}
	var schemaDoc map[string]any
	if err := json.Unmarshal([]byte(out), &schemaDoc); err != nil {
		t.Fatalf("schema JSON invalid: %v\n%s", err, out)
	}
	if _, ok := schemaDoc["guides"]; !ok {
		t.Fatalf("schema missing guides TOC: %s", out)
	}

	// archon q 'runtimes()' (compact default + interspersed --format json + batching)
	code, out, errout = runProfile(t, source, "q", "runtimes() { id enabled models }")
	if code != exitOK || !strings.HasPrefix(out, "id,enabled,models\n") || !strings.Contains(out, "codex_cli,true,") {
		t.Fatalf("q compact: %d %q %q", code, out, errout)
	}
	code, out, errout = runProfile(t, source, "q", "runtimes() { id }; tiers(tier=lead); summary()", "--format", "json")
	if code != exitOK || !strings.Contains(out, `"codex_cli:model-lead"`) {
		t.Fatalf("q batch json: %d %s %s", code, out, errout)
	}

	// Read/write boundary: mutation inside q fails with exitUsage
	if code, _, errout := runProfile(t, source, "q", `use_profile(profile="default")`); code != exitUsage || !strings.Contains(errout, "read-only") {
		t.Fatalf("q should refuse mutation with exitUsage: %d %q", code, errout)
	}
	// Read inside m fails with exitUsage
	if code, _, errout := runProfile(t, source, "m", `runtimes()`); code != exitUsage || !strings.Contains(errout, "mutations only") {
		t.Fatalf("m should refuse read op with exitUsage: %d %q", code, errout)
	}
	// Dry-run mutation succeeds cleanly
	if code, out, errout := runProfile(t, source, "m", `use_profile(profile="default")`, "--dry-run", "--format", "json"); code != exitOK || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("m --dry-run failed: %d %s %s", code, out, errout)
	}
}
