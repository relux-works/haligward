package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/relux-works/haligward-pantheon/pkg/capabilitydrift"
	"github.com/relux-works/haligward-pantheon/pkg/launchspec"
	"github.com/relux-works/haligward/internal/seatstore"
)

func TestSeatRunStickyOverridesOnceAndUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell stubs")
	}
	source, home, _ := setupNativeRunFixture(t)
	t.Setenv("HALIGWARD_SANCTUARY_HOME", "")
	t.Setenv("ARCHON_SANCTUARY_HOME", "")
	t.Setenv("CURATOR_SESSION_HOST_HOME", "")

	// 1. `run codex --seat lead-1 ...` creates launch.json (0600), saves sticky overrides, prints [saved] banner.
	code, stdout, stderr := runProfile(t, source, "run", "codex", "--profile", "acme", "--seat", "lead-1", "--model", "gpt-6.2-sol", "--reasoning", "high", "--permissions", "yolo", "--continue", "--tag", "leads")
	if code != exitOK {
		t.Fatalf("run --seat code = %d\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "seat=lead-1 harness=codex_cli model=gpt-6.2-sol effort=high perms=yolo backend=native") || !strings.Contains(stderr, "[saved]") {
		t.Fatalf("expected 1-line [saved] banner on stderr, got:\n%s", stderr)
	}
	if !strings.Contains(stdout, "ARG=-m\nARG=gpt-6.2-sol\n") || !strings.Contains(stdout, "ARG=resume\nARG=--last\n") {
		t.Fatalf("unexpected codex execution stdout:\n%s", stdout)
	}

	spec, err := seatstore.LoadSpec(home, "lead-1")
	if err != nil {
		t.Fatalf("LoadSpec: %v", err)
	}
	if spec.Model != "gpt-6.2-sol" || spec.Effort != "high" || spec.Permissions != "yolo" || spec.EffectiveBackend() != launchspec.BackendNative || !spec.HasTag("leads") {
		t.Fatalf("saved spec mismatch: %+v", spec)
	}
	rt, err := seatstore.LoadRuntime(home, "lead-1")
	if err != nil || rt == nil || rt.ExitStatus == nil || *rt.ExitStatus != 0 {
		t.Fatalf("runtime.json mismatch: rt=%+v err=%v", rt, err)
	}

	// 2. `up lead-1` launches from saved launch.json with [up] banner.
	code, stdout, stderr = runProfile(t, source, "up", "lead-1")
	if code != exitOK {
		t.Fatalf("up lead-1 code = %d\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "seat=lead-1 harness=codex_cli model=gpt-6.2-sol") || !strings.Contains(stderr, "[up]") {
		t.Fatalf("expected [up] banner on stderr, got:\n%s", stderr)
	}
	if !strings.Contains(stdout, "ARG=gpt-6.2-sol\n") {
		t.Fatalf("up stdout mismatch:\n%s", stdout)
	}

	// 3. `up lead-1 --model gpt-6.1-sol --once` applies override WITHOUT mutating launch.json.
	code, stdout, stderr = runProfile(t, source, "up", "lead-1", "--model", "gpt-6.1-sol", "--once")
	if code != exitOK {
		t.Fatalf("up --once code = %d\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "model=gpt-6.1-sol") || !strings.Contains(stderr, "[once]") {
		t.Fatalf("expected [once] banner, got:\n%s", stderr)
	}
	if !strings.Contains(stdout, "ARG=gpt-6.1-sol\n") {
		t.Fatalf("up --once stdout mismatch:\n%s", stdout)
	}
	afterOnce, err := seatstore.LoadSpec(home, "lead-1")
	if err != nil || afterOnce.Model != "gpt-6.2-sol" {
		t.Fatalf("--once mutated launch.json: %+v err=%v", afterOnce, err)
	}

	// 4. `up lead-1 --model gpt-6.1-sol --backend tmux` saves sticky override!
	code, _, stderr = runProfile(t, source, "up", "lead-1", "--model", "gpt-6.1-sol", "--backend", "tmux")
	if code != exitOK {
		t.Fatalf("up sticky override code = %d\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "backend=tmux") || !strings.Contains(stderr, "[saved]") {
		t.Fatalf("expected [saved] banner with backend=tmux, got:\n%s", stderr)
	}
	afterSticky, err := seatstore.LoadSpec(home, "lead-1")
	if err != nil || afterSticky.Model != "gpt-6.1-sol" || afterSticky.EffectiveBackend() != launchspec.BackendTmux {
		t.Fatalf("sticky override not saved: %+v err=%v", afterSticky, err)
	}

	// 5. `up lead-1 --dry-run --json` does NOT mutate launch.json and hides secrets.
	code, stdout, stderr = runProfile(t, source, "up", "lead-1", "--model", "gpt-6-luna", "--dry-run", "--json")
	if code != exitOK {
		t.Fatalf("up --dry-run --json code = %d\nstderr:\n%s", code, stderr)
	}
	if strings.Contains(stdout, "TEST_PARENT_SECRET_TOKEN") {
		t.Fatalf("dry-run leaked secret:\n%s", stdout)
	}
	var report nativeRunDryRunReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, stdout)
	}
	afterDryRun, _ := seatstore.LoadSpec(home, "lead-1")
	if afterDryRun.Model != "gpt-6.1-sol" {
		t.Fatalf("dry-run mutated launch.json: %+v", afterDryRun)
	}

	// 6. Missing seat fails closed.
	if code, _, stderr := runProfile(t, source, "up", "no-such-seat"); code != exitFail || !strings.Contains(stderr, "no launch.json") {
		t.Fatalf("missing seat: code=%d stderr=%s", code, stderr)
	}
}

func TestDoctorCommandDetectsHealthyAndDriftedCLIs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell stubs")
	}
	source, _ := profileHome(t)
	bin := t.TempDir()
	writeStub := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("codex", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.172.0"; exit 0; fi
if [ "$1" = "resume" ] && [ "$2" = "--help" ]; then echo "  --last"; exit 0; fi
if [ "$1" = "debug" ] && [ "$2" = "models" ]; then echo '{"models":[{"slug":"gpt-6.2-sol","supported_reasoning_levels":[{"effort":"high"}]}]}'; exit 0; fi
printf 'Commands:\n  resume\nOptions:\n  -m, --model\n  -c, --config\n  --dangerously-bypass-approvals-and-sandbox\n'
`)
	writeStub("claude", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.2.0 (Claude Code)"; exit 0; fi
printf '  --model\n  --disallowedTools\n  --dangerously-skip-permissions\n  --continue\n  --resume\n'
`)
	t.Setenv("PATH", bin+":/bin:/usr/bin")

	// Healthy single-harness check -> exit 0.
	code, stdout, stderr := runProfile(t, source, "doctor", "--harness", "codex", "--json")
	if code != exitOK {
		t.Fatalf("doctor --harness codex code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	var codexRep capabilitydrift.Report
	if err := json.Unmarshal([]byte(stdout), &codexRep); err != nil || !codexRep.Healthy {
		t.Fatalf("unexpected codex doctor JSON: %v %+v", err, codexRep)
	}

	// Drifted claude (missing --effort) -> exit 1 naming release & flag.
	code, stdout, _ = runProfile(t, source, "doctor", "--harness", "claude")
	if code != exitFail {
		t.Fatalf("expected drifted claude doctor to exit 1, got %d\n%s", code, stdout)
	}
	if !strings.Contains(stdout, "2.2.0") || !strings.Contains(stdout, "--effort") {
		t.Fatalf("expected release + missing flag in doctor output:\n%s", stdout)
	}
}
