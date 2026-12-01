package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func setupNativeRunFixture(t *testing.T) (stubConfigSource, string, string) {
	t.Helper()
	source, home := profileHome(t)
	writeNativeCredentials(t)
	pkg := t.TempDir()
	writeContextPackage(t, pkg, "acme", "1.0.0", "hello\n")
	if code, _, stderr := runProfile(t, source, "profile", "install", pkg); code != exitOK {
		t.Fatalf("install stderr:\n%s", stderr)
	}
	setEnvTestCurrent(t, source, "acme")

	bin := t.TempDir()
	stubs := map[string]string{
		"agy":    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '1.5.21'; exit 0; fi\nprintf 'ARG=%s\\n' \"$@\"\n",
		"claude": "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '2.1.333 (Claude Code)'; exit 0; fi\nprintf 'ARG=%s\\n' \"$@\"\n",
		"codex":  "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 0.167.0'; exit 0; fi\nprintf 'ARG=%s\\n' \"$@\"\n",
		"kimi":   "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '2.6.3'; exit 0; fi\nprintf 'ARG=%s\\n' \"$@\"\n",
		"pi":     "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '0.84.2'; exit 0; fi\nprintf 'ARG=%s\\n' \"$@\"\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("AGY_CLI_DISABLE_AUTO_UPDATE", "")
	t.Setenv("TEST_PARENT_SECRET_TOKEN", "do-not-expose-in-dry-run")
	return source, home, bin
}

func TestNativeRunDryRunNeutralFlags(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell stubs")
	}
	source, home, _ := setupNativeRunFixture(t)

	cases := []struct {
		name           string
		args           []string
		wantSystem     string
		wantArgv       []string
		wantPerm       string
		wantEnvKey     string
		wantEnvVal     string
		wantReleaseSet bool
	}{
		{
			name:           "agy-yolo-resume",
			args:           []string{"run", "agy", "--profile", "acme", "--permissions", "yolo", "--resume", "conv-42", "--dry-run", "--json"},
			wantSystem:     "antigravity",
			wantArgv:       []string{"--gemini_dir", filepath.Join(home, "environments", "acme", "antigravity"), "--dangerously-skip-permissions", "--resume", "conv-42"},
			wantPerm:       "yolo",
			wantEnvKey:     "AGY_CLI_DISABLE_AUTO_UPDATE",
			wantEnvVal:     "true",
			wantReleaseSet: true,
		},
		{
			name:           "agy-model-effort-continue",
			args:           []string{"run", "antigravity", "--profile", "acme", "--model", "gemini-4-neon-xhigh", "--effort", "xhigh", "--continue", "--dry-run", "--json"},
			wantSystem:     "antigravity",
			wantArgv:       []string{"--gemini_dir", filepath.Join(home, "environments", "acme", "antigravity"), "--model", "gemini-4-neon-xhigh", "--effort", "xhigh", "--continue"},
			wantPerm:       "native",
			wantEnvKey:     "AGY_CLI_DISABLE_AUTO_UPDATE",
			wantEnvVal:     "true",
			wantReleaseSet: true,
		},
		{
			name:           "claude-model-reasoning-yolo-continue",
			args:           []string{"run", "claude", "--profile", "acme", "--model", "claude-opus-5-5", "--reasoning", "high", "--permissions", "yolo", "--continue", "--dry-run", "--json"},
			wantSystem:     "claude-code",
			wantArgv:       []string{"--model", "claude-opus-5-5", "--effort", "high", "--disallowedTools=AskUserQuestion", "--dangerously-skip-permissions", "--continue"},
			wantPerm:       "yolo",
			wantEnvKey:     "CLAUDE_CONFIG_DIR",
			wantEnvVal:     filepath.Join(home, "environments", "acme", "claude_code"),
			wantReleaseSet: true,
		},
		{
			name:           "codex-model-reasoning-yolo-continue",
			args:           []string{"run", "codex", "--profile", "acme", "--model", "gpt-6.1-sol", "--reasoning", "high", "--permissions", "yolo", "--continue", "--dry-run", "--json"},
			wantSystem:     "codex",
			wantArgv:       []string{"-m", "gpt-6.1-sol", "-c", `model_reasoning_effort="high"`, "--dangerously-bypass-approvals-and-sandbox", "resume", "--last"},
			wantPerm:       "yolo",
			wantEnvKey:     "CODEX_HOME",
			wantEnvVal:     filepath.Join(home, "environments", "acme", "codex_cli"),
			wantReleaseSet: true,
		},
		{
			name:           "codex-flags-before-operand-and-equal-effort-reasoning",
			args:           []string{"run", "--profile", "acme", "--effort", "high", "--reasoning", "high", "codex", "--resume", "thread-9", "--dry-run", "--json"},
			wantSystem:     "codex",
			wantArgv:       []string{"-c", `model_reasoning_effort="high"`, "resume", "thread-9"},
			wantPerm:       "native",
			wantEnvKey:     "CODEX_HOME",
			wantEnvVal:     filepath.Join(home, "environments", "acme", "codex_cli"),
			wantReleaseSet: false,
		},
		{
			name:           "kimi-yolo-resume",
			args:           []string{"run", "kimi", "--profile", "acme", "--permissions", "yolo", "--resume", "k-7", "--dry-run", "--json"},
			wantSystem:     "kimi",
			wantArgv:       []string{"--yolo", "--session", "k-7"},
			wantPerm:       "yolo",
			wantEnvKey:     "KIMI_CODE_HOME",
			wantEnvVal:     filepath.Join(home, "environments", "acme", "kimi_code"),
			wantReleaseSet: true,
		},
		{
			name:           "pi-default-model",
			args:           []string{"run", "pi", "--profile", "acme", "--dry-run", "--json"},
			wantSystem:     "pi",
			wantArgv:       []string{},
			wantPerm:       "native",
			wantEnvKey:     "PI_CODING_AGENT_DIR",
			wantEnvVal:     filepath.Join(home, "environments", "acme", "pi"),
			wantReleaseSet: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runProfile(t, source, tc.args...)
			if code != exitOK {
				t.Fatalf("code = %d, want %d\nstderr:\n%s", code, exitOK, stderr)
			}
			if strings.Contains(stdout, "TEST_PARENT_SECRET_TOKEN") || strings.Contains(stdout, "do-not-expose-in-dry-run") {
				t.Fatalf("dry-run JSON leaked parent secret:\n%s", stdout)
			}
			var report nativeRunDryRunReport
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, stdout)
			}
			if report.System != tc.wantSystem {
				t.Fatalf("system = %q, want %q", report.System, tc.wantSystem)
			}
			if !slices.Equal(report.Argv, tc.wantArgv) {
				t.Fatalf("argv = %v, want %v", report.Argv, tc.wantArgv)
			}
			if report.Permissions != tc.wantPerm {
				t.Fatalf("permissions = %q, want %q", report.Permissions, tc.wantPerm)
			}
			if tc.wantReleaseSet && report.ToolRelease == "" {
				t.Fatalf("expected non-empty tool_release in report: %+v", report)
			}
			if report.Env[tc.wantEnvKey] != tc.wantEnvVal {
				t.Fatalf("env[%q] = %q, want %q (all=%v)", tc.wantEnvKey, report.Env[tc.wantEnvKey], tc.wantEnvVal, report.Env)
			}
		})
	}

	// Text dry-run also hides ambient parent secrets and renders readable plan.
	code, stdout, stderr := runProfile(t, source, "run", "codex", "--profile", "acme", "--permissions", "yolo", "--continue", "--dry-run")
	if code != exitOK {
		t.Fatalf("text dry-run code = %d\nstderr:\n%s", code, stderr)
	}
	if strings.Contains(stdout, "TEST_PARENT_SECRET_TOKEN") || strings.Contains(stdout, "do-not-expose-in-dry-run") {
		t.Fatalf("text dry-run leaked parent secret:\n%s", stdout)
	}
	for _, want := range []string{"system: codex", "permissions: yolo", "release: 0.167.0", "--dangerously-bypass-approvals-and-sandbox resume --last", "CODEX_HOME="} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("text dry-run missing %q:\n%s", want, stdout)
		}
	}
}

func TestNativeRunExecutesMappedArgs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell stubs")
	}
	source, _, _ := setupNativeRunFixture(t)

	code, stdout, stderr := runProfile(t, source, "run", "codex", "--profile", "acme", "--model", "gpt-6.1-sol", "--reasoning", "high", "--permissions", "yolo", "--continue")
	if code != exitOK {
		t.Fatalf("codex run code = %d\nstderr:\n%s", code, stderr)
	}
	want := strings.Join([]string{
		"ARG=-m",
		"ARG=gpt-6.1-sol",
		"ARG=-c",
		`ARG=model_reasoning_effort="high"`,
		"ARG=--dangerously-bypass-approvals-and-sandbox",
		"ARG=resume",
		"ARG=--last",
	}, "\n") + "\n"
	if stdout != want {
		t.Fatalf("codex stdout:\n%s\nwant:\n%s", stdout, want)
	}
}

func TestNativeRunRefusalsAndValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell stubs")
	}
	source, _, _ := setupNativeRunFixture(t)

	usageCases := []struct {
		name string
		args []string
	}{
		{"conflicting-effort-and-reasoning", []string{"run", "codex", "--effort", "high", "--reasoning", "low", "--dry-run"}},
		{"combine-continue-and-resume", []string{"run", "agy", "--continue", "--resume", "conv-1", "--dry-run"}},
		{"empty-resume", []string{"run", "agy", "--resume=", "--dry-run"}},
		{"invalid-permissions", []string{"run", "agy", "--permissions", "root", "--dry-run"}},
		{"json-without-dry-run", []string{"run", "agy", "--json"}},
		{"empty-model", []string{"run", "codex", "--model=", "--dry-run"}},
	}
	for _, tc := range usageCases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runProfile(t, source, tc.args...)
			if code != exitUsage {
				t.Fatalf("%s: code = %d, want exitUsage (%d)", tc.name, code, exitUsage)
			}
		})
	}

	failCases := []struct {
		name string
		args []string
	}{
		{"kimi-refuses-effort", []string{"run", "kimi", "--profile", "acme", "--effort", "high", "--dry-run"}},
		{"pi-refuses-yolo", []string{"run", "pi", "--profile", "acme", "--permissions", "yolo", "--dry-run"}},
		{"pi-refuses-continue", []string{"run", "pi", "--profile", "acme", "--continue", "--dry-run"}},
		{"agy-conflicting-native-resume", []string{"run", "agy", "--profile", "acme", "--continue", "--dry-run", "--", "--resume", "other"}},
		{"claude-conflicting-native-continue", []string{"run", "claude", "--profile", "acme", "--resume", "s-1", "--dry-run", "--", "--continue"}},
		{"codex-conflicting-native-resume", []string{"run", "codex", "--profile", "acme", "--continue", "--dry-run", "--", "resume", "other"}},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runProfile(t, source, tc.args...)
			if code != exitFail {
				t.Fatalf("%s: code = %d, want exitFail (%d)", tc.name, code, exitFail)
			}
		})
	}
}
