package shell

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type managerPathCase struct {
	name   string
	env    map[string]string
	config string
	files  []string
}

// Paths and sources are derived directly from the required ordering. Distinct
// marker files ensure global loading and approval lookup use the same home.
func managerPathCases(root string) []managerPathCase {
	keys := []string{"HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_CONFIG", "CURATOR_HOME"}
	var cases []managerPathCase
	for mask := 1; mask < 64; mask++ {
		tc := managerPathCase{name: fmt.Sprintf("overrides-%02d", mask), env: map[string]string{}}
		for i, key := range keys {
			if mask&(1<<i) == 0 {
				continue
			}
			home := filepath.Join(root, key+" with space")
			value := filepath.Join(home, "config.json")
			if strings.HasSuffix(key, "_HOME") {
				value = home + "/"
			}
			tc.env[key] = value
			if tc.config == "" {
				tc.config = filepath.Join(home, "config.json")
			}
		}
		cases = append(cases, tc)
	}
	primary, archon, legacy := filepath.Join(root, ".haligward", "config.json"), filepath.Join(root, ".archon", "config.json"), filepath.Join(root, ".curator", "config.json")
	return append(cases,
		managerPathCase{name: "fresh", config: primary},
		managerPathCase{name: "legacy", config: legacy, files: []string{legacy}},
		managerPathCase{name: "archon", config: archon, files: []string{archon}},
		managerPathCase{name: "sanctuary-only-primary", config: legacy, files: []string{legacy, filepath.Join(root, ".archon", "sanctuary", "sentinel")}},
		managerPathCase{name: "primary", config: primary, files: []string{primary}},
		managerPathCase{name: "both-defaults", config: primary, files: []string{primary, archon, legacy}},
	)
}

func writeManagerPathFixture(t *testing.T, tc managerPathCase, scriptName string) {
	t.Helper()
	for _, path := range append(append([]string{}, tc.files...), filepath.Join(filepath.Dir(tc.config), "global", scriptName)) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("# fixture\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPosixManagerConfigMigration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native POSIX paths; Git Bash normalization has its own witness")
	}
	for _, shellName := range []string{"bash", "zsh", "sh", "dash"} {
		t.Run(shellName, func(t *testing.T) {
			executable, err := exec.LookPath(shellName)
			if err != nil {
				t.Skip(shellName + " unavailable")
			}
			// Each case has its own HOME, including the default-config fixtures.
			for i := range managerPathCases("") {
				root := t.TempDir()
				tc := managerPathCases(root)[i]
				t.Run(tc.name, func(t *testing.T) {
					writeManagerPathFixture(t, tc, "env.sh")
					hookShell := "bash"
					if shellName == "zsh" {
						hookShell = "zsh"
					}
					hook := writeHook(t, hookShell, true)
					script := `set -eu
if [ "$EMPTY_SELECTORS" = true ]; then
  unset HALIGWARD_CONFIG HALIGWARD_HOME ARCHON_CONFIG ARCHON_HOME CURATOR_CONFIG CURATOR_HOME
fi
. "$HOOK_PATH"
_curator_config_file
_curator_hook_approvals_file
_curator_global_env_file
`
					args := []string{"-c", script}
					if shellName == "bash" {
						args = []string{"--noprofile", "--norc", "-c", script}
					}
					if shellName == "zsh" {
						args = []string{"-dfc", script}
					}
					cmd := exec.CommandContext(t.Context(), executable, args...)
					cmd.Dir = root
					cmd.Env = append(os.Environ(), "HOME="+root, "HOOK_PATH="+hook, fmt.Sprintf("EMPTY_SELECTORS=%t", tc.env == nil))
					for _, key := range []string{"HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_CONFIG", "CURATOR_HOME"} {
						cmd.Env = append(cmd.Env, key+"="+tc.env[key])
					}
					out, err := cmd.CombinedOutput()
					want := tc.config + "\n" + filepath.Join(filepath.Dir(tc.config), "hook-approvals.tsv") + "\n" + filepath.Join(filepath.Dir(tc.config), "global", "env.sh") + "\n"
					if err != nil || string(out) != want {
						t.Fatalf("hook = %q, %v; want %q", out, err, want)
					}
				})
			}
		})
	}
}

func TestPosixManagerConfigWindowsAndTildePaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("drive spelling tested in a disposable POSIX filesystem")
	}
	for _, shellName := range []string{"bash", "zsh", "sh", "dash"} {
		t.Run(shellName, func(t *testing.T) {
			executable, err := exec.LookPath(shellName)
			if err != nil {
				t.Skip(shellName + " unavailable")
			}
			for _, key := range []string{"HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_CONFIG", "CURATOR_HOME"} {
				for _, trailing := range []string{"", "/", `\`} {
					if strings.HasSuffix(key, "_CONFIG") && trailing != "" {
						continue
					}
					t.Run(key+trailing, func(t *testing.T) {
						root := t.TempDir()
						value := `C:\manager` + trailing
						if strings.HasSuffix(key, "_CONFIG") {
							value = `C:\manager\config.json`
						}
						global := filepath.Join(root, "C:", "manager", "global")
						if err := os.MkdirAll(global, 0700); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(filepath.Join(global, "env.sh"), []byte("# fixture\n"), 0600); err != nil {
							t.Fatal(err)
						}
						hookShell := "bash"
						if shellName == "zsh" {
							hookShell = "zsh"
						}
						hook := writeHook(t, hookShell, true)
						script := `set -eu; . "$HOOK_PATH"; _curator_config_file; _curator_hook_approvals_file; _curator_global_env_file`
						args := []string{"-c", script}
						if shellName == "zsh" {
							args = []string{"-dfc", script}
						}
						cmd := exec.CommandContext(t.Context(), executable, args...)
						cmd.Dir = root
						cmd.Env = append(os.Environ(), "HOME="+root, "HOOK_PATH="+hook, key+"="+value)
						out, err := cmd.CombinedOutput()
						want := "C:/manager/config.json\nC:/manager/hook-approvals.tsv\nC:/manager/global/env.sh\n"
						if err != nil || string(out) != want {
							t.Fatalf("hook = %q, %v; want %q", out, err, want)
						}
					})
				}
			}
			for _, tildeVal := range []string{"~/manager/", `~\manager\`} {
				t.Run("tilde-"+tildeVal, func(t *testing.T) {
					root := t.TempDir()
					hook := writeHook(t, "bash", false)
					cmd := exec.CommandContext(t.Context(), executable, "-c", `set -eu; . "$HOOK_PATH"; _curator_config_file`)
					cmd.Dir = root
					cmd.Env = append(os.Environ(), "HOME="+root, "HOOK_PATH="+hook, "ARCHON_HOME="+tildeVal)
					out, err := cmd.CombinedOutput()
					if err != nil || string(out) != root+"/manager/config.json\n" {
						t.Fatalf("tilde(%q) = %q, %v", tildeVal, out, err)
					}
				})
			}
		})
	}
}

func TestPowerShellManagerConfigMigrationText(t *testing.T) {
	for _, global := range []bool{false, true} {
		hook, err := Hook("powershell", global)
		if err != nil {
			t.Fatal(err)
		}
		start := strings.Index(hook, "function Get-CuratorConfigFile {")
		end := strings.Index(hook[start:], "\n}\n") + start
		helper := hook[start:end]
		last := -1
		for _, fragment := range []string{"$env:HALIGWARD_CONFIG", "$env:HALIGWARD_HOME", "$env:ARCHON_CONFIG", "$env:ARCHON_HOME", "$env:CURATOR_CONFIG", "$env:CURATOR_HOME", `".haligward/config.json"`, `".archon/config.json"`, `".curator/config.json"`, "Test-Path -LiteralPath $primary", "Test-Path -LiteralPath $archon", "Test-Path -LiteralPath $legacy", "return $primary"} {
			i := strings.Index(helper, fragment)
			// The final return also occurs in the primary existence branch.
			if fragment == "return $primary" {
				i = strings.LastIndex(helper, fragment)
			}
			if i <= last {
				t.Fatalf("missing/out-of-order %q in helper", fragment)
			}
			last = i
		}
		want := 1
		if global {
			want = 2
		}
		if strings.Count(hook, "$cfg = Get-CuratorConfigFile") != want {
			t.Fatal("config consumers do not share resolver")
		}
		if !strings.Contains(helper, `TrimEnd([char[]]"/\")`) {
			t.Fatal("home separator trimming missing")
		}
		if !strings.Contains(helper, `$cfg.StartsWith("~/")`) || !strings.Contains(helper, `$cfg.StartsWith("~\")`) {
			t.Fatal("tilde home expansion missing")
		}
	}
}

// Run PowerShell too when available. Text assertions remain available on hosts
// without it; these subprocesses additionally prove both consumers dock.
func TestPowerShellManagerConfigMigration(t *testing.T) {
	executable, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh unavailable; hook shape checked separately")
	}
	for i := range managerPathCases("") {
		root := t.TempDir()
		tc := managerPathCases(root)[i]
		t.Run(tc.name, func(t *testing.T) {
			writeManagerPathFixture(t, tc, "env.ps1")
			hook := writeHook(t, "powershell", true)
			if err := os.Rename(hook, hook+".ps1"); err != nil {
				t.Fatal(err)
			}
			hook += ".ps1"
			script := `$ErrorActionPreference = 'Stop'; Set-Variable -Name HOME -Value $env:FIXTURE_HOME -Force; . $env:HOOK_PATH; Get-CuratorConfigFile; Get-CuratorHookApprovalsFile; Get-CuratorGlobalEnvFile`
			cmd := exec.CommandContext(t.Context(), executable, "-NoProfile", "-NonInteractive", "-Command", script)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "HOME="+root, "FIXTURE_HOME="+root, "HOOK_PATH="+hook)
			for _, key := range []string{"HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_CONFIG", "CURATOR_HOME"} {
				cmd.Env = append(cmd.Env, key+"="+tc.env[key])
			}
			out, err := cmd.CombinedOutput()
			// Both slash spellings are legal PowerShell paths; compare normalized text.
			got := strings.ReplaceAll(strings.ReplaceAll(string(out), "\r\n", "\n"), `\`, "/")
			want := tc.config + "\n" + filepath.Join(filepath.Dir(tc.config), "hook-approvals.tsv") + "\n" + filepath.Join(filepath.Dir(tc.config), "global", "env.ps1") + "\n"
			want = strings.ReplaceAll(want, `\`, "/")
			if err != nil || got != want {
				t.Fatalf("hook = %q, %v; want %q", got, err, want)
			}
		})
	}
}

func TestPowerShellManagerHomeWindowsSeparators(t *testing.T) {
	executable, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh unavailable")
	}
	for _, key := range []string{"HALIGWARD_HOME", "ARCHON_HOME", "CURATOR_HOME"} {
		for _, suffix := range []string{"", `\`, "/", `\/`} {
			t.Run(key+suffix, func(t *testing.T) {
				root := t.TempDir()
				hook := writeHook(t, "powershell", false)
				if err := os.Rename(hook, hook+".ps1"); err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), executable, "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference = 'Stop'; . $env:HOOK_PATH; Get-CuratorConfigFile`)
				cmd.Dir = root
				cmd.Env = append(os.Environ(), "HOOK_PATH="+hook+".ps1", key+`=C:\manager`+suffix)
				out, err := cmd.CombinedOutput()
				got := strings.ReplaceAll(strings.ReplaceAll(string(out), "\r\n", "\n"), `\`, "/")
				if err != nil || got != "C:/manager/config.json\n" {
					t.Fatalf("home = %q, %v", got, err)
				}
			})
		}
	}
}
