package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var userPathKeys = []string{"HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_CONFIG", "CURATOR_HOME"}

func isolateManagerPaths(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, key := range append(append([]string{}, userPathKeys...), "HALIGWARD_SYSTEM_CONFIG", "ARCHON_SYSTEM_CONFIG", "CURATOR_SYSTEM_CONFIG") {
		t.Setenv(key, "")
	}
	return home
}

// Every combination includes empty primaries and lower-priority conflicts.
// Expected paths come from the public precedence contract, not the resolver.
func TestUserPathOverridePrecedence(t *testing.T) {
	for mask := 1; mask < 64; mask++ {
		t.Run(fmt.Sprint(mask), func(t *testing.T) {
			home := isolateManagerPaths(t)
			wantSource, wantPath := "", ""
			for i, key := range userPathKeys {
				if mask&(1<<i) == 0 {
					continue
				}
				value := filepath.Join(home, key)
				t.Setenv(key, value)
				if wantSource == "" {
					wantSource, wantPath = key, value
					if strings.HasSuffix(key, "_HOME") {
						wantPath = filepath.Join(value, "config.json")
					}
				}
			}
			if got := UserPath(); got != wantPath {
				t.Fatalf("path = %q, want %q", got, wantPath)
			}
			if got := UserPathSource(); got != wantSource {
				t.Fatalf("source = %q, want %q", got, wantSource)
			}
		})
	}
	for _, key := range userPathKeys {
		t.Run(key+" tilde", func(t *testing.T) {
			home := isolateManagerPaths(t)
			t.Setenv(key, "~/chosen")
			want := filepath.Join(home, "chosen")
			if strings.HasSuffix(key, "_HOME") {
				want = filepath.Join(want, "config.json")
			}
			if got := UserPath(); got != want {
				t.Fatalf("path = %q, want %q", got, want)
			}
		})
	}
}

func TestUserPathDefaultMigration(t *testing.T) {
	for _, tc := range []struct {
		name                                 string
		haligward, archon, legacy, sanctuary bool
		want                                 string
	}{
		{name: "fresh", want: ".haligward"},
		{name: "curator only", legacy: true, want: ".curator"},
		{name: "archon only", archon: true, want: ".archon"},
		{name: "archon and curator", archon: true, legacy: true, want: ".archon"},
		{name: "haligward only", haligward: true, want: ".haligward"},
		{name: "all tiers", haligward: true, archon: true, legacy: true, want: ".haligward"},
		{name: "sanctuary does not select home", legacy: true, sanctuary: true, want: ".curator"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateManagerPaths(t)
			for name, create := range map[string]bool{".haligward": tc.haligward, ".archon": tc.archon, ".curator": tc.legacy} {
				if !create {
					continue
				}
				if err := os.MkdirAll(filepath.Join(home, name), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, name, "config.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.sanctuary {
				if err := os.MkdirAll(filepath.Join(home, ".archon", "sanctuary"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			want := filepath.Join(home, tc.want, "config.json")
			if got := UserPath(); got != want {
				t.Fatalf("path = %q, want %q", got, want)
			}
			if got := UserPathSource(); got != "default" {
				t.Fatalf("source = %q", got)
			}
		})
	}
}

// ENOTDIR is a reproducible non-ENOENT error even under privileged test users.
// Neither the user nor system default selector may downgrade on this error.
func TestDefaultConfigPathFailsClosed(t *testing.T) {
	home := isolateManagerPaths(t)
	if err := os.WriteFile(filepath.Join(home, ".haligward"), []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".curator"), 0700); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(home, ".curator", "config.json")
	if err := os.WriteFile(legacy, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(home, ".haligward", "config.json")
	if _, err := os.Stat(primary); err == nil {
		t.Fatal("fixture must cause a stat error")
	} else if errors.Is(err, os.ErrNotExist) {
		t.Skip("host reports the regular-file ancestor as absence; this fixture cannot induce non-ENOENT")
	}
	if got := UserPath(); got != primary {
		t.Fatalf("downgraded user path: %q", got)
	}
	if got := defaultConfigPath(primary, filepath.Join(home, ".archon", "config.json"), legacy); got != primary {
		t.Fatalf("downgraded default: %q", got)
	}
}

func TestSystemPathOverridePrecedence(t *testing.T) {
	for _, tc := range []struct{ name, primary, archon, legacy, want string }{
		{"haligward", "~/primary.json", "~/archon.json", "~/legacy.json", "primary.json"},
		{"archon", "", "~/archon.json", "~/legacy.json", "archon.json"},
		{"legacy", "", "", "~/legacy.json", "legacy.json"},
		{"both", "~/primary.json", "~/archon.json", "~/legacy.json", "primary.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateManagerPaths(t)
			t.Setenv("HALIGWARD_SYSTEM_CONFIG", tc.primary)
			t.Setenv("ARCHON_SYSTEM_CONFIG", tc.archon)
			t.Setenv("CURATOR_SYSTEM_CONFIG", tc.legacy)
			want := filepath.Join(home, tc.want)
			if err := os.WriteFile(filepath.Join(home, "config.json"), []byte(minimal), 0600); err != nil {
				t.Fatal(err)
			}
			// An explicit absent policy must remain selected for Load to refuse it.
			if got := SystemCandidatePath(); got != want {
				t.Fatalf("candidate = %q, want %q", got, want)
			}
			if got := SystemPath(); got != want {
				t.Fatalf("path = %q, want %q", got, want)
			}
			if _, err := Load(filepath.Join(home, "config.json"), nil); !errors.Is(err, ErrConfigNotFound) || !strings.Contains(err.Error(), want) {
				t.Fatalf("absent explicit policy refusal = %v", err)
			}
			if err := os.WriteFile(want, []byte(`{"schema_version":1}`), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(filepath.Join(home, "config.json"), nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWindowsSystemDefaultMigration(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows ProgramData defaults")
	}
	isolateManagerPaths(t)
	root := t.TempDir()
	t.Setenv("ProgramData", root)
	primary, archon, legacy := filepath.Join(root, "haligward", "config.json"), filepath.Join(root, "archon", "config.json"), filepath.Join(root, "curator", "config.json")
	if got := SystemCandidatePath(); got != primary || SystemPath() != "" {
		t.Fatalf("fresh = %q", got)
	}
	if err := os.MkdirAll(filepath.Dir(legacy), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if SystemCandidatePath() != legacy || SystemPath() != legacy {
		t.Fatal("legacy policy not selected")
	}
	if err := os.MkdirAll(filepath.Dir(archon), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archon, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if SystemCandidatePath() != archon || SystemPath() != archon {
		t.Fatal("archon policy not selected")
	}
	if err := os.MkdirAll(filepath.Dir(primary), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(primary, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if SystemCandidatePath() != primary || SystemPath() != primary {
		t.Fatal("primary policy not selected")
	}
}
