package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/envfragment"
	"github.com/relux-works/haligward/internal/envregistry"
)

func TestAntigravityCLIResolveAliasAndFormatBoundaries(t *testing.T) {
	source, _ := profileHome(t)
	writeNativeCredentials(t)
	pkg := t.TempDir()
	writeContextPackage(t, pkg, "acme", "1.0.0", "hello\n")
	if code, _, stderr := runProfile(t, source, "profile", "install", pkg); code != exitOK {
		t.Fatalf("install stderr:\n%s", stderr)
	}
	setEnvTestCurrent(t, source, "acme")

	// Resolve via the agy alias normalizes to canonical antigravity and emits v7.
	code, stdout, stderr := runProfile(t, source, "env", "resolve", "agy", "--repair")
	if code != exitOK {
		t.Fatalf("resolve agy --repair = %d\nstderr:\n%s", code, stderr)
	}
	var frag map[string]any
	if err := json.Unmarshal([]byte(stdout), &frag); err != nil {
		t.Fatalf("fragment is not JSON: %v\nstdout:\n%s", err, stdout)
	}
	if frag["fragment"] != envfragment.VersionV7 {
		t.Fatalf("fragment version = %v, want %s", frag["fragment"], envfragment.VersionV7)
	}
	if frag["environment"] != envregistry.Antigravity {
		t.Fatalf("environment = %v, want %s", frag["environment"], envregistry.Antigravity)
	}
	homeObj, _ := frag["home"].(map[string]any)
	homePath, _ := homeObj["path"].(string)
	if homeObj["transport"] != "flag" || filepath.Base(homePath) != envregistry.Antigravity {
		t.Fatalf("unexpected home object: %v", homeObj)
	}
	if _, err := os.Stat(filepath.Join(homePath, "config", "AGENTS.md")); err != nil {
		t.Fatalf("config/AGENTS.md missing: %v", err)
	}

	// Canonical bare resolve matches alias bytes.
	code2, canonicalOut, stderr2 := runProfile(t, source, "env", "resolve", envregistry.Antigravity)
	if code2 != exitOK {
		t.Fatalf("resolve antigravity = %d\nstderr:\n%s", code2, stderr2)
	}
	if canonicalOut != stdout {
		t.Fatalf("canonical fragment differs from alias output:\ncanonical:\n%s\nalias:\n%s", canonicalOut, stdout)
	}

	// --format env and --format shell must fail closed with 0 stdout bytes.
	for _, format := range []string{"env", "shell"} {
		fCode, fOut, fErr := runProfile(t, source, "env", "resolve", "agy", "--format", format)
		if fCode == exitOK {
			t.Fatalf("--format %s unexpectedly succeeded\nstdout:\n%s", format, fOut)
		}
		if len(fOut) != 0 {
			t.Fatalf("--format %s wrote %d stdout bytes, want 0:\n%s", format, len(fOut), fOut)
		}
		if !strings.Contains(fErr, envregistry.DiagFlagHomeUnsupported) {
			t.Fatalf("--format %s stderr = %q, want %s", format, fErr, envregistry.DiagFlagHomeUnsupported)
		}
	}
}

func TestAntigravityNativeRunPassesGeminiDirFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell stub for agy")
	}
	source, home := profileHome(t)
	writeNativeCredentials(t)
	pkg := t.TempDir()
	writeContextPackage(t, pkg, "acme", "1.0.0", "hello\n")
	if code, _, stderr := runProfile(t, source, "profile", "install", pkg); code != exitOK {
		t.Fatalf("install stderr:\n%s", stderr)
	}
	setEnvTestCurrent(t, source, "acme")

	bin := t.TempDir()
	stub := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 1.5.21; exit 0; fi\nprintf 'ARG=%s\\n' \"$@\"\nprintf 'FORCE_FILE=%s\\n' \"$AGY_CLI_FORCE_FILE_TOKEN_STORAGE\"\n"
	if err := os.WriteFile(filepath.Join(bin, "agy"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	wantForceFile := "true"
	if runtime.GOOS == "darwin" {
		wantForceFile = ""
	}
	wantHome := filepath.Join(home, "environments", "acme", envregistry.Antigravity)
	for _, operand := range []string{envregistry.Antigravity, "agy"} {
		t.Run(operand, func(t *testing.T) {
			code, stdout, stderr := runProfile(t, source, "run", operand, "--profile", "acme", "--", "conversations", "list")
			if code != exitOK {
				t.Fatalf("run %s = %d\nstderr:\n%s", operand, code, stderr)
			}
			if strings.Contains(stdout, "--user-data-dir") {
				t.Fatalf("run %s passed forbidden --user-data-dir:\n%s", operand, stdout)
			}
			want := "ARG=--gemini_dir\nARG=" + wantHome + "\nARG=conversations\nARG=list\nFORCE_FILE=" + wantForceFile + "\n"
			if stdout != want {
				t.Fatalf("run %s stdout:\n%s\nwant:\n%s", operand, stdout, want)
			}
		})
	}
}
