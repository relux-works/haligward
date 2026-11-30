package globalbins

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUserBinMigrationPrecedence(t *testing.T) {
	if UserBinEnv != "HALIGWARD_GLOBAL_USER_BIN" || ArchonUserBinEnv != "ARCHON_GLOBAL_USER_BIN" || LegacyUserBinEnv != "CURATOR_GLOBAL_USER_BIN" {
		t.Fatal("override names changed")
	}
	for _, tc := range []struct {
		name                      string
		haligward, archon, legacy bool
		want                      string
	}{
		{"haligward", true, true, true, "haligward"}, {"archon", false, true, true, "archon"}, {"legacy", false, false, true, "legacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			haligward, archon, legacy := filepath.Join(home, "haligward"), filepath.Join(home, "archon"), filepath.Join(home, "legacy")
			for _, bin := range []string{haligward, archon, legacy} {
				if err := os.Mkdir(bin, 0700); err != nil {
					t.Fatal(err)
				}
			}
			env := map[string]string{"PATH": haligward + string(os.PathListSeparator) + archon + string(os.PathListSeparator) + legacy}
			if tc.haligward {
				env[UserBinEnv] = haligward
			}
			if tc.archon {
				env[ArchonUserBinEnv] = archon
			}
			if tc.legacy {
				env[LegacyUserBinEnv] = legacy
			}
			manager := filepath.Join(home, "manager")
			want := filepath.Join(home, tc.want)
			got := Select(manager, runtime.GOOS, env, home)
			if got.Path != want || !got.Explicit || got.Warning != "" {
				t.Fatalf("selection = %+v, want %q", got, want)
			}
			staged, err := StageForwarding(t.TempDir(), manager, map[string]bool{}, runtime.GOOS, env, home)
			if err != nil || staged.Path != want {
				t.Fatalf("staged = %+v, %v", staged, err)
			}
			// Nil environment reads the real process overrides too.
			t.Setenv("PATH", env["PATH"])
			t.Setenv(UserBinEnv, env[UserBinEnv])
			t.Setenv(ArchonUserBinEnv, env[ArchonUserBinEnv])
			t.Setenv(LegacyUserBinEnv, env[LegacyUserBinEnv])
			if actual := Select(manager, runtime.GOOS, nil, home); actual != got {
				t.Fatalf("process = %+v, injected = %+v", actual, got)
			}
		})
	}
}

func TestUserBinMigrationRefusals(t *testing.T) {
	for _, key := range []string{UserBinEnv, ArchonUserBinEnv, LegacyUserBinEnv} {
		for _, reason := range []string{"protected", "outside home", "off PATH", "not writable"} {
			t.Run(key+"/"+reason, func(t *testing.T) {
				home := t.TempDir()
				bin, path := filepath.Join(home, "bin"), filepath.Join(home, "bin")
				switch reason {
				case "protected":
					bin = filepath.Join(home, ".haligward", "bin")
					path = bin
				case "outside home":
					bin = t.TempDir()
					path = bin
				case "off PATH":
					path = ""
				case "not writable":
					if err := os.WriteFile(bin, []byte("file"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				env := map[string]string{"PATH": path, key: bin}
				// A bad primary must refuse even if a safe legacy bin is available.
				if key == UserBinEnv {
					env[LegacyUserBinEnv] = filepath.Join(home, "safe")
				}
				got := Select(filepath.Join(home, "manager"), runtime.GOOS, env, home)
				if got.Path != "" || got.Explicit || !strings.Contains(got.Warning, key) {
					t.Fatalf("refusal = %+v", got)
				}
			})
		}
	}
	if warning := Select(t.TempDir(), runtime.GOOS, map[string]string{}, t.TempDir()).Warning; !strings.Contains(warning, UserBinEnv) {
		t.Fatalf("guidance = %q", warning)
	}
}

func TestDisallowedManagerHomes(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".haligward", ".archon", ".curator", ".HALIGWARD", ".ARCHON"} {
		protected := filepath.Join(root, name, "bin")
		if !disallowed(protected, filepath.Join(root, "manager"), runtime.GOOS) {
			t.Fatalf("admitted %q", protected)
		}
	}
	safe := filepath.Join(root, "archon-tools", "bin")
	if disallowed(safe, filepath.Join(root, "manager"), runtime.GOOS) {
		t.Fatal("rejected unrelated user bin")
	}
	protected := filepath.Join(root, ".archon", "bin")
	if err := os.MkdirAll(protected, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(protected, alias); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if !disallowed(alias, filepath.Join(root, "manager"), runtime.GOOS) {
		t.Fatal("symlink bypassed protected home")
	}
}
