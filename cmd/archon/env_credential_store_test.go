package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func credentialStoreCLIHome(t *testing.T) stubConfigSource {
	t.Helper()
	source, _ := profileHome(t)
	payload, err := json.Marshal(map[string]any{"schema_version": 2, "security_posture": "permissive", "skills_root": filepath.Join(source.cfg.Home(), "skills"), "projects": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source.path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return reloadSource(t, source)
}

// CLI aliases canonicalize only environment positions; setting/unsetting changes no home state.
func TestCredentialStoreCLIConfigRoundTrip(t *testing.T) {
	source := credentialStoreCLIHome(t)
	installCLIEnvProfile(t, source)
	if code, _, stderr := runProfile(t, source, "env", "resolve", "codex", "--repair"); code != exitOK {
		t.Fatal(stderr)
	}
	markerPath, marker, _ := cliEnvMarker(t, source, "codex_cli")
	seedPath := filepath.Join(filepath.Dir(markerPath), "config.toml")
	// Write a vendor-owned seed and a detached credential after provisioning.
	seed := []byte("model = \"test\"\n")
	if err := os.WriteFile(seedPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(filepath.Dir(markerPath), "auth.json")
	if err := os.Remove(authPath); err != nil {
		t.Fatal(err)
	}
	auth := []byte("synthetic-private-credential")
	if err := os.WriteFile(authPath, auth, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, knob := range []string{"credential_store.codex.codex", "credential_store.codex.codex_cli"} {
		if code, stdout, stderr := runProfile(t, source, "env", "config", "set", knob, "file"); code != exitOK || strings.TrimSpace(stdout) != `"file"` {
			t.Fatalf("set %s = %d %s %s", knob, code, stdout, stderr)
		}
		source = reloadSource(t, source)
		if source.cfg.Schema != 5 {
			t.Fatalf("schema = %d", source.cfg.Schema)
		}
		for _, query := range []string{"credential_store.codex.codex", "credential_store.codex.codex_cli"} {
			if code, stdout, stderr := runProfile(t, source, "env", "config", "show", query); code != exitOK || strings.TrimSpace(stdout) != `"file"` {
				t.Fatalf("show = %d %s %s", code, stdout, stderr)
			}
		}
	}
	raw, err := os.ReadFile(source.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"codex_cli": "file"`)) || bytes.Contains(raw, []byte(`"codex_cli": {`)) || !bytes.Contains(raw, []byte(`"codex": {`)) {
		t.Fatalf("wrong profile/environment normalization: %s", raw)
	}
	if code, _, stderr := runProfile(t, source, "env", "config", "unset", "credential_store.codex.codex"); code != exitOK {
		t.Fatal(stderr)
	}
	source = reloadSource(t, source)
	if code, stdout, stderr := runProfile(t, source, "env", "config", "show", "credential_store.codex.codex"); code != exitOK || strings.TrimSpace(stdout) != `"native"` {
		t.Fatalf("default = %d %s %s", code, stdout, stderr)
	}
	for path, want := range map[string][]byte{markerPath: marker, seedPath: seed, authPath: auth} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("config edit changed vendor/managed state %s: %v", filepath.Base(path), err)
		}
	}
}

// Two-segment environment selectors target machine defaults, while profile maps
// retain their identity and explicit native values override wildcard defaults.
func TestCredentialStoreCLIMachineDefaultsAndProfileCollisions(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{}}`)
	for _, tc := range []struct{ knob, value string }{
		{"credential_store.antigravity", "keychain"},
		{"credential_store.agy", "native"},
		{"credential_store.team.prod.antigravity", "native"},
		{"credential_store.*.antigravity", "file"},
		{"credential_store.*", `{"codex":"keychain","antigravity":"file"}`},
		{"credential_store.codex", `{"codex_cli":"file"}`},
	} {
		if code, _, stderr := runProfile(t, source, "env", "config", "set", tc.knob, tc.value); code != exitOK {
			t.Fatalf("set %s = %d %s", tc.knob, code, stderr)
		}
		source = reloadSource(t, source)
	}
	if source.cfg.Env.CredentialStore["*"]["antigravity"] != "file" || source.cfg.Env.CredentialStore["*"]["codex_cli"] != "keychain" {
		t.Fatalf("machine defaults = %v", source.cfg.Env.CredentialStore["*"])
	}
	if source.cfg.Env.CredentialStore["team.prod"]["antigravity"] != "native" || source.cfg.Env.CredentialStore["codex"]["codex_cli"] != "file" {
		t.Fatalf("profile overrides = %v", source.cfg.Env.CredentialStore)
	}
	for knob, want := range map[string]string{
		"credential_store.agy":                   "file",
		"credential_store.*.antigravity":         "file",
		"credential_store.team.prod.antigravity": "native",
		"credential_store.codex.codex_cli":       "file",
	} {
		code, stdout, stderr := runProfile(t, source, "env", "config", "show", knob)
		if code != exitOK || strings.TrimSpace(stdout) != `"`+want+`"` {
			t.Fatalf("show %s = %d %s %s; want %s", knob, code, stdout, stderr, want)
		}
	}
	if code, stdout, stderr := runProfile(t, source, "env", "config", "show", "credential_store.codex"); code != exitOK || !strings.Contains(stdout, `"codex_cli": "file"`) {
		t.Fatalf("profile codex map = %d %s %s", code, stdout, stderr)
	}
	if code, stdout, stderr := runProfile(t, source, "env", "config", "show", "credential_store.*"); code != exitOK || !strings.Contains(stdout, `"antigravity": "file"`) {
		t.Fatalf("wildcard map = %d %s %s", code, stdout, stderr)
	}
	if code, _, stderr := runProfile(t, source, "env", "config", "unset", "credential_store.*.antigravity"); code != exitOK {
		t.Fatalf("unset wildcard selector: %s", stderr)
	}
	source = reloadSource(t, source)
	if code, _, stderr := runProfile(t, source, "env", "config", "set", "credential_store.agy", "file"); code != exitOK {
		t.Fatalf("set shorthand selector: %s", stderr)
	}
	source = reloadSource(t, source)
	if code, _, stderr := runProfile(t, source, "env", "config", "unset", "credential_store.agy"); code != exitOK {
		t.Fatalf("unset shorthand selector: %s", stderr)
	}
	source = reloadSource(t, source)
	if code, stdout, stderr := runProfile(t, source, "env", "config", "show", "credential_store.antigravity"); code != exitOK || strings.TrimSpace(stdout) != `"native"` {
		t.Fatalf("unset default = %d %s %s", code, stdout, stderr)
	}
}

// Invalid selectors are rejected atomically beside valid canonical and alias-map controls.
func TestCredentialStoreCLIConfigRefusesMalformed(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{}}`)
	for _, tc := range []struct{ knob, value string }{
		{"credential_store", `null`},
		{"credential_store.p", `[]`},
		{"credential_store.p.codex", `auto`},
		{"credential_store.p.codex", `null`},
		{"credential_store.p.unknown", `file`},
	} {
		before, _ := os.ReadFile(source.path)
		code, stdout, stderr := runProfile(t, source, "env", "config", "set", tc.knob, tc.value)
		if code != exitFail || stdout != "" || !strings.Contains(stderr, "credential_store") {
			t.Fatalf("invalid set = %d %s %s", code, stdout, stderr)
		}
		after, _ := os.ReadFile(source.path)
		if !bytes.Equal(before, after) {
			t.Fatal("refused set changed config")
		}
	}
	if code, stdout, _ := runProfile(t, source, "env", "config", "show", "credential_store.p.unknown"); code != exitUsage || stdout != "" {
		t.Fatal("unknown environment show acquired a native default")
	}
	if code, _, stderr := runProfile(t, source, "env", "config", "set", "credential_store", `{"codex":{"codex":"file","codex_cli":"native","claude":"keychain"}}`); code != exitOK {
		t.Fatal(stderr)
	}
	source = reloadSource(t, source)
	if code, stdout, stderr := runProfile(t, source, "env", "config", "show", "credential_store.codex"); code != exitOK || strings.Contains(stdout, `"codex":`) || !strings.Contains(stdout, `"codex_cli": "native"`) || !strings.Contains(stdout, `"claude_code": "keychain"`) {
		t.Fatalf("collision/profile = %d %s %s", code, stdout, stderr)
	}
}

// Promoting a schema-1 file for this knob preserves its permissive posture;
// a failed edit does not promote it.
func TestCredentialStoreCLIPromotion(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":1,"skills_root":"x","projects":{}}`)
	before, _ := os.ReadFile(source.path)
	if code, _, _ := runProfile(t, source, "env", "config", "set", "credential_store.p.codex", "auto"); code != exitFail {
		t.Fatal("invalid selector accepted")
	}
	after, _ := os.ReadFile(source.path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed edit promoted the envelope")
	}
	if code, _, stderr := runProfile(t, source, "env", "config", "set", "credential_store.p.codex", "native"); code != exitOK {
		t.Fatal(stderr)
	}
	source = reloadSource(t, source)
	if source.cfg.Schema != 5 || source.cfg.SecurityPosture != "permissive" {
		t.Fatal("promotion changed unrelated posture")
	}
}

// Every declared Codex selector resolves through the production CLI; these
// controls validate selector routing, not the vendor's runtime behavior.
func TestCredentialStoreCLIResolveSelectors(t *testing.T) {
	for _, selection := range []string{"native", "file", "keychain"} {
		t.Run(selection, func(t *testing.T) {
			source := credentialStoreCLIHome(t)
			installCLIEnvProfile(t, source)
			if code, _, stderr := runProfile(t, source, "env", "config", "set", "credential_store.acme.codex_cli", selection); code != exitOK {
				t.Fatal(stderr)
			}
			source = reloadSource(t, source)
			if code, stdout, stderr := runProfile(t, source, "env", "resolve", "codex", "--repair"); code != exitOK || !strings.Contains(stdout, "launch-env-fragment") {
				t.Fatalf("resolve selector %s = %d %s %s", selection, code, stdout, stderr)
			}
		})
	}
}

// Antigravity resolves native to keychain on macOS and file elsewhere; explicit
// keychain and file selectors honor machine defaults and per-profile overrides.
func TestCredentialStoreCLIAntigravityDefaults(t *testing.T) {
	wantNativeSelection := "file"
	wantNativeForceFile := true
	if runtime.GOOS == "darwin" {
		wantNativeSelection = "keychain"
		wantNativeForceFile = false
	}
	for _, tc := range []struct {
		name          string
		defaultSel    string
		profileSel    string
		useShorthand  bool
		seedFile      bool
		wantSelection string
		wantForceFile bool
	}{
		{name: "platform native default", seedFile: wantNativeForceFile, wantSelection: wantNativeSelection, wantForceFile: wantNativeForceFile},
		{name: "explicit keychain shorthand", defaultSel: "keychain", useShorthand: true, wantSelection: "keychain", wantForceFile: false},
		{name: "explicit file shorthand", defaultSel: "file", useShorthand: true, seedFile: true, wantSelection: "file", wantForceFile: true},
		{name: "profile keychain overrides file default", defaultSel: "file", profileSel: "keychain", wantSelection: "keychain", wantForceFile: false},
		{name: "profile native overrides file default", defaultSel: "file", profileSel: "native", seedFile: wantNativeForceFile, wantSelection: wantNativeSelection, wantForceFile: wantNativeForceFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := credentialStoreCLIHome(t)
			installCLIEnvProfile(t, source)
			if tc.seedFile {
				token := filepath.Join(os.Getenv("HOME"), ".gemini", "antigravity-cli", "antigravity-oauth-token")
				if err := os.MkdirAll(filepath.Dir(token), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(token, []byte("synthetic-token"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.defaultSel != "" {
				knob := "credential_store.*.antigravity"
				if tc.useShorthand {
					knob = "credential_store.antigravity"
				}
				if code, _, stderr := runProfile(t, source, "env", "config", "set", knob, tc.defaultSel); code != exitOK {
					t.Fatal(stderr)
				}
				source = reloadSource(t, source)
			}
			if tc.profileSel != "" {
				if code, _, stderr := runProfile(t, source, "env", "config", "set", "credential_store.acme.antigravity", tc.profileSel); code != exitOK {
					t.Fatal(stderr)
				}
				source = reloadSource(t, source)
			}
			code, stdout, stderr := runProfile(t, source, "env", "resolve", "agy", "--repair")
			if code != exitOK {
				t.Fatalf("resolve = %d %s", code, stderr)
			}
			var fragment map[string]any
			if err := json.Unmarshal([]byte(stdout), &fragment); err != nil {
				t.Fatal(err)
			}
			store, _ := fragment["credential_store"].(map[string]any)
			if store["selection"] != tc.wantSelection {
				t.Fatalf("credential_store = %v, want %s", store, tc.wantSelection)
			}
			env, _ := fragment["env"].(map[string]any)
			if tc.wantForceFile {
				if env["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] != "true" {
					t.Fatalf("file env = %v", env)
				}
			} else if len(env) != 0 {
				t.Fatalf("keychain env = %v, want empty", env)
			}
		})
	}
}

// A valid dotted profile must remain one profile in the public selector CLI.
func TestReviewDottedCredentialProfile(t *testing.T) {
	for _, profile := range []string{"team", "team.prod"} {
		t.Run(profile, func(t *testing.T) {
			source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{}}`)
			code, stdout, stderr := runProfile(t, source, "env", "config", "set", "credential_store."+profile+".codex", "file")
			if code != exitOK {
				t.Fatalf("valid profile refused: code=%d stdout=%s stderr=%s", code, stdout, stderr)
			}
			source = reloadSource(t, source)
			code, stdout, stderr = runProfile(t, source, "env", "config", "show", "credential_store."+profile+".codex")
			if code != exitOK || strings.TrimSpace(stdout) != `"file"` {
				t.Fatalf("show=%d %s %s", code, stdout, stderr)
			}
			if code, _, stderr := runProfile(t, source, "env", "config", "unset", "credential_store."+profile+".codex"); code != exitOK {
				t.Fatal(stderr)
			}
		})
	}
}

// Read/unset must address a previously persisted valid dotted profile.
func TestReviewDottedCredentialProfileExisting(t *testing.T) {
	for _, op := range []string{"show", "unset"} {
		t.Run(op, func(t *testing.T) {
			source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{},"environments":{"credential_store":{"team.prod":{"codex_cli":"file"}}}}`)
			code, stdout, stderr := runProfile(t, source, "env", "config", op, "credential_store.team.prod.codex_cli")
			if code != exitOK || (op == "show" && strings.TrimSpace(stdout) != `"file"`) {
				t.Fatalf("existing dotted profile %s: code=%d stdout=%s stderr=%s", op, code, stdout, stderr)
			}
		})
	}
}

// Full selector paths preserve profile punctuation and case for both aliases and
// canonical IDs. Failed writes and missing unsets leave the existing map intact.
func TestCredentialStoreCLIDottedProfileRouting(t *testing.T) {
	for _, profile := range []string{"team", "team.prod", "Team..prod", "codex.prod"} {
		for _, environment := range []string{"codex", "codex_cli", "claude", "claude_code"} {
			t.Run(profile+"/"+environment, func(t *testing.T) {
				source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{},"environments":{"credential_store":{"neighbor":{"codex_cli":"keychain"}}}}`)
				knob := "credential_store." + profile + "." + environment
				canonical := "codex_cli"
				if strings.HasPrefix(environment, "claude") {
					canonical = "claude_code"
				}
				if code, stdout, stderr := runProfile(t, source, "env", "config", "set", knob, "file"); code != exitOK || strings.TrimSpace(stdout) != `"file"` {
					t.Fatalf("set = %d %s %s", code, stdout, stderr)
				}
				source = reloadSource(t, source)
				if len(source.cfg.Env.CredentialStore) != 2 || source.cfg.Env.CredentialStore[profile][canonical] != "file" || len(source.cfg.Env.CredentialStore[profile]) != 1 {
					t.Fatalf("profile or environment identity changed: %v", source.cfg.Env.CredentialStore)
				}
				before, err := os.ReadFile(source.path)
				if err != nil {
					t.Fatal(err)
				}
				for _, args := range [][]string{
					{"set", knob, "auto"},
					{"set", "credential_store." + profile + ".unknown", "file"},
					{"unset", "credential_store." + profile + ".muse"},
				} {
					if code, stdout, stderr := runProfile(t, source, append([]string{"env", "config"}, args...)...); code != exitFail || stdout != "" || !strings.Contains(stderr, "credential_store") {
						t.Fatalf("refusal = %d %s %s", code, stdout, stderr)
					}
					after, err := os.ReadFile(source.path)
					if err != nil || !bytes.Equal(before, after) {
						t.Fatal("refused edit changed selector map")
					}
				}
				for _, query := range []string{knob, "credential_store." + profile + "." + canonical} {
					if code, stdout, stderr := runProfile(t, source, "env", "config", "show", query); code != exitOK || strings.TrimSpace(stdout) != `"file"` {
						t.Fatalf("show = %d %s %s", code, stdout, stderr)
					}
				}
				if code, _, stderr := runProfile(t, source, "env", "config", "unset", knob); code != exitOK {
					t.Fatal(stderr)
				}
				source = reloadSource(t, source)
				if code, stdout, stderr := runProfile(t, source, "env", "config", "show", knob); code != exitOK || strings.TrimSpace(stdout) != `"native"` {
					t.Fatalf("default = %d %s %s", code, stdout, stderr)
				}
				if source.cfg.Env.CredentialStore["neighbor"]["codex_cli"] != "keychain" || len(source.cfg.Env.CredentialStore[profile]) != 0 {
					t.Fatal("unset changed another selector")
				}
			})
		}
	}
}

// Invalid profile operands refuse at path parsing for every command, with no
// write; valid internal dots are covered by the neighboring routing controls.
func TestCredentialStoreCLIInvalidProfileRouting(t *testing.T) {
	source := writeMachineConfig(t, `{"schema_version":5,"skills_root":"x","projects":{},"environments":{"credential_store":{"team.prod":{"codex_cli":"file"}}}}`)
	before, err := os.ReadFile(source.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{".team", "team.", "team/prod", "CON.prod", strings.Repeat("p", 129)} {
		for _, op := range []string{"set", "show", "unset"} {
			t.Run(profile+"/"+op, func(t *testing.T) {
				args := []string{"env", "config", op, "credential_store." + profile + ".codex"}
				if op == "set" {
					args = append(args, "native")
				}
				if code, stdout, stderr := runProfile(t, source, args...); code != exitUsage || stdout != "" || !strings.Contains(stderr, "credential_store profile") {
					t.Fatalf("invalid profile = %d %s %s", code, stdout, stderr)
				}
				after, err := os.ReadFile(source.path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("invalid path changed existing policy")
				}
			})
		}
	}
}
