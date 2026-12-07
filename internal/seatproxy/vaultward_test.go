package seatproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	vaultTestRef = "tools/token"
	vaultFirst   = "fixture-vault-first"
	vaultSecond  = "fixture-vault-second"
	vaultCanary  = "fixture-sensitive-broker-diagnostic"
)

func vaultTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "vw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func vaultSuccess(ns, key, value string) string {
	return fmt.Sprintf(`{"schema":"vaultward-op-broker/v1","ok":true,"data":{"namespace":%s,"key":%s,"value":%s,"version":1,"updated_at":"2026-12-07T00:00:00Z"}}`+"\n",
		jsonString(ns), jsonString(key), jsonString(value))
}

func vaultFailure(code string) string {
	return fmt.Sprintf(`{"schema":"vaultward-op-broker/v1","ok":false,"error":{"code":%s,"message":%s}}`+"\n",
		jsonString(code), jsonString(vaultCanary))
}

type vaultTestBroker struct {
	path     string
	frame    atomic.Value // string, empty to hold the connection open
	requests atomic.Int32
}

func startVaultBroker(t *testing.T, dir string) *vaultTestBroker {
	t.Helper()
	b := &vaultTestBroker{path: filepath.Join(dir, "broker.sock")}
	b.frame.Store(vaultSuccess("tools", "token", vaultFirst))
	ln, err := net.Listen("unix", b.path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { ln.Close(); <-done })
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			b.serve(t, conn)
		}
	}()
	if err := os.Chmod(b.path, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *vaultTestBroker) serve(t *testing.T, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, VaultWardMaxFrameBytes+1)).ReadString('\n')
	if len(line) == 0 && err != nil {
		return // Peer verification can close the connection before sending.
	}
	b.requests.Add(1)
	var fields map[string]string
	want := map[string]string{"schema": "vaultward-op-broker/v1", "op": "secret.get", "namespace": "tools", "key": "token"}
	if err != nil || len(line) > VaultWardMaxFrameBytes || json.Unmarshal([]byte(line), &fields) != nil || !reflect.DeepEqual(fields, want) {
		t.Error("unexpected VaultWard request")
		return
	}
	if frame := b.frame.Load().(string); frame != "" {
		io.WriteString(conn, frame)
	} else {
		io.Copy(io.Discard, conn) // Wait for the client's deadline.
	}
}

func TestVaultWardModeARotationAndLeaks(t *testing.T) {
	b := startVaultBroker(t, vaultTestDir(t))
	var expected atomic.Value
	expected.Store(vaultFirst)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := expected.Load().(string)
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+token {
			t.Error("upstream received the wrong credential")
		}
		echo := strings.TrimPrefix(auth, "Bearer ")
		if token == vaultSecond {
			echo = vaultFirst + " " + echo
		}
		w.Header().Set("X-Echo", echo)
		io.WriteString(w, echo)
	}))
	defer up.Close()
	cfg := modeATestPolicy(up.URL)
	api := &cfg.APIs[0]
	api.TokenEnv, api.VaultRef, api.VaultSocket = "", vaultTestRef, b.path
	rules, err := cfg.BuildCapabilityRules(nil)
	if err != nil {
		t.Fatal(err)
	}
	src := rules[0].Source.(*VaultWardTokenSource)
	if !reflect.DeepEqual(src.AllActiveSecrets(), []string{vaultFirst}) {
		t.Fatal("startup credential missing from scrubber history")
	}
	proxy, err := NewBroker(BrokerConfig{CapabilityRules: rules})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	checkLeaks := func(text string) {
		t.Helper()
		for _, secret := range []string{vaultFirst, vaultSecond, vaultCanary} {
			if strings.Contains(text, secret) {
				t.Fatal("sensitive value escaped")
			}
		}
	}
	request := func(status int, wantEcho string) {
		t.Helper()
		req := httptest.NewRequest("GET", "http://127.0.0.1/axiloom/v1/hooks/test", nil)
		req.Header.Set("Authorization", "Bearer "+modeATestMacro)
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		checkLeaks(rec.Body.String())
		checkLeaks(fmt.Sprint(rec.Header()))
		events := proxy.AuditEvents()
		checkLeaks(fmt.Sprint(events))
		if rec.Code != status || len(events) == 0 || events[len(events)-1].Status != status {
			t.Fatalf("unexpected HTTP or audit status, wanted %d", status)
		}
		if status == http.StatusOK && (rec.Header().Get("X-Echo") != wantEcho || rec.Body.String() != wantEcho) {
			t.Fatal("expected scrubbed echoes in header and body")
		}
	}
	request(200, redactedMarker)
	b.frame.Store(vaultSuccess("tools", "token", vaultSecond))
	if value, err := src.Refresh(context.Background()); err != nil || value != vaultSecond {
		t.Fatal("rotation failed")
	}
	expected.Store(vaultSecond)
	request(200, redactedMarker+" "+redactedMarker)
	if b.requests.Load() != 2 {
		t.Fatal("cached token lookup contacted broker")
	}

	for _, frame := range []string{vaultFailure("custody_unavailable"), "{" + vaultCanary + "\n"} {
		b.frame.Store(frame)
		value, err := src.Refresh(context.Background())
		if err == nil || value != "" {
			t.Fatal("invalid refresh succeeded")
		}
		checkLeaks(err.Error())
		if !reflect.DeepEqual(src.AllActiveSecrets(), []string{vaultFirst, vaultSecond}) {
			t.Fatal("failed refresh discarded scrubber history")
		}
		request(502, "")
	}
}

func TestVaultWardRepoPoliciesAndSocketResolution(t *testing.T) {
	home := vaultTestDir(t)
	dir := filepath.Join(home, ".vaultward-pq")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := startVaultBroker(t, dir)
	for _, tc := range []struct {
		name, explicit, env, home string
	}{
		{"explicit", b.path, "unused", "unused"},
		{"environment", "", b.path, "unused"},
		{"home", "", "", home},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{VaultWardBrokerSockEnv: tc.env, "HOME": tc.home}
			cfg := PolicyConfig{SeatID: "seat",
				GitHub: &GitHubPolicySpec{Repos: []string{"org/repo"}, VaultRef: vaultTestRef, VaultSocket: tc.explicit},
				GitLab: &GitLabPolicySpec{Repos: []string{"group/project"}, VaultRef: vaultTestRef, VaultSocket: tc.explicit}}
			rules, err := cfg.BuildCapabilityRules(func(key string) string { return env[key] })
			if err != nil {
				t.Fatal(err)
			}
			if len(rules) != 4 {
				t.Fatal("missing repository rules")
			}
			for _, r := range rules {
				token, err := r.Source.Token(context.Background())
				if err != nil || token != vaultFirst || !strings.HasPrefix(r.Provider, r.Source.Name()+"_") {
					t.Fatal("unexpected repository token source")
				}
			}
		})
	}
	for _, path := range []string{"relative", " /tmp/socket", "/tmp/socket ", "/tmp/\x00socket"} {
		if _, err := ResolveVaultSocketPath("", func(string) string { return path }); err == nil {
			t.Error("accepted invalid broker socket from environment")
		}
	}
	if _, err := ResolveVaultSocketPath("", func(string) string { return "" }); err == nil {
		t.Error("injected empty lookupEnv must fail closed instead of falling back to OS HOME")
	}
}

func TestVaultWardRefGrammar(t *testing.T) {
	part := strings.Repeat("0", 64)
	for _, ref := range []string{"a/b", "0.a-b_c/d_0.2-3", part + "/" + part} {
		ns, key, err := ParseVaultRef(ref)
		if err != nil || ns+"/"+key != ref {
			t.Error("valid reference refused")
		}
	}
	for _, ref := range []string{"", "noslash", "a/b/c", "/a", "b/", "A/k", "n/K", ".a/k", "n/-k", "n/..", "n/k..y",
		part + "x/k", "n/" + part + "x", " a/b", "a/b ", "n/k\x00", "n/k\ny"} {
		ns, key, err := ParseVaultRef(ref)
		if err == nil || ns != "" || key != "" {
			t.Error("invalid reference accepted")
		}
	}
}

func TestVaultWardPolicyValidation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	for _, provider := range []string{"github", "gitlab", "apis"} {
		for _, tc := range []struct{ field, value string }{
			{"token_file", "fixture.tok"}, {"token_env", "TOKEN"}, {"app_id", "1"}, {"installation_id", "42"},
			{"app_key_file", "key.pem"}, {"app_api_base_url", "https://api.github.com"}, {"app_permissions", "contents"},
			{"socket_only", "/fixture.sock"}, {"vault_ref", "n/.."}, {"vault_socket", "relative"},
			{"vault_socket", " /fixture.sock"}, {"vault_socket", "/fixture.sock "}, {"vault_socket", "/fixture.sock\x00"},
		} {
			if (strings.HasPrefix(tc.field, "app_") || tc.field == "installation_id") && provider != "github" {
				continue
			}
			t.Run(provider+"/"+tc.field, func(t *testing.T) {
				spec := map[string]any{"vault_ref": vaultTestRef}
				switch tc.field {
				case "socket_only":
					delete(spec, "vault_ref")
					spec["vault_socket"] = tc.value
				case "app_permissions":
					spec["app_permissions"] = map[string]string{"contents": "read"}
				default:
					spec[tc.field] = tc.value
				}
				input := map[string]any{"seat_id": "seat", provider: spec}
				if provider == "apis" {
					input[provider] = []map[string]any{spec}
				}
				raw, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				_, loadErr := LoadPolicyConfig(file)
				var cfg PolicyConfig
				if err := json.Unmarshal(raw, &cfg); err != nil {
					t.Fatal(err)
				}
				_, buildErr := cfg.BuildCapabilityRules(func(string) string {
					t.Fatal("validation accessed credential environment")
					return ""
				})
				if loadErr == nil || buildErr == nil || buildErr.Error() != loadErr.Error() {
					t.Fatal("load and build must both reject invalid VaultWard policy before materialization")
				}
			})
		}
	}
	// Valid references can be loaded before the broker is installed.
	raw := `{"seat_id":"seat","apis":[{"provider":"axiloom","vault_ref":"tools/token","vault_socket":"/missing.sock"}]}`
	if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyConfig(file); err != nil {
		t.Fatal(err)
	}
}

func TestVaultWardSocketHardening(t *testing.T) {
	for _, tc := range []string{"relative", "symlink_socket", "symlink_parent", "regular", "socket_0660", "socket_0640", "parent_0750"} {
		t.Run(tc, func(t *testing.T) {
			dir := vaultTestDir(t)
			b := startVaultBroker(t, dir)
			path := b.path
			var err error
			switch tc {
			case "relative":
				path = "broker.sock"
			case "symlink_socket":
				path = filepath.Join(dir, "alias")
				err = os.Symlink(b.path, path)
			case "symlink_parent":
				link := filepath.Join(vaultTestDir(t), "alias")
				err = os.Symlink(dir, link)
				path = filepath.Join(link, "broker.sock")
			case "regular":
				path = filepath.Join(dir, "file")
				err = os.WriteFile(path, []byte{}, 0o600)
			case "socket_0660":
				err = os.Chmod(path, 0o660)
			case "socket_0640":
				err = os.Chmod(path, 0o640)
			case "parent_0750":
				err = os.Chmod(dir, 0o750)
			}
			if err != nil {
				t.Fatal(err)
			}
			if src, err := NewVaultWardTokenSource("api", vaultTestRef, path, nil); err == nil || src != nil || b.requests.Load() != 0 {
				t.Fatal("untrusted socket accepted")
			}
		})
	}
}

func TestVaultWardRefreshAuthenticatesBeforeWriting(t *testing.T) {
	for _, check := range []string{"peer_uid", "changed_inode", "changed_permissions", "parent_permissions"} {
		t.Run(check, func(t *testing.T) {
			dir := vaultTestDir(t)
			b := startVaultBroker(t, dir)
			src, err := NewVaultWardTokenSource("api", vaultTestRef, b.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch check {
			case "peer_uid":
				src.peerUID = func(*net.UnixConn) (uint32, error) { return uint32(os.Geteuid()) + 1, nil }
			case "changed_inode":
				other := startVaultBroker(t, vaultTestDir(t))
				src.peerUID = func(conn *net.UnixConn) (uint32, error) {
					if err := os.Rename(other.path, b.path); err != nil {
						t.Fatal(err)
					}
					return peerUID(conn)
				}
			case "changed_permissions":
				src.peerUID = func(conn *net.UnixConn) (uint32, error) {
					if err := os.Chmod(b.path, 0o640); err != nil {
						t.Fatal(err)
					}
					return peerUID(conn)
				}
			case "parent_permissions":
				if err := os.Chmod(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if value, err := src.Refresh(context.Background()); err == nil || value != "" || b.requests.Load() != 1 {
				t.Fatal("refresh failed to authenticate socket before sending request")
			}
		})
	}
}

func TestVaultWardWireRefusals(t *testing.T) {
	b := startVaultBroker(t, vaultTestDir(t))
	good := vaultSuccess("tools", "token", vaultFirst)
	for _, tc := range []struct{ name, frame, code string }{
		{"missing_secret", vaultFailure("secret_not_found"), "secret_not_found"},
		{"unknown_code", vaultFailure(vaultCanary), "unknown_error"},
		{"oversize", strings.TrimSuffix(good, "\n") + strings.Repeat(" ", VaultWardMaxFrameBytes-len(good)+1) + "\n", "frame_too_large"},
		{"no_newline", strings.TrimSuffix(good, "\n"), ""},
		{"empty", "\n", ""},
		{"unknown_field", strings.Replace(good, `"ok":true`, `"ok":true,"extra":null`, 1), ""},
		{"unknown_data_field", strings.Replace(good, `"key":`, `"extra":false,"key":`, 1), ""},
		{"trailing_json", strings.TrimSuffix(good, "\n") + " {}\n", ""},
		{"wrong_schema", strings.Replace(good, "/v1", "/v2", 1), ""},
		{"wrong_case_key", strings.Replace(good, `"schema"`, `"SCHEMA"`, 1), ""},
		{"duplicate_ok_key", strings.Replace(good, `"ok":true`, `"ok":false,"ok":true`, 1), ""},
		{"duplicate_data_key", strings.Replace(good, `"value":`, `"value":"x","value":`, 1), ""},
		{"ok_true_with_error", strings.Replace(good, `"ok":true`, `"ok":true,"error":{"code":"internal_error","message":"m"}`, 1), ""},
		{"ok_false_without_error", `{"schema":"vaultward-op-broker/v1","ok":false}` + "\n", ""},
		{"ok_false_with_data", `{"schema":"vaultward-op-broker/v1","ok":false,"data":{"namespace":"tools","key":"token","value":"x","version":1,"updated_at":"2026-12-07T00:00:00Z"},"error":{"code":"internal_error","message":"m"}}` + "\n", ""},
		{"missing_version", `{"schema":"vaultward-op-broker/v1","ok":true,"data":{"namespace":"tools","key":"token","value":"x","updated_at":"2026-12-07T00:00:00Z"}}` + "\n", ""},
		{"zero_version", strings.Replace(good, `"version":1`, `"version":0`, 1), ""},
		{"missing_updated_at", `{"schema":"vaultward-op-broker/v1","ok":true,"data":{"namespace":"tools","key":"token","value":"x","version":1}}` + "\n", ""},
		{"bad_updated_at", strings.Replace(good, `"2026-12-07T00:00:00Z"`, `"not-rfc3339"`, 1), ""},
		{"missing_ok", strings.Replace(good, `"ok":true,`, "", 1), ""},
		{"nil_data", `{"schema":"vaultward-op-broker/v1","ok":true,"data":null}` + "\n", ""},
		{"wrong_namespace", vaultSuccess("other", "token", vaultFirst), ""},
		{"wrong_key", vaultSuccess("tools", "other", vaultFirst), ""},
		{"empty_value", vaultSuccess("tools", "token", ""), ""},
		{"blank_value", vaultSuccess("tools", "token", " \t "), ""},
		{"leading_space_value", vaultSuccess("tools", "token", " "+vaultFirst), ""},
		{"trailing_space_value", vaultSuccess("tools", "token", vaultFirst+" "), ""},
		{"tab_value", vaultSuccess("tools", "token", "a\tb"), ""},
		{"c0_control_value", vaultSuccess("tools", "token", "a\x01b"), ""},
		{"del_control_value", vaultSuccess("tools", "token", "a\x7fb"), ""},
		{"oversize_value", vaultSuccess("tools", "token", strings.Repeat("a", VaultWardMaxSecretBytes+1)), ""},
		{"cr_value", vaultSuccess("tools", "token", "a\rb"), ""},
		{"lf_value", vaultSuccess("tools", "token", "a\nb"), ""},
		{"nul_value", vaultSuccess("tools", "token", "a\x00b"), ""},
		{"invalid_utf8", strings.Replace(good, vaultFirst, "\xff", 1), ""},
		{"malformed", "{" + vaultCanary + "\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.frame.Store(tc.frame)
			src, err := NewVaultWardTokenSource("api", vaultTestRef, b.path, nil)
			if err == nil || src != nil {
				t.Fatal("invalid response accepted at startup")
			}
			if strings.Contains(err.Error(), vaultCanary) || strings.Contains(err.Error(), vaultFirst) || !strings.Contains(err.Error(), tc.code) {
				t.Fatal("broker error was not sanitized correctly")
			}
		})
	}
	// Both limits include their upper bound, and the frame includes its LF.
	value := strings.Repeat("a", VaultWardMaxSecretBytes)
	maxValue := vaultSuccess("tools", "token", value)
	b.frame.Store(strings.TrimSuffix(maxValue, "\n") + strings.Repeat(" ", VaultWardMaxFrameBytes-len(maxValue)) + "\n")
	src, err := NewVaultWardTokenSource("api", vaultTestRef, b.path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := src.Token(context.Background()); err != nil || got != value {
		t.Fatal("limit-sized credential refused")
	}
}

func TestVaultWardRefreshDeadlines(t *testing.T) {
	for _, limit := range []string{"source", "context"} {
		t.Run(limit, func(t *testing.T) {
			b := startVaultBroker(t, vaultTestDir(t))
			src, err := NewVaultWardTokenSource("api", vaultTestRef, b.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if limit == "source" {
				src.timeout = 100 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			b.frame.Store("")
			start := time.Now()
			if value, err := src.Refresh(ctx); err == nil || value != "" || time.Since(start) >= 2*time.Second {
				t.Fatal("hung broker exceeded deadline or returned a credential")
			}
		})
	}
}

func TestVaultWardBoundedRotationHistory(t *testing.T) {
	b := startVaultBroker(t, vaultTestDir(t))
	src, err := NewVaultWardTokenSource("api", vaultTestRef, b.path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"fixture-b", "fixture-c", "fixture-d", vaultFirst, vaultSecond} {
		b.frame.Store(vaultSuccess("tools", "token", token))
		if _, err := src.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"fixture-c", "fixture-d", vaultFirst, vaultSecond}
	if !reflect.DeepEqual(src.AllActiveSecrets(), want) {
		t.Fatal("expected the four most recently active credentials")
	}
}

func TestVaultWardTokenNotBlockedBySlowRefresh(t *testing.T) {
	b := startVaultBroker(t, vaultTestDir(t))
	src, err := NewVaultWardTokenSource("api", vaultTestRef, b.path, nil)
	if err != nil {
		t.Fatal(err)
	}
	src.timeout = 250 * time.Millisecond
	b.frame.Store("") // hang refresh until timeout
	done := make(chan error, 1)
	go func() {
		_, rerr := src.Refresh(context.Background())
		done <- rerr
	}()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	tok, err := src.Token(context.Background())
	if err != nil || tok != vaultFirst || time.Since(start) >= 100*time.Millisecond {
		t.Fatalf("Token() stalled or failed during in-flight Refresh: tok=%q err=%v elapsed=%v", tok, err, time.Since(start))
	}
	if <-done == nil {
		t.Fatal("expected hung refresh to fail on timeout")
	}
}
