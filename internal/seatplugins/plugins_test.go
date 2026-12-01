package seatplugins_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatplugins"
	"github.com/relux-works/haligward/internal/seatprobe"
)

type mockRunner struct {
	calls []seatprobe.ExecSpec
	fn    func(spec seatprobe.ExecSpec) seatprobe.ExecResult
}

func (m *mockRunner) Run(_ context.Context, spec seatprobe.ExecSpec) seatprobe.ExecResult {
	m.calls = append(m.calls, spec)
	if m.fn != nil {
		return m.fn(spec)
	}
	return seatprobe.ExecResult{ExitCode: 0}
}

func TestGitHubPluginPlanProvisionIdempotencyVerifyRevoke(t *testing.T) {
	seatHome := filepath.Join(t.TempDir(), "fleettest")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		User:    "fleettest",
		Home:    seatHome,
		Plugins: &seatprobe.SeatPluginsConfig{
			GitHub: &seatprobe.GitHostPluginConfig{
				Repos:  []string{"example-org/sample-repo"},
				Access: seatprobe.PluginAccessReadOnly,
				Clone:  true,
			},
		},
	}.WithDefaults()

	// 1. Dry-run executes zero commands and omits --allow-write for read_only.
	dryRunner := &mockRunner{}
	ghDry := seatplugins.NewGitHubPlugin(seatplugins.Runtime{Runner: dryRunner})
	dryRep, err := ghDry.Provision(context.Background(), cfg, false)
	if err != nil || !dryRep.OK || dryRep.Applied {
		t.Fatalf("dry-run failed: err=%v rep=%+v", err, dryRep)
	}
	if len(dryRunner.calls) != 0 {
		t.Fatalf("dry-run must execute 0 commands, got %d", len(dryRunner.calls))
	}
	renderedDry := seatplugins.RenderPluginReports([]seatplugins.PluginReport{dryRep})
	if strings.Contains(renderedDry, "--allow-write") || !strings.Contains(renderedDry, "deploy-key add") {
		t.Fatalf("unexpected read_only plan:\n%s", renderedDry)
	}

	// Verify read_write adds --allow-write.
	rwCfg := cfg
	rwPlugin := *cfg.Plugins.GitHub
	rwPlugin.Access = seatprobe.PluginAccessReadWrite
	rwCfg.Plugins = &seatprobe.SeatPluginsConfig{GitHub: &rwPlugin}
	rwPlan := seatplugins.RenderPluginReports([]seatplugins.PluginReport{ghDry.Plan(rwCfg)})
	if !strings.Contains(rwPlan, "--allow-write") {
		t.Fatalf("expected --allow-write for read_write:\n%s", rwPlan)
	}

	// 2. Apply generates ED25519 keypair, writes ssh config, registers deploy key via SUDO_USER, clones repo.
	addedKey := false
	cloned := false
	runner := &mockRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := spec.Binary + " " + strings.Join(spec.Args, " ")
			switch {
			case strings.Contains(joined, "ssh-keygen"):
				keyFile := spec.Args[len(spec.Args)-1]
				_ = os.WriteFile(keyFile, []byte("PRIVATE-KEY-STUB\n"), 0o600)
				_ = os.WriteFile(keyFile+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestSeatKey haligward-seat:fleettest:github\n"), 0o644)
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, "deploy-key list"):
				if addedKey {
					return seatprobe.ExecResult{
						ExitCode: 0,
						Stdout:   `[{"id":98765,"title":"haligward-seat:fleettest:github","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestSeatKey","readOnly":true}]`,
					}
				}
				return seatprobe.ExecResult{ExitCode: 0, Stdout: `[]`}
			case strings.Contains(joined, "deploy-key add"):
				// Must NOT include --allow-write for read_only and must run via sudo -u realop when euid==0.
				if strings.Contains(joined, "--allow-write") {
					return seatprobe.ExecResult{ExitCode: 1, Stderr: "unexpected --allow-write"}
				}
				if spec.Binary != "sudo" || !strings.Contains(joined, "-u realop -H") {
					return seatprobe.ExecResult{ExitCode: 1, Stderr: "expected operator drop via sudo -u realop -H"}
				}
				addedKey = true
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, `test -d "$1/.git"`):
				if cloned {
					return seatprobe.ExecResult{ExitCode: 0}
				}
				return seatprobe.ExecResult{ExitCode: 1}
			case strings.Contains(joined, "git clone"):
				cloned = true
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, "git ls-remote"):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "deadbeef\tHEAD\n"}
			default:
				return seatprobe.ExecResult{ExitCode: 0}
			}
		},
	}

	rt := seatplugins.Runtime{
		Runner:   runner,
		SudoUser: "realop",
		GetEUID:  func() int { return 0 },
	}
	gh := seatplugins.NewGitHubPlugin(rt)
	rep, err := gh.Provision(context.Background(), cfg, true)
	if err != nil || !rep.OK || !rep.Applied {
		t.Fatalf("GitHub Provision failed: err=%v rep=%+v", err, rep)
	}

	// Verify ~/.ssh/config written with IdentitiesOnly yes and per-seat key path.
	sshCfgBytes, err := os.ReadFile(filepath.Join(seatHome, ".ssh", "config"))
	if err != nil {
		t.Fatalf("reading seat ssh config: %v", err)
	}
	sshCfg := string(sshCfgBytes)
	if !strings.Contains(sshCfg, "IdentitiesOnly yes") || !strings.Contains(sshCfg, "haligward_github_ed25519") {
		t.Fatalf("unexpected seat ssh config:\n%s", sshCfg)
	}

	// Verify persisted key_id in .haligward-seat-plugins.json.
	st, err := seatplugins.LoadPluginState(seatHome, "fleettest", nil)
	if err != nil {
		t.Fatalf("LoadPluginState err = %v", err)
	}
	if len(st.Plugins["github"].DeployKeys) != 1 || st.Plugins["github"].DeployKeys[0].KeyID != "98765" {
		t.Fatalf("expected persisted key_id=98765, got %+v", st.Plugins["github"])
	}

	// 3. Idempotent second Provision skips ssh-keygen and skips deploy-key add, runs git fetch.
	rep2, err := gh.Provision(context.Background(), cfg, true)
	if err != nil || !rep2.OK {
		t.Fatalf("idempotent GitHub Provision failed: err=%v rep=%+v", err, rep2)
	}
	sawKeySkip, sawAddSkip, sawFetch := false, false, false
	for _, s := range rep2.Steps {
		if s.Name == "ensure_ssh_keypair" && s.Status == "skipped" {
			sawKeySkip = true
		}
		if s.Name == "deploy_key_add:example-org/sample-repo" && s.Status == "skipped" {
			sawAddSkip = true
		}
		if s.Name == "git_fetch:example-org/sample-repo" && s.Status == "applied" {
			sawFetch = true
		}
	}
	if !sawKeySkip || !sawAddSkip || !sawFetch {
		t.Fatalf("expected idempotent skips + git fetch, got steps=%+v", rep2.Steps)
	}

	// 4. Verify checks keypair, ssh config, git ls-remote, and clone check as seat user.
	vrep, err := gh.Verify(context.Background(), cfg)
	if err != nil || !vrep.OK {
		t.Fatalf("GitHub Verify failed: err=%v rep=%+v", err, vrep)
	}

	// 5. Revoke deletes registered deploy key 98765 and clears persisted plugin state.
	rrep, err := gh.Revoke(context.Background(), cfg, true)
	if err != nil || !rrep.OK {
		t.Fatalf("GitHub Revoke failed: err=%v rep=%+v", err, rrep)
	}
	sawDelete := false
	for _, c := range runner.calls {
		j := c.Binary + " " + strings.Join(c.Args, " ")
		if strings.Contains(j, "deploy-key delete 98765 -R example-org/sample-repo") {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Fatalf("expected gh repo deploy-key delete 98765 call")
	}
	stAfter, _ := seatplugins.LoadPluginState(seatHome, "fleettest", nil)
	if _, ok := stAfter.Plugins["github"]; ok {
		t.Fatalf("expected github plugin state cleared after revoke, got %+v", stAfter.Plugins)
	}
}

func TestGitLabPluginURLEncodingCanPushRevokeAndSecretRedaction(t *testing.T) {
	seatHome := filepath.Join(t.TempDir(), "fleettest")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}
	// Pre-populate a GitHub stanza in .ssh/config to confirm GitLab preserves it.
	if _, err := seatplugins.UpsertSeatSSHConfig(seatHome, "github", "github.com", filepath.Join(seatHome, ".ssh", "haligward_github_ed25519")); err != nil {
		t.Fatal(err)
	}

	cfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		User:    "fleettest",
		Home:    seatHome,
		Plugins: &seatprobe.SeatPluginsConfig{
			GitLab: &seatprobe.GitHostPluginConfig{
				Host:   "git.example.test",
				Repos:  []string{"corp-a/platform/service"},
				Access: seatprobe.PluginAccessReadOnly,
				Clone:  false,
			},
		},
	}.WithDefaults()

	wantEndpoint := "projects/corp-a%2Fplatform%2Fservice/deploy_keys"
	var sawPost, sawCanPushFalse, sawDelete bool
	runner := &mockRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := spec.Binary + " " + strings.Join(spec.Args, " ")
			switch {
			case strings.Contains(joined, "ssh-keygen"):
				keyFile := spec.Args[len(spec.Args)-1]
				_ = os.WriteFile(keyFile, []byte("PRIVATE-KEY-STUB\n"), 0o600)
				_ = os.WriteFile(keyFile+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGitLabSeatKey haligward-seat:fleettest:gitlab\n"), 0o644)
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, "--method GET") && strings.Contains(joined, wantEndpoint):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: `[]`}
			case strings.Contains(joined, "--method POST") && strings.Contains(joined, wantEndpoint):
				sawPost = true
				if strings.Contains(joined, "can_push=false") && strings.Contains(joined, "--hostname git.example.test") {
					sawCanPushFalse = true
				}
				return seatprobe.ExecResult{ExitCode: 0, Stdout: `{"id":4242,"title":"haligward-seat:fleettest:gitlab","can_push":false}`}
			case strings.Contains(joined, "--method DELETE") && strings.Contains(joined, wantEndpoint+"/4242"):
				sawDelete = true
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, "git ls-remote"):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "cafebabe\tHEAD\n"}
			default:
				return seatprobe.ExecResult{ExitCode: 0}
			}
		},
	}

	gl := seatplugins.NewGitLabPlugin(seatplugins.Runtime{Runner: runner, GetEUID: func() int { return 501 }})
	rep, err := gl.Provision(context.Background(), cfg, true)
	if err != nil || !rep.OK {
		t.Fatalf("GitLab Provision failed: err=%v rep=%+v", err, rep)
	}
	if !sawPost || !sawCanPushFalse {
		t.Fatalf("expected URL-encoded POST %s with can_push=false and --hostname git.example.test", wantEndpoint)
	}

	// Verify both github and gitlab stanzas coexist in ~/.ssh/config.
	sshCfgBytes, _ := os.ReadFile(filepath.Join(seatHome, ".ssh", "config"))
	sshCfg := string(sshCfgBytes)
	if !strings.Contains(sshCfg, "Host github.com") || !strings.Contains(sshCfg, "Host git.example.test") {
		t.Fatalf("expected both host stanzas preserved in .ssh/config:\n%s", sshCfg)
	}

	// Verify & Revoke.
	if vrep, err := gl.Verify(context.Background(), cfg); err != nil || !vrep.OK {
		t.Fatalf("GitLab Verify failed: err=%v rep=%+v", err, vrep)
	}
	if rrep, err := gl.Revoke(context.Background(), cfg, true); err != nil || !rrep.OK || !sawDelete {
		t.Fatalf("GitLab Revoke failed: err=%v rep=%+v sawDelete=%v", err, rrep, sawDelete)
	}

	// Negative secret redaction check: error output containing glpat-/Bearer token is scrubbed.
	failRunner := &mockRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			return seatprobe.ExecResult{ExitCode: 1, Stderr: "HTTP 401 Authorization: Bearer glpat-SUPERSECRETTOKEN1234567890"}
		},
	}
	glFail := seatplugins.NewGitLabPlugin(seatplugins.Runtime{Runner: failRunner, GetEUID: func() int { return 501 }})
	failRep, _ := glFail.Provision(context.Background(), cfg, true)
	renderedFail := seatplugins.RenderPluginReports([]seatplugins.PluginReport{failRep})
	if strings.Contains(renderedFail, "glpat-SUPERSECRETTOKEN1234567890") {
		t.Fatalf("secret leaked in plugin error report:\n%s", renderedFail)
	}
}

func TestSeatConfigPluginsValidation(t *testing.T) {
	sctx := seatprobe.SafetyContext{CurrentUser: "opuser", OperatorHome: "/Users/opuser", LookupUser: func(n string) seatprobe.UserAccount { return seatprobe.UserAccount{Username: n} }}
	valid := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		User:    "fleettest",
		Home:    "/Users/fleettest",
		Plugins: &seatprobe.SeatPluginsConfig{
			GitHub: &seatprobe.GitHostPluginConfig{Repos: []string{"example-org/sample-repo"}},
			GitLab: &seatprobe.GitHostPluginConfig{Host: "git.example.test", Repos: []string{"corp-a/sub/repo"}, Access: "read_write", CloneDir: "src/custom", Clone: true},
		},
	}.WithDefaults()
	if err := valid.Validate(sctx); err != nil {
		t.Fatalf("expected valid plugins config to pass, got %v", err)
	}

	// Negative checks: invalid access, missing gitlab host, path traversal repo, absolute clone_dir.
	badConfigs := []seatprobe.SeatConfig{
		{Version: seatprobe.SeatConfigSchemaVersion, User: "fleettest", Home: "/Users/fleettest", Plugins: &seatprobe.SeatPluginsConfig{GitHub: &seatprobe.GitHostPluginConfig{Repos: []string{"org/repo"}, Access: "admin"}}},
		{Version: seatprobe.SeatConfigSchemaVersion, User: "fleettest", Home: "/Users/fleettest", Plugins: &seatprobe.SeatPluginsConfig{GitLab: &seatprobe.GitHostPluginConfig{Repos: []string{"group/repo"}}}},
		{Version: seatprobe.SeatConfigSchemaVersion, User: "fleettest", Home: "/Users/fleettest", Plugins: &seatprobe.SeatPluginsConfig{GitHub: &seatprobe.GitHostPluginConfig{Repos: []string{"../escape/repo"}}}},
		{Version: seatprobe.SeatConfigSchemaVersion, User: "fleettest", Home: "/Users/fleettest", Plugins: &seatprobe.SeatPluginsConfig{GitHub: &seatprobe.GitHostPluginConfig{Repos: []string{"org/repo"}, CloneDir: "/etc/evil"}}},
	}
	for i, bc := range badConfigs {
		if err := bc.WithDefaults().Validate(sctx); err == nil {
			t.Fatalf("bad config #%d unexpectedly passed validation", i)
		}
	}
}
