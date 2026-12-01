package seatprobe_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatprobe"
)

type fakeRunner struct {
	calls []seatprobe.ExecSpec
	fn    func(spec seatprobe.ExecSpec) seatprobe.ExecResult
}

func (f *fakeRunner) Run(_ context.Context, spec seatprobe.ExecSpec) seatprobe.ExecResult {
	f.calls = append(f.calls, spec)
	if f.fn != nil {
		return f.fn(spec)
	}
	return seatprobe.ExecResult{ExitCode: 0}
}

func TestBuildAndRenderPlan(t *testing.T) {
	res, err := seatprobe.BuildPlan(seatprobe.PlanOptions{
		User:  "fleettest",
		Home:  "/Users/fleettest",
		Group: "haligward-ipc",
	})
	if err != nil {
		t.Fatalf("BuildPlan err = %v", err)
	}
	rendered := seatprobe.RenderPlan(res)
	for _, want := range []string{
		"sysadminctl -addUser fleettest",
		"chmod 0700 /Users/fleettest",
		"sysadminctl -deleteUser fleettest",
		"haligward-seat check-isolation --user fleettest",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered plan missing %q:\n%s", want, rendered)
		}
	}

	// Negative validation checks.
	for _, bad := range []seatprobe.PlanOptions{
		{User: ""},
		{User: "root"},
		{User: "bad;rm"},
		{User: "fleettest", Home: "relative/path"},
		{User: "fleettest", Home: "/Users"},
		{User: "fleettest", Group: "BAD GROUP"},
	} {
		if _, err := seatprobe.BuildPlan(bad); err == nil {
			t.Fatalf("BuildPlan(%+v) unexpectedly succeeded", bad)
		}
	}
}

func TestCheckIsolationPassAndBreachDetection(t *testing.T) {
	// 1. Clean isolated seat passes all checks.
	passRunner := &fakeRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := strings.Join(spec.Args, " ")
			if strings.Contains(joined, `id -u`) {
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "502\n/Users/fleettest\n"}
			}
			// Negative boundary probes MUST fail with non-zero exit (EACCES).
			return seatprobe.ExecResult{ExitCode: 1, Stderr: "Permission denied"}
		},
	}
	rep, err := seatprobe.CheckIsolation(context.Background(), seatprobe.CheckIsolationOptions{
		User:         "fleettest",
		SeatHome:     "/Users/fleettest",
		OperatorHome: "/Users/operator",
		OperatorUID:  501,
		Runner:       passRunner,
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 502, HomeDir: "/Users/fleettest"}
		},
		StatHome: func(string) seatprobe.HomeMeta {
			return seatprobe.HomeMeta{Exists: true, IsDir: true, Mode: os.ModeDir | 0o700, UID: 502}
		},
		PathExists: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("CheckIsolation err = %v", err)
	}
	if !rep.Passed || rep.ErrorCount != 0 {
		t.Fatalf("expected clean isolation pass, got %+v", rep)
	}

	// 2. Loud failure when operator $HOME/.ssh is readable AND home mode is 0755.
	breachRunner := &fakeRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := strings.Join(spec.Args, " ")
			if strings.Contains(joined, `id -u`) {
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "502\n/Users/fleettest\n"}
			}
			if strings.Contains(joined, "/Users/operator/.ssh") {
				return seatprobe.ExecResult{ExitCode: 0} // BREACH: readable!
			}
			return seatprobe.ExecResult{ExitCode: 1}
		},
	}
	breachRep, err := seatprobe.CheckIsolation(context.Background(), seatprobe.CheckIsolationOptions{
		User:         "fleettest",
		SeatHome:     "/Users/fleettest",
		OperatorHome: "/Users/operator",
		OperatorUID:  501,
		Runner:       breachRunner,
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 502, HomeDir: "/Users/fleettest"}
		},
		StatHome: func(string) seatprobe.HomeMeta {
			return seatprobe.HomeMeta{Exists: true, IsDir: true, Mode: os.ModeDir | 0o755, UID: 502}
		},
		PathExists: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("CheckIsolation breach err = %v", err)
	}
	if breachRep.Passed || breachRep.ErrorCount < 2 {
		t.Fatalf("expected isolation failure (mode 0755 + .ssh breach), got %+v", breachRep)
	}
	rendered := seatprobe.RenderIsolationReport(breachRep)
	if !strings.Contains(rendered, "ISOLATION BREACH") || !strings.Contains(rendered, "0755") {
		t.Fatalf("expected loud breach details in report:\n%s", rendered)
	}
}

func TestRedactSecretsAndKeychainClassifier(t *testing.T) {
	raw := strings.Join([]string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signaturevalue12345",
		`{"access_token":"secret_access_val","refresh_token":"rt_supersecret999","api_key":"sk-ant-api03-ABCDEF1234567890"}`,
		"GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop",
		"GITLAB_TOKEN=glpat-abcdef1234567890abcd",
		"GOOGLE_KEY=AIzaSyA1234567890abcdefGHIJKLMN",
		"Cookie: session=super_secret_cookie_value_999",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nMIIBOgIBAAJBALeakedSecretKeyMaterial\n-----END OPENSSH PRIVATE KEY-----",
	}, "\n")

	redacted := seatprobe.RedactSecrets(raw)
	for _, secret := range []string{
		"signaturevalue12345",
		"secret_access_val",
		"rt_supersecret999",
		"sk-ant-api03-ABCDEF1234567890",
		"ghp_1234567890abcdefghijklmnop",
		"glpat-abcdef1234567890abcd",
		"AIzaSyA1234567890abcdefGHIJKLMN",
		"super_secret_cookie_value_999",
		"MIIBOgIBAAJBALeakedSecretKeyMaterial",
	} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q leaked after RedactSecrets:\n%s", secret, redacted)
		}
	}

	// Keychain/GUI block classifier.
	blockOut := "Error: Keychain access failed: errSecInteractionNotAllowed (-25308) while unlocking Safe Storage in SecuritySession"
	signals := seatprobe.DetectKeychainBlocks(blockOut)
	if len(signals) < 4 {
		t.Fatalf("expected >=4 keychain block signals, got %v", signals)
	}
	if mode := seatprobe.ClassifyCredentialStorage(1, blockOut, nil, nil, signals); mode != "blocked" {
		t.Fatalf("expected blocked classification, got %q", mode)
	}
	if mode := seatprobe.ClassifyCredentialStorage(0, "Logged in", []string{"/Users/fleettest/.haligward-seat/codex/auth.json"}, nil, nil); mode != "file-backed" {
		t.Fatalf("expected file-backed classification, got %q", mode)
	}
	if mode := seatprobe.ClassifyCredentialStorage(1, "Not logged in", nil, nil, nil); mode != "unauthenticated" {
		t.Fatalf("expected unauthenticated classification, got %q", mode)
	}
}

func TestRunProbeDryRunAndArtifactsWithRedaction(t *testing.T) {
	// 1. Dry-run executes zero subprocesses and populates isolated env + asuser mode.
	dryRunner := &fakeRunner{}
	dryRep, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		User:      "fleettest",
		SeatHome:  "/Users/fleettest",
		Harnesses: []string{"codex,claude,agy"},
		ExecMode:  seatprobe.ExecModeAsUser,
		DryRun:    true,
		Runner:    dryRunner,
		LookupUID: func(string) (string, error) { return "502", nil },
	})
	if err != nil {
		t.Fatalf("RunProbe dry-run err = %v", err)
	}
	if len(dryRunner.calls) != 0 {
		t.Fatalf("dry-run must invoke zero commands, got %d", len(dryRunner.calls))
	}
	if len(dryRep.Harnesses) != 3 || len(dryRep.DevTools) != 3 {
		t.Fatalf("expected 3 harnesses & 3 dev tools, got %d / %d", len(dryRep.Harnesses), len(dryRep.DevTools))
	}
	if dryRep.Harnesses[0].IsolatedEnv["CODEX_HOME"] == "" ||
		dryRep.Harnesses[1].IsolatedEnv["CLAUDE_CONFIG_DIR"] == "" ||
		dryRep.Harnesses[2].IsolatedEnv["ANTIGRAVITY_APP_DATA_DIR"] == "" {
		t.Fatalf("expected per-seat isolated env vars, got %+v", dryRep.Harnesses)
	}
	if !strings.Contains(strings.Join(dryRep.Harnesses[2].AuthProbe.Command, " "), "--gemini_dir") {
		t.Fatalf("expected --gemini_dir in agy probe command: %v", dryRep.Harnesses[2].AuthProbe.Command)
	}
	if dryRep.Harnesses[0].AuthProbe.Command[0] != "launchctl" {
		t.Fatalf("expected launchctl asuser wrapper, got %v", dryRep.Harnesses[0].AuthProbe.Command)
	}

	// 2. Full mock probe writes redacted report.json & SUMMARY.md artifacts.
	outDir := t.TempDir()
	mockRunner := &fakeRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := strings.Join(spec.Args, " ")
			switch {
			case strings.Contains(joined, `command -v "$1"`):
				bin := spec.Args[len(spec.Args)-1]
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "/opt/homebrew/bin/" + bin + "\n"}
			case strings.HasSuffix(joined, " --version"):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "1.2.3\n"}
			case strings.Contains(joined, `test -s "$1"`):
				if strings.Contains(joined, "/codex/auth.json") {
					return seatprobe.ExecResult{ExitCode: 0}
				}
				return seatprobe.ExecResult{ExitCode: 1}
			case strings.Contains(joined, "login status"):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "Logged in with Bearer sk-live-SUPERSECRETTOKEN123456"}
			case strings.Contains(joined, "auth status") && strings.Contains(joined, "/claude"):
				return seatprobe.ExecResult{ExitCode: 1, Stderr: "Keychain error: errSecInteractionNotAllowed (-25308)"}
			case strings.Contains(joined, "/agy"):
				return seatprobe.ExecResult{ExitCode: 1, Stderr: "Not logged in; run login"}
			case strings.Contains(joined, "/gh"):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "Logged in token ghp_secretgithubtoken99999999"}
			default:
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "OK\n"}
			}
		},
	}

	rep, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		User:     "fleettest",
		SeatHome: "/Users/fleettest",
		OutDir:   outDir,
		Runner:   mockRunner,
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 502, HomeDir: "/Users/fleettest"}
		},
	})
	if err != nil {
		t.Fatalf("RunProbe mock err = %v", err)
	}
	if rep.Harnesses[0].Status != "ok" || rep.Harnesses[0].CredentialStorage != "file-backed" {
		t.Fatalf("unexpected codex probe result: %+v", rep.Harnesses[0])
	}
	if rep.Harnesses[1].Status != "blocked" || rep.Harnesses[1].CredentialStorage != "blocked" {
		t.Fatalf("expected claude blocked result, got %+v", rep.Harnesses[1])
	}
	if rep.Harnesses[2].Status != "unauthenticated" || rep.Harnesses[2].CredentialStorage != "unauthenticated" {
		t.Fatalf("expected agy unauthenticated result, got %+v", rep.Harnesses[2])
	}

	rawJSON, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatalf("reading report.json: %v", err)
	}
	rawMD, err := os.ReadFile(filepath.Join(outDir, "SUMMARY.md"))
	if err != nil {
		t.Fatalf("reading SUMMARY.md: %v", err)
	}
	for _, secret := range []string{"sk-live-SUPERSECRETTOKEN123456", "ghp_secretgithubtoken99999999"} {
		if strings.Contains(string(rawJSON), secret) || strings.Contains(string(rawMD), secret) {
			t.Fatalf("unredacted secret %q found in written artifacts!", secret)
		}
	}
	var decoded seatprobe.ProbeReport
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("report.json invalid JSON: %v", err)
	}
	if decoded.SchemaVersion != seatprobe.ProbeReportSchemaVersion {
		t.Fatalf("schema_version = %q, want %q", decoded.SchemaVersion, seatprobe.ProbeReportSchemaVersion)
	}
	if !strings.Contains(string(rawMD), "| `claude` | `blocked` |") {
		t.Fatalf("SUMMARY.md missing expected claude blocked row:\n%s", rawMD)
	}
}

func TestFailClosedMissingUserAndInaccessibleOperatorBin(t *testing.T) {
	noSuchUser := func(name string) seatprobe.UserAccount {
		return seatprobe.UserAccount{Exists: false, Username: name}
	}
	zeroRunner := &fakeRunner{}
	outDir := filepath.Join(t.TempDir(), "must-not-be-created")

	// 1. Live probe fails closed immediately when seat user does not exist.
	_, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		User:       "fleettest",
		ConfigPath: "seat.json",
		OutDir:     outDir,
		Runner:     zeroRunner,
		LookupUser: noSuchUser,
	})
	if !errors.Is(err, seatprobe.ErrSeatUserNotFound) || !strings.Contains(err.Error(), "sudo haligward-seat create --config seat.json --apply") {
		t.Fatalf("expected ErrSeatUserNotFound with create hint, got %v", err)
	}
	if len(zeroRunner.calls) != 0 {
		t.Fatalf("expected zero subprocess calls for non-existent user, got %d", len(zeroRunner.calls))
	}
	if _, statErr := os.Stat(outDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected no artifacts created on missing-user preflight failure")
	}

	// 2. check-isolation also fails closed immediately when seat user does not exist.
	_, err = seatprobe.CheckIsolation(context.Background(), seatprobe.CheckIsolationOptions{
		User:       "fleettest",
		Runner:     zeroRunner,
		LookupUser: noSuchUser,
	})
	if !errors.Is(err, seatprobe.ErrSeatUserNotFound) {
		t.Fatalf("expected check-isolation ErrSeatUserNotFound, got %v", err)
	}
	if len(zeroRunner.calls) != 0 {
		t.Fatalf("expected zero subprocess calls in check-isolation for non-existent user, got %d", len(zeroRunner.calls))
	}

	// 3. Detect inaccessible_operator_bin when CLI lives only in operator's 0700 ~/.local/bin.
	inaccOut := t.TempDir()
	missingInSeatRunner := &fakeRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			return seatprobe.ExecResult{ExitCode: 1}
		},
	}
	rep, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		User:         "fleettest",
		SeatHome:     "/Users/fleettest",
		OperatorHome: "/Users/operator",
		OutDir:       inaccOut,
		Runner:       missingInSeatRunner,
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 502, HomeDir: "/Users/fleettest"}
		},
		OperatorLookPath: func(bin string) string {
			if bin == "claude" || bin == "agy" {
				return "/Users/operator/.local/bin/" + bin
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("RunProbe inaccessible_operator_bin err = %v", err)
	}
	if rep.Harnesses[0].Status != "missing" {
		t.Fatalf("expected codex status=missing, got %q", rep.Harnesses[0].Status)
	}
	if rep.Harnesses[1].Status != seatprobe.StatusInaccessibleOpBinary || rep.Harnesses[1].OperatorBinaryPath != "/Users/operator/.local/bin/claude" {
		t.Fatalf("expected claude status=inaccessible_operator_bin, got %+v", rep.Harnesses[1])
	}
	if rep.Harnesses[2].Status != seatprobe.StatusInaccessibleOpBinary || rep.Harnesses[2].OperatorBinaryPath != "/Users/operator/.local/bin/agy" {
		t.Fatalf("expected agy status=inaccessible_operator_bin, got %+v", rep.Harnesses[2])
	}
	summaryBytes, err := os.ReadFile(filepath.Join(inaccOut, "SUMMARY.md"))
	if err != nil {
		t.Fatal(err)
	}
	summary := string(summaryBytes)
	if !strings.Contains(summary, "## PATH Accessibility Notes") || !strings.Contains(summary, "/usr/local/bin") {
		t.Fatalf("expected PATH Accessibility Notes in SUMMARY.md:\n%s", summary)
	}
}
