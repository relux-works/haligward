package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatproxy"
)

func TestSelfTestCLIJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"self-test", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("self-test exit=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	var rep seatproxy.SelfTestReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("parse self-test json: %v\nraw=%s", err, stdout.String())
	}
	if !rep.Passed || len(rep.Checks) < 5 {
		t.Fatalf("unexpected self-test report: %+v", rep)
	}
}

func TestExecInjectsOnlyDummyMacroIntoChildEnv(t *testing.T) {
	const realSecret = "sk-ant-oat01-REAL_HOST_ONLY_SECRET_987654321"
	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "tok.secret")
	if err := os.WriteFile(tokFile, []byte(realSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"exec",
		"--harness", "claude",
		"--claude-token-file", tokFile,
		"--",
		"/bin/sh", "-c", `printf "TOK=%s\nPROXY=%s\nCA=%s\n" "$CLAUDE_CODE_OAUTH_TOKEN" "$HTTPS_PROXY" "$SSL_CERT_FILE"`,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exec exit=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if strings.Contains(out, realSecret) {
		t.Fatalf("child env leaked real secret: %s", out)
	}
	if !strings.Contains(out, "TOK=sk-ant-oat01-HWPROXY-") {
		t.Fatalf("expected dummy macro in child env, got: %s", out)
	}
	if !strings.Contains(out, "PROXY=http://127.0.0.1:") {
		t.Fatalf("expected HTTPS_PROXY in child env, got: %s", out)
	}
}
