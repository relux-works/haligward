package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatfirewall"
)

func TestPlanAndValidateCLI(t *testing.T) {
	// Pick a seat UID guaranteed != current process UID and >= 500.
	seatUID := uint32(599)
	if uint32(os.Getuid()) == seatUID {
		seatUID = 600
	}
	uidStr := strconv.FormatUint(uint64(seatUID), 10)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"plan",
		"--seat", "testseat",
		"--uid", uidStr,
		"--proxy-port", "41234",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("plan exit=%d stderr=%s", code, stderr.String())
	}
	var plan seatfirewall.Plan
	if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil {
		t.Fatalf("unmarshal plan: %v", err)
	}
	if !plan.DryRun || plan.Anchor != "com.apple/works.relux.haligward-seat/testseat" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	rulesFile := filepath.Join(t.TempDir(), "seat.pf")
	if err := os.WriteFile(rulesFile, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--uid", uidStr, "--rules", rulesFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "OK:") {
		t.Fatalf("unexpected validate output: %s", stdout.String())
	}
}
