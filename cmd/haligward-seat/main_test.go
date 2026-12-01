package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatprobe"
)

func TestCLIPlanAndProbeDryRun(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"plan", "--user", "fleettest"}, &out, &errBuf); code != 0 {
		t.Fatalf("plan exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "sysadminctl -addUser fleettest") {
		t.Fatalf("unexpected plan output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"probe", "--user", "fleettest", "--harnesses", "codex,claude,agy", "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("probe dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	var rep seatprobe.ProbeReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("probe dry-run invalid JSON: %v\n%s", err, out.String())
	}
	if !rep.DryRun || len(rep.Harnesses) != 3 || len(rep.DevTools) != 3 {
		t.Fatalf("unexpected probe report: %+v", rep)
	}

	// Negative checks: privileged user & unknown command.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"plan", "--user", "root"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for root user, got %d", code)
	}
	if code := run([]string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}
}
