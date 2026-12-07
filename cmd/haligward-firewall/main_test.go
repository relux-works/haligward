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
	if !plan.DryRun || plan.Anchor != "com.apple/works.relux.haligward-seat-testseat" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if strings.Count(plan.Anchor, "/") != 1 || strings.Contains(plan.Rules, "works.relux.haligward-seat/") {
		t.Fatalf("plan must emit a direct 1-level com.apple/* child anchor: %+v", plan)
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

func TestUIDBounds(t *testing.T) {
	t.Setenv("SUDO_UID", "501")
	rulesFile := filepath.Join(t.TempDir(), "seat.pf")
	if err := os.WriteFile(rulesFile, []byte("block out quick all user 4294967295\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"plan", "validate"} {
		for _, uid := range []string{"4294967295", "4294967296", "4294967895", "18446744073709551615"} {
			t.Run(command+"/"+uid, func(t *testing.T) {
				args := []string{command, "--uid", uid}
				if command == "plan" {
					args = append(args, "--seat", "boundtest", "--unix-only", "--json")
				} else {
					args = append(args, "--rules", rulesFile)
				}
				var stdout, stderr bytes.Buffer
				code := run(args, &stdout, &stderr)
				if uid == "4294967295" {
					if code != 0 {
						t.Fatalf("max UID refused: %d %s", code, &stderr)
					}
				} else if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--uid must be <= 4294967295") {
					t.Fatalf("overflow: code=%d out=%s err=%s", code, &stdout, &stderr)
				}
			})
		}
	}
}
