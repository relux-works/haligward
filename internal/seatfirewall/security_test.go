package seatfirewall

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultDenyAndICMPValidation(t *testing.T) {
	fw := NewMacOSPFBackend()
	for _, tc := range []struct {
		name, rules string
		valid       bool
	}{
		{"default_deny", "block out quick all user 503\n", true},
		{"tcp_udp_deny", "block return out quick proto { tcp udp } all user 503\n", true},
		{"lone_pass", "pass out all user 503\n", false},
		{"comment_is_not_deny", "pass out all user 503 # block out quick all user 503\n", false},
		{"inbound_deny", "block in quick all user 503\n", false},
		{"narrow_deny", "block out quick proto tcp to any port 443 user 503\n", false},
		{"unreachable_icmp", "block out quick all user 503\nblock out quick proto icmp all user 503\n", false},
		{"unreachable_icmp6", "block out quick all user 503\nblock out quick proto icmp6 all user 503\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fw.ValidateRules(503, tc.rules)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t err=%v", tc.valid, err)
			}
		})
	}
	for _, unixOnly := range []bool{false, true} {
		plan, err := fw.Plan(Policy{SeatName: "limittest", SeatUID: 503, ProxyPort: 8080, UnixSocketOnly: unixOnly, AllowLoopbackIPv6: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan.Rules, "# LIMITATION: PF user matching covers TCP/UDP only") {
			t.Fatal("missing ICMP diagnostic")
		}
		for _, line := range strings.Split(plan.Rules, "\n") {
			if !strings.HasPrefix(line, "#") && strings.Contains(line, "proto icmp") {
				t.Fatalf("unreachable rule: %s", line)
			}
		}
	}
}

// Exercise the published shell plan with a fake pfctl. Never invoke host PF.
func TestPFEnableReferenceLifecycle(t *testing.T) {
	plan, err := NewMacOSPFBackend().Plan(Policy{SeatName: "tokentest", SeatUID: 503, UnixSocketOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	stub := `#!/bin/sh
printf '%s\n' "$*" >> "$PF_TEST_LOG"
if [ "$1" = "-E" ]; then
 if [ "$PF_TEST_TOKEN" != "" ]; then printf 'Token : %s\n' "$PF_TEST_TOKEN" >&2; fi
 exit "${PF_TEST_EXIT:-0}"
fi
`
	if err := os.WriteFile(filepath.Join(dir, "pfctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, token, enableExit string
		ok                      bool
	}{
		{"capture_and_release", "123456789", "0", true},
		{"missing_token", "", "0", false},
		{"malformed_token", "invalid", "0", false},
		{"enable_failed", "123456789", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(logPath, nil, 0600); err != nil {
				t.Fatal(err)
			}
			script := "set -e\nunset pf_enable_token\n" + strings.Join(plan.ApplyCommands, "\n") + "\n" + plan.TeardownCommand
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "PF_TEST_LOG=" + logPath, "PF_TEST_TOKEN=" + tc.token, "PF_TEST_EXIT=" + tc.enableExit}
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("success=%t err=%v out=%s", tc.ok, err, output)
			}
			calls, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			got := string(calls)
			if tc.ok {
				if !strings.Contains(got, "-a "+plan.Anchor+" -F all\n-X 123456789\n") {
					t.Fatalf("missing scoped flush / token release: %s", got)
				}
			} else if strings.Contains(got, "-X ") {
				t.Fatalf("released unowned reference: %s", got)
			}
			for _, line := range strings.Split(got, "\n") {
				if line == "-d" || line == "-F all" {
					t.Fatalf("global mutation: %s", got)
				}
			}
		})
	}
}
