package seatfirewall

import (
	"strings"
	"testing"
)

func TestMacOSPFBackendPlanAndScopedTeardown(t *testing.T) {
	var fw SeatFirewall = NewMacOSPFBackend()
	plan, err := fw.Plan(Policy{
		SeatName:    "fleettest",
		SeatUID:     503,
		OperatorUID: 501,
		SudoUID:     501,
		ProxyPort:   41234,
	})
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if !plan.DryRun {
		t.Fatal("expected DryRun=true")
	}
	wantAnchor := "com.apple/works.relux.haligward-seat-fleettest"
	if plan.Anchor != wantAnchor {
		t.Fatalf("Anchor = %q, want %q", plan.Anchor, wantAnchor)
	}
	if !strings.Contains(plan.Rules, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 41234 user 503 keep state") {
		t.Fatalf("missing loopback proxy allow rule:\n%s", plan.Rules)
	}
	if !strings.Contains(plan.Rules, "block return out quick proto { tcp udp } all user 503") {
		t.Fatalf("missing tcp/udp block rule:\n%s", plan.Rules)
	}
	if plan.TeardownCommand != `pfctl -a "com.apple/works.relux.haligward-seat-fleettest" -F all && pfctl -X "${pf_enable_token:?missing PF enable token}"` {
		t.Fatalf("unexpected teardown command: %q", plan.TeardownCommand)
	}
	// Teardown MUST NEVER be global flush.
	if strings.TrimSpace(plan.TeardownCommand) == "pfctl -F all" {
		t.Fatal("forbidden global pfctl -F all")
	}
	if err := fw.ValidateRules(503, plan.Rules); err != nil {
		t.Fatalf("ValidateRules rejected generated rules: %v", err)
	}
}

func TestMacOSPFSubAnchorIsDirectChildOfComApple(t *testing.T) {
	fw := NewMacOSPFBackend()
	maxSeat := "a" + strings.Repeat("b", 28) // 29 chars: maximum allowed by validSeatNameRE

	for _, seat := range []string{"fleettest", "hw_seat-01", maxSeat} {
		t.Run(seat, func(t *testing.T) {
			anchor, err := SubAnchorForSeat(seat)
			if err != nil {
				t.Fatalf("SubAnchorForSeat(%q) failed: %v", seat, err)
			}
			want := "com.apple/works.relux.haligward-seat-" + seat
			if anchor != want {
				t.Fatalf("SubAnchorForSeat(%q) = %q, want %q", seat, anchor, want)
			}
			// macOS /etc/pf.conf `anchor "com.apple/*"` evaluates ONLY direct
			// 1-level children (exactly one '/'), never 2-level grandchildren.
			if strings.Count(anchor, "/") != 1 {
				t.Fatalf("anchor %q has %d slashes, want 1 (direct child of com.apple)", anchor, strings.Count(anchor, "/"))
			}
			child, ok := strings.CutPrefix(anchor, "com.apple/")
			if !ok || strings.Contains(child, "/") {
				t.Fatalf("anchor %q is not a direct child of com.apple/", anchor)
			}
			if len(child) > MaxMacOSPFAnchorChildLen {
				t.Fatalf("child anchor %q len=%d exceeds MaxMacOSPFAnchorChildLen=%d", child, len(child), MaxMacOSPFAnchorChildLen)
			}

			plan, err := fw.Plan(Policy{
				SeatName:    seat,
				SeatUID:     503,
				OperatorUID: 501,
				ProxyPort:   41234,
			})
			if err != nil {
				t.Fatalf("Plan(%q) failed: %v", seat, err)
			}
			if plan.Anchor != want {
				t.Fatalf("plan.Anchor = %q, want %q", plan.Anchor, want)
			}
			if strings.Contains(plan.Rules, "works.relux.haligward-seat/") || !strings.Contains(plan.Rules, want) {
				t.Fatalf("plan.Rules used wrong anchor format:\n%s", plan.Rules)
			}
			if strings.Contains(plan.TeardownCommand, "works.relux.haligward-seat/") || !strings.Contains(plan.TeardownCommand, want) {
				t.Fatalf("plan.TeardownCommand used wrong anchor format: %q", plan.TeardownCommand)
			}
			if strings.Contains(plan.InspectCommand, "works.relux.haligward-seat/") || !strings.Contains(plan.InspectCommand, want) {
				t.Fatalf("plan.InspectCommand used wrong anchor format: %q", plan.InspectCommand)
			}
			joinedApply := strings.Join(plan.ApplyCommands, "\n")
			if strings.Contains(joinedApply, "works.relux.haligward-seat/") || !strings.Contains(joinedApply, want) {
				t.Fatalf("plan.ApplyCommands used wrong anchor format:\n%s", joinedApply)
			}
		})
	}

	// Negative checks: embedded slash or over-length seat name must be rejected.
	for _, badSeat := range []string{"a/b", "a" + strings.Repeat("b", 29), "../escape"} {
		if got, err := SubAnchorForSeat(badSeat); err == nil {
			t.Fatalf("SubAnchorForSeat(%q) unexpectedly succeeded with %q", badSeat, got)
		}
	}
}

func TestMacOSPFBackendUnixSocketOnlyMode(t *testing.T) {
	fw := NewMacOSPFBackend()
	plan, err := fw.Plan(Policy{
		SeatName:       "strictseat",
		SeatUID:        504,
		OperatorUID:    501,
		UnixSocketOnly: true,
	})
	if err != nil {
		t.Fatalf("Plan unix-only failed: %v", err)
	}
	if strings.Contains(plan.Rules, "pass out quick on lo0") {
		t.Fatalf("unix-only mode should not emit loopback TCP pass rule:\n%s", plan.Rules)
	}
	if err := fw.ValidateRules(504, plan.Rules); err != nil {
		t.Fatalf("ValidateRules failed: %v", err)
	}
}

func TestMacOSPFBackendHardRefusesDangerousUIDsAndNames(t *testing.T) {
	fw := NewMacOSPFBackend()
	cases := []struct {
		name string
		pol  Policy
		want string
	}{
		{"root", Policy{SeatName: "s1", SeatUID: 0, ProxyPort: 8080}, "root UID 0"},
		{"system_uid", Policy{SeatName: "s1", SeatUID: 499, ProxyPort: 8080}, "< 500"},
		{"operator_uid", Policy{SeatName: "s1", SeatUID: 501, OperatorUID: 501, ProxyPort: 8080}, "operator UID"},
		{"sudo_uid", Policy{SeatName: "s1", SeatUID: 502, SudoUID: 502, ProxyPort: 8080}, "SUDO_UID"},
		{"zero_port", Policy{SeatName: "s1", SeatUID: 503, ProxyPort: 0}, "proxy_port"},
		{"path_traversal_name", Policy{SeatName: "../evil", SeatUID: 503, ProxyPort: 8080}, "invalid seat name"},
		{"slash_name", Policy{SeatName: "a/b", SeatUID: 503, ProxyPort: 8080}, "invalid seat name"},
		{"empty_name", Policy{SeatName: "", SeatUID: 503, ProxyPort: 8080}, "invalid seat name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fw.Plan(tc.pol)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Plan(%+v) err = %v, want substring %q", tc.pol, err, tc.want)
			}
		})
	}
}

func TestMacOSPFBackendValidateRulesMechanicalRejection(t *testing.T) {
	fw := NewMacOSPFBackend()
	badRules := []struct {
		name  string
		uid   uint32
		rules string
		want  string
	}{
		{
			name:  "missing_user_clause",
			uid:   503,
			rules: "block return out quick proto tcp all\n",
			want:  "missing required exact 'user 503'",
		},
		{
			name:  "wrong_uid",
			uid:   503,
			rules: "block return out quick proto tcp all user 501\n",
			want:  "exact 'user 503'",
		},
		{
			name:  "prefix_uid_trap",
			uid:   503,
			rules: "block return out quick proto tcp all user 5030\n",
			want:  "exact 'user 503'",
		},
		{
			name:  "negated_uid",
			uid:   503,
			rules: "block return out quick proto tcp all user != 503\n",
			want:  "exact 'user 503'",
		},
		{
			name:  "route_to_bypasses_vpn",
			uid:   503,
			rules: "pass out quick route-to en0 proto tcp all user 503\n",
			want:  "forbidden routing override",
		},
		{
			name:  "global_set_directive",
			uid:   503,
			rules: "set skip on lo0\nblock out quick all user 503\n",
			want:  "forbidden directive",
		},
		{
			name:  "nested_anchor_directive",
			uid:   503,
			rules: "anchor \"other/*\"\n",
			want:  "forbidden directive",
		},
		{
			name:  "empty_ruleset",
			uid:   503,
			rules: "# only comments\n\n",
			want:  "zero PF rules",
		},
		{
			name:  "low_uid",
			uid:   200,
			rules: "block out quick all user 200\n",
			want:  "invalid seat UID",
		},
	}
	for _, tc := range badRules {
		t.Run(tc.name, func(t *testing.T) {
			err := fw.ValidateRules(tc.uid, tc.rules)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateRules(%d, %q) = %v, want %q", tc.uid, tc.rules, err, tc.want)
			}
		})
	}
}

func TestMacOSPFCanonicalizedReadbackValidation(t *testing.T) {
	fw := NewMacOSPFBackend()

	// Positive cases matching exact macOS BSD `pfctl -a <anchor> -sr` output.
	good := []struct {
		name      string
		uid       uint32
		proxyPort uint16
		rules     string
	}{
		{
			name:      "macos_pfctl_sr_uid504_port41236",
			uid:       504,
			proxyPort: 41236,
			rules: strings.Join([]string{
				"pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = 504 flags S/SA keep state",
				"block return out quick proto tcp all user = 504",
				"block return out quick proto udp all user = 504",
			}, "\n") + "\n",
		},
		{
			name:      "macos_pfctl_sr_uid503_port41235_ipv4_ipv6_from_any",
			uid:       503,
			proxyPort: 41235,
			rules: strings.Join([]string{
				"pass out quick on lo0 inet proto tcp from any to 127.0.0.1 port = 41235 user = 503 flags S/SA keep state",
				"pass out quick on lo0 inet6 proto tcp from ::1 to ::1 port = 41235 user = 503 flags S/SA keep state",
				"block return out quick proto tcp all user = 503",
				"block return out quick proto udp all user = 503",
			}, "\n") + "\n",
		},
		{
			name:      "macos_pfctl_sr_unix_socket_only_block_drop",
			uid:       504,
			proxyPort: 0,
			rules:     "block drop out quick all user = 504\n",
		},
		{
			name:      "macos_pfctl_sr_from_any_to_any_deny",
			uid:       503,
			proxyPort: 41235,
			rules: strings.Join([]string{
				"pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41235 user = 503 flags S/SA keep state",
				"block return out quick proto tcp from any to any user = 503",
				"block return out quick proto udp from any to any user = 503",
			}, "\n") + "\n",
		},
	}
	for _, tc := range good {
		t.Run("pos_"+tc.name, func(t *testing.T) {
			if err := fw.ValidateRules(tc.uid, tc.rules); err != nil {
				t.Fatalf("ValidateRules(%d) rejected canonical macOS pfctl -sr output: %v", tc.uid, err)
			}
			if err := fw.ValidateLoadedRules(tc.uid, tc.proxyPort, tc.rules); err != nil {
				t.Fatalf("ValidateLoadedRules(%d, %d) rejected canonical macOS pfctl -sr output: %v", tc.uid, tc.proxyPort, err)
			}
		})
	}

	// Negative cases: every comparison/range/port/target/deny bypass MUST fail closed.
	deny504 := "block return out quick proto tcp all user = 504\nblock return out quick proto udp all user = 504\n"
	bad := []struct {
		name      string
		uid       uint32
		proxyPort uint16
		rules     string
	}{
		{"user_not_equal", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user != 504 flags S/SA keep state\n" + deny504},
		{"user_less_than", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user < 504 flags S/SA keep state\n" + deny504},
		{"user_greater_than", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user > 504 flags S/SA keep state\n" + deny504},
		{"user_range_colon", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user 503:504 flags S/SA keep state\n" + deny504},
		{"user_range_exclusive", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user 504 >< 600 flags S/SA keep state\n" + deny504},
		{"user_wrong_uid", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = 503 flags S/SA keep state\n" + deny504},
		{"user_dangling_equals", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = flags S/SA keep state\n" + deny504},
		{"user_dangling_equals_eol", 504, 41236, "block return out quick all user =\n"},
		{"user_double_equals", 504, 41236, "block return out quick all user = = 504\n"},
		{"port_not_equal", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port != 41236 user = 504 flags S/SA keep state\n" + deny504},
		{"port_wrong_number", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41235 user = 504 flags S/SA keep state\n" + deny504},
		{"port_range", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 41236:41240 user = 504 flags S/SA keep state\n" + deny504},
		{"port_range_op_after", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 41236 >< 41240 user = 504 flags S/SA keep state\n" + deny504},
		{"pass_in_unix_only_mode", 504, 0, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = 504 flags S/SA keep state\n" + deny504},
		{"non_loopback_target", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 1.1.1.1 port = 41236 user = 504 flags S/SA keep state\n" + deny504},
		{"any_target", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to any port = 41236 user = 504 flags S/SA keep state\n" + deny504},
		{"non_lo0_interface", 504, 41236, "pass out quick on en0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = 504 flags S/SA keep state\n" + deny504},
		{"unexpected_pass_all", 504, 41236, "pass out quick all user = 504\n" + deny504},
		{"only_tcp_denied_missing_udp", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = 504 flags S/SA keep state\nblock return out quick proto tcp all user = 504\n"},
		{"only_udp_denied_missing_tcp", 504, 41236, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 41236 user = 504 flags S/SA keep state\nblock return out quick proto udp all user = 504\n"},
	}
	for _, tc := range bad {
		t.Run("neg_"+tc.name, func(t *testing.T) {
			if err := fw.ValidateLoadedRules(tc.uid, tc.proxyPort, tc.rules); err == nil {
				t.Fatalf("ValidateLoadedRules(%d, %d) unexpectedly accepted unsafe rules:\n%s", tc.uid, tc.proxyPort, tc.rules)
			}
		})
	}
}
