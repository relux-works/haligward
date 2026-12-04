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
	wantAnchor := "com.apple/works.relux.haligward-seat/fleettest"
	if plan.Anchor != wantAnchor {
		t.Fatalf("Anchor = %q, want %q", plan.Anchor, wantAnchor)
	}
	if !strings.Contains(plan.Rules, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 41234 user 503 keep state") {
		t.Fatalf("missing loopback proxy allow rule:\n%s", plan.Rules)
	}
	if !strings.Contains(plan.Rules, "block return out quick proto { tcp udp } all user 503") {
		t.Fatalf("missing tcp/udp block rule:\n%s", plan.Rules)
	}
	if plan.TeardownCommand != `pfctl -a "com.apple/works.relux.haligward-seat/fleettest" -F all && pfctl -X "${pf_enable_token:?missing PF enable token}"` {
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
