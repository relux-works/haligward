// Package seatfirewall defines the cross-platform per-seat egress firewall
// policy interface and dry-run macOS PF sub-anchor compiler/validator.
//
// This package intentionally performs ZERO live firewall mutations: it plans,
// compiles, and mechanically validates strictly per-UID seat rules so that
// operator traffic, host PF anchors, VPN utun routing, and sibling seats can
// never be affected.
package seatfirewall

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MacOSAnchorPrefix is the direct-child macOS PF anchor prefix under
	// Apple's built-in com.apple/* hierarchy. Every seat gets its own isolated
	// direct child sub-anchor: com.apple/works.relux.haligward-seat-<seat>.
	//
	// macOS /etc/pf.conf evaluates `anchor "com.apple/*"`, which matches ONLY
	// 1-level direct children (`com.apple/<name>`) and silently skips 2-level
	// grandchildren (`com.apple/<parent>/<child>`).
	MacOSAnchorPrefix = "com.apple/works.relux.haligward-seat"

	// MaxMacOSPFAnchorChildLen is PF_ANCHOR_NAME_SIZE - 1 on macOS/OpenBSD
	// (63 bytes for the child anchor segment under "com.apple/").
	MaxMacOSPFAnchorChildLen = 63

	// MinSeatUID is the minimum macOS user UID eligible for seat firewalling.
	// System/daemon accounts (< 500) and root (0) are always hard-refused.
	MinSeatUID uint32 = 500
)

var validSeatNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,28}$`)

// Policy describes the desired egress boundary for a single isolated seat UID.
type Policy struct {
	SeatName string `json:"seat_name"`
	SeatUID  uint32 `json:"seat_uid"`

	// OperatorUID and SudoUID identify the human operator accounts that MUST
	// NEVER match SeatUID (hard refusal prevents self-lockout).
	OperatorUID uint32 `json:"operator_uid,omitempty"`
	SudoUID     uint32 `json:"sudo_uid,omitempty"`

	// ProxyPort is the loopback TCP port of haligward-proxy permitted for this
	// seat on lo0. When UnixSocketOnly is true, ProxyPort may be 0 and ALL
	// outbound TCP/UDP egress (including loopback TCP) is blocked while
	// AF_UNIX domain sockets remain accessible via filesystem/peercred ACLs.
	// PF cannot attribute ICMP/ICMPv6 to a UID; restricting raw sockets requires
	// separate OS seat privilege controls.
	ProxyPort      uint16 `json:"proxy_port,omitempty"`
	UnixSocketOnly bool   `json:"unix_socket_only,omitempty"`

	// AllowLoopbackIPv6 additionally permits loopback TCP to [::1]:ProxyPort.
	AllowLoopbackIPv6 bool `json:"allow_loopback_ipv6,omitempty"`
}

// Plan is the dry-run compilation output produced by a SeatFirewall backend.
type Plan struct {
	Backend         string   `json:"backend"`
	DryRun          bool     `json:"dry_run"`
	SeatName        string   `json:"seat_name"`
	SeatUID         uint32   `json:"seat_uid"`
	Anchor          string   `json:"anchor"`
	Rules           string   `json:"rules"`
	ApplyCommands   []string `json:"apply_commands"`
	TeardownCommand string   `json:"teardown_command"`
	InspectCommand  string   `json:"inspect_command"`
}

// SeatFirewall is the cross-platform policy compilation and validation port.
// macOS PF is implemented first; Linux nftables (meta skuid) plugs into this
// exact interface in a subsequent milestone.
type SeatFirewall interface {
	Name() string
	Plan(p Policy) (Plan, error)
	ValidateRules(seatUID uint32, rules string) error
}

// MacOSPFBackend compiles and mechanically validates per-seat macOS PF
// sub-anchor rules strictly scoped to a single seat UID.
type MacOSPFBackend struct{}

// NewMacOSPFBackend returns the dry-run macOS PF SeatFirewall implementation.
func NewMacOSPFBackend() *MacOSPFBackend { return &MacOSPFBackend{} }

// Name returns the backend identifier.
func (*MacOSPFBackend) Name() string { return "macos-pf-subanchor" }

// ValidatePolicy enforces all hard UID, seat-name, and port safety invariants.
func ValidatePolicy(p Policy) error {
	if !validSeatNameRE.MatchString(p.SeatName) {
		return fmt.Errorf("seatfirewall: invalid seat name %q (must match %s)", p.SeatName, validSeatNameRE.String())
	}
	if p.SeatUID == 0 {
		return errors.New("seatfirewall: hard refusal: root UID 0 is forbidden")
	}
	if p.SeatUID < MinSeatUID {
		return fmt.Errorf("seatfirewall: hard refusal: system UID %d < %d is forbidden", p.SeatUID, MinSeatUID)
	}
	if p.OperatorUID != 0 && p.SeatUID == p.OperatorUID {
		return fmt.Errorf("seatfirewall: hard refusal: seat UID %d matches operator UID", p.SeatUID)
	}
	if p.SudoUID != 0 && p.SeatUID == p.SudoUID {
		return fmt.Errorf("seatfirewall: hard refusal: seat UID %d matches SUDO_UID", p.SeatUID)
	}
	if !p.UnixSocketOnly && p.ProxyPort == 0 {
		return errors.New("seatfirewall: proxy_port must be > 0 unless unix_socket_only is true")
	}
	return nil
}

// SubAnchorForSeat returns the isolated per-seat macOS PF direct child
// sub-anchor path (`com.apple/works.relux.haligward-seat-<seat>`).
//
// macOS /etc/pf.conf evaluates `anchor "com.apple/*"`, which matches only
// 1-level direct children (`com.apple/<name>`), never 2-level grandchildren.
func SubAnchorForSeat(seatName string) (string, error) {
	if !validSeatNameRE.MatchString(seatName) {
		return "", fmt.Errorf("seatfirewall: invalid seat name %q", seatName)
	}
	anchor := MacOSAnchorPrefix + "-" + seatName
	child, ok := strings.CutPrefix(anchor, "com.apple/")
	if !ok || strings.Contains(child, "/") {
		return "", fmt.Errorf("seatfirewall: invalid macOS PF anchor depth for %q (must be direct child of com.apple)", anchor)
	}
	if len(child) == 0 || len(child) > MaxMacOSPFAnchorChildLen {
		return "", fmt.Errorf("seatfirewall: macOS PF child anchor %q exceeds %d bytes", child, MaxMacOSPFAnchorChildLen)
	}
	return anchor, nil
}

// Plan compiles a dry-run macOS PF sub-anchor plan and runs mechanical rule
// validation before returning. Performs ZERO live pfctl mutations.
func (b *MacOSPFBackend) Plan(p Policy) (Plan, error) {
	if err := ValidatePolicy(p); err != nil {
		return Plan{}, err
	}
	anchor, err := SubAnchorForSeat(p.SeatName)
	if err != nil {
		return Plan{}, err
	}

	uidStr := strconv.FormatUint(uint64(p.SeatUID), 10)
	var sb strings.Builder
	fmt.Fprintf(&sb, "# haligward-firewall dry-run PF rules for seat %q (uid=%s)\n", p.SeatName, uidStr)
	fmt.Fprintf(&sb, "# Sub-anchor: %s\n", anchor)
	fmt.Fprintf(&sb, "# INVARIANT: every rule is strictly scoped to 'user %s' with zero route-to overrides.\n", uidStr)
	if !p.UnixSocketOnly {
		fmt.Fprintf(&sb, "pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port %d user %s keep state\n",
			p.ProxyPort, uidStr)
		if p.AllowLoopbackIPv6 {
			fmt.Fprintf(&sb, "pass out quick on lo0 inet6 proto tcp from ::1 to ::1 port %d user %s keep state\n",
				p.ProxyPort, uidStr)
		}
	}
	fmt.Fprintf(&sb, "block return out quick proto { tcp udp } all user %s\n", uidStr)
	sb.WriteString("# LIMITATION: PF user matching covers TCP/UDP only; ICMP/ICMPv6 require OS raw-socket privilege controls.\n")

	rules := sb.String()
	if err := b.ValidateRules(p.SeatUID, rules); err != nil {
		return Plan{}, fmt.Errorf("seatfirewall: internal validation failed: %w", err)
	}

	return Plan{
		Backend:  b.Name(),
		DryRun:   true,
		SeatName: p.SeatName,
		SeatUID:  p.SeatUID,
		Anchor:   anchor,
		Rules:    rules,
		ApplyCommands: []string{
			// Dry-run commands for future audited apply step (NOT executed here):
			// 1. Validate syntax without loading:
			fmt.Sprintf("pfctl -n -a %q -f -", anchor),
			// 2. Load strictly into the seat's isolated sub-anchor:
			fmt.Sprintf("pfctl -a %q -f -", anchor),
			// 3. Acquire a refcounted PF enable token (never blindly disables host PF):
			// Execute the apply/teardown snippets in the same shell; preserve this
			// token for the seat lifetime. Never use global pfctl -d.
			`pf_enable_output=$(pfctl -E 2>&1) && pf_enable_token=$(printf '%s\n' "$pf_enable_output" | sed -n 's/^Token[[:space:]]*:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p') && test -n "$pf_enable_token"`,
		},
		// Teardown flushes only the seat anchor and releases its enable reference.
		TeardownCommand: fmt.Sprintf(`pfctl -a %q -F all && pfctl -X "${pf_enable_token:?missing PF enable token}"`, anchor),
		InspectCommand:  fmt.Sprintf("pfctl -a %q -sr", anchor),
	}, nil
}

// ValidateRules mechanically parses every non-comment PF rule line and refuses:
//   - invalid seatUID (< 500 or 0),
//   - empty rulesets,
//   - any non-pass/block directive (e.g. set, scrub, nat, rdr, anchor, table),
//   - any routing override (route-to, reply-to, dup-to, fastroute) that could
//     bypass host VPN utun routing,
//   - any rule lacking an exact positive 'user <seatUID>' match (rejecting
//     missing user clauses, wrong UIDs, negated operators like '!=', ranges,
//     or multi-UID lists),
//   - missing an unconditional outbound quick deny for the seat's TCP/UDP traffic,
//   - ICMP/ICMPv6 user rules, which PF cannot attribute to a UID.
func (*MacOSPFBackend) ValidateRules(seatUID uint32, rules string) error {
	if seatUID == 0 || seatUID < MinSeatUID {
		return fmt.Errorf("seatfirewall: hard refusal: invalid seat UID %d (must be >= %d)", seatUID, MinSeatUID)
	}
	wantUID := strconv.FormatUint(uint64(seatUID), 10)
	lines := strings.Split(rules, "\n")
	ruleCount := 0
	hasDefaultDeny := false

	for idx, raw := range lines {
		lineNum := idx + 1
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline trailing comments conservatively.
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = strings.TrimSpace(line[:hash])
			if line == "" {
				continue
			}
		}
		ruleCount++
		tokens := strings.Fields(line)
		if len(tokens) == 0 {
			continue
		}
		first := strings.ToLower(tokens[0])
		if first != "pass" && first != "block" {
			return fmt.Errorf("seatfirewall: line %d: forbidden directive %q (only pass/block rules permitted in seat sub-anchor)", lineNum, tokens[0])
		}
		for _, token := range tokens {
			if strings.EqualFold(token, "icmp") || strings.EqualFold(token, "icmp6") {
				return fmt.Errorf("seatfirewall: line %d: PF cannot attribute ICMP/ICMPv6 to a user UID", lineNum)
			}
		}
		if err := validateRuleTokens(lineNum, tokens, wantUID); err != nil {
			return err
		}
		// Recognize only unconditional deny forms, never a port/address-limited
		// block or a comment that merely mentions the required rule.
		deny := strings.Join(tokens, " ")
		for _, action := range []string{"block", "block return", "block drop"} {
			if deny == action+" out quick all user "+wantUID ||
				deny == action+" out quick proto { tcp udp } all user "+wantUID {
				hasDefaultDeny = true
			}
		}
	}
	if ruleCount == 0 {
		return errors.New("seatfirewall: ruleset contains zero PF rules")
	}
	if !hasDefaultDeny {
		return errors.New("seatfirewall: ruleset requires an explicit outbound default-deny rule for the seat UID")
	}
	return nil
}

func validateRuleTokens(lineNum int, tokens []string, wantUID string) error {
	// Reject any routing override that could bypass host VPN utun routing.
	for _, tok := range tokens {
		lt := strings.ToLower(tok)
		switch lt {
		case "route-to", "reply-to", "dup-to", "fastroute", "divert-to", "divert-reply":
			return fmt.Errorf("seatfirewall: line %d: forbidden routing override %q (must honor host VPN/utun routing)", lineNum, tok)
		}
	}
	// Mechanically require an exact positive 'user <wantUID>' clause.
	matchedUser := 0
	for i := 0; i < len(tokens); i++ {
		if strings.ToLower(tokens[i]) != "user" {
			continue
		}
		if i+1 >= len(tokens) {
			return fmt.Errorf("seatfirewall: line %d: dangling 'user' token", lineNum)
		}
		next := tokens[i+1]
		// Refuse negated/range/group forms like '!=', '<', '>', '{', '='.
		if next != wantUID {
			return fmt.Errorf("seatfirewall: line %d: rule must match exact 'user %s', got 'user %s'", lineNum, wantUID, next)
		}
		matchedUser++
	}
	if matchedUser != 1 {
		return fmt.Errorf("seatfirewall: line %d: missing required exact 'user %s' match", lineNum, wantUID)
	}
	return nil
}
