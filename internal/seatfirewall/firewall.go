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
	expectedPort := p.ProxyPort
	if p.UnixSocketOnly {
		expectedPort = 0
	}
	if err := b.ValidateLoadedRules(p.SeatUID, expectedPort, rules); err != nil {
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

// ValidateRules mechanically parses every non-comment PF rule line (accepting
// both input syntax and macOS `pfctl -sr` canonicalized readback such as
// `user = <uid>`, `port = <port>`, `flags S/SA keep state`, and split
// `proto tcp` / `proto udp` deny lines) and refuses:
//   - invalid seatUID (< 500 or 0),
//   - empty rulesets,
//   - any non-pass/block directive (e.g. set, scrub, nat, rdr, anchor, table),
//   - any routing override (route-to, reply-to, dup-to, fastroute) that could
//     bypass host VPN utun routing,
//   - any rule lacking an exact positive 'user <seatUID>' or 'user = <seatUID>'
//     match (rejecting missing user clauses, wrong UIDs, negated operators like
//     '!=', '<', '>', ranges, or multi-UID lists),
//   - any unexpected pass rule (only outbound quick TCP on lo0 to 127.0.0.1 or
//     ::1 on a single exact TCP port is allowed),
//   - missing an unconditional outbound quick deny for the seat's TCP/UDP traffic,
//   - ICMP/ICMPv6 user rules, which PF cannot attribute to a UID.
func (b *MacOSPFBackend) ValidateRules(seatUID uint32, rules string) error {
	return b.validateRules(seatUID, false, 0, rules)
}

// ValidateLoadedRules performs all ValidateRules checks and additionally enforces
// that every `pass` rule matches exact `proxyPort` (when proxyPort > 0) or
// refuses all `pass` rules (when proxyPort == 0, i.e. unix-socket-only mode).
func (b *MacOSPFBackend) ValidateLoadedRules(seatUID uint32, proxyPort uint16, rules string) error {
	return b.validateRules(seatUID, true, proxyPort, rules)
}

func (*MacOSPFBackend) validateRules(seatUID uint32, checkPort bool, proxyPort uint16, rules string) error {
	if seatUID == 0 || seatUID < MinSeatUID {
		return fmt.Errorf("seatfirewall: hard refusal: invalid seat UID %d (must be >= %d)", seatUID, MinSeatUID)
	}
	wantUID := strconv.FormatUint(uint64(seatUID), 10)
	lines := strings.Split(rules, "\n")
	ruleCount := 0
	hasDefaultDeny := false
	hasDenyTCP := false
	hasDenyUDP := false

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
		if first == "pass" {
			if err := validatePassRule(lineNum, tokens, wantUID, checkPort, proxyPort); err != nil {
				return err
			}
			continue
		}
		// Recognize only unconditional outbound quick deny forms (both input
		// form and macOS `pfctl -sr` canonicalized `user = <uid>` / split TCP+UDP
		// readback), never a port/address-limited block.
		deny := normalizeCanonicalUserClause(tokens, wantUID)
		for _, action := range []string{"block", "block return", "block drop"} {
			for _, scope := range []string{"all", "from any to any"} {
				switch deny {
				case action + " out quick " + scope + " user " + wantUID,
					action + " out quick proto { tcp udp } " + scope + " user " + wantUID:
					hasDefaultDeny = true
				case action + " out quick proto tcp " + scope + " user " + wantUID:
					hasDenyTCP = true
				case action + " out quick proto udp " + scope + " user " + wantUID:
					hasDenyUDP = true
				}
			}
		}
	}
	if ruleCount == 0 {
		return errors.New("seatfirewall: ruleset contains zero PF rules")
	}
	if !hasDefaultDeny && !(hasDenyTCP && hasDenyUDP) {
		return errors.New("seatfirewall: ruleset requires an explicit outbound default-deny rule for the seat UID")
	}
	return nil
}

func isPFComparisonOrRangeOp(tok string) bool {
	switch tok {
	case "=", "!=", "<", "<=", ">", ">=", "<>", "><", ":":
		return true
	}
	return false
}

// consumeExactUser consumes `user <wantUID>` or macOS `pfctl -sr` canonicalized
// `user = <wantUID>` starting at tokens[idx] == "user", returning the index of
// the next unconsumed token. Strictly refuses `!=`, `<`, `>`, ranges, lists,
// dangling `=`, or wrong UIDs.
func consumeExactUser(lineNum int, tokens []string, idx int, wantUID string) (int, error) {
	if idx+1 >= len(tokens) {
		return idx, fmt.Errorf("seatfirewall: line %d: dangling 'user' token", lineNum)
	}
	next := tokens[idx+1]
	valIdx := idx + 1
	if next == "=" {
		if idx+2 >= len(tokens) {
			return idx, fmt.Errorf("seatfirewall: line %d: rule must match exact 'user %s', got dangling 'user ='", lineNum, wantUID)
		}
		valIdx = idx + 2
		next = tokens[valIdx]
	}
	if next != wantUID {
		return idx, fmt.Errorf("seatfirewall: line %d: rule must match exact 'user %s', got 'user %s'", lineNum, wantUID, strings.Join(tokens[idx+1:valIdx+1], " "))
	}
	if valIdx+1 < len(tokens) && isPFComparisonOrRangeOp(tokens[valIdx+1]) {
		return idx, fmt.Errorf("seatfirewall: line %d: rule must match exact 'user %s', got range/comparison operator %q", lineNum, wantUID, tokens[valIdx+1])
	}
	return valIdx + 1, nil
}

// normalizeCanonicalUserClause collapses an already-validated `user = <wantUID>`
// clause to `user <wantUID>` and lowercases tokens for deterministic default-deny matching.
func normalizeCanonicalUserClause(tokens []string, wantUID string) string {
	out := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		if strings.EqualFold(tokens[i], "user") && i+2 < len(tokens) && tokens[i+1] == "=" && tokens[i+2] == wantUID {
			out = append(out, "user", wantUID)
			i += 2
			continue
		}
		out = append(out, strings.ToLower(tokens[i]))
	}
	return strings.Join(out, " ")
}

func validatePassRule(lineNum int, tokens []string, wantUID string, checkPort bool, proxyPort uint16) error {
	if checkPort && proxyPort == 0 {
		return fmt.Errorf("seatfirewall: line %d: unexpected pass rule (unix-socket-only mode forbids TCP pass rules)", lineNum)
	}
	// Minimum valid pass rule:
	// pass out quick on lo0 (inet|inet6) proto tcp from <src> to <dst> port <p> user <uid>
	if len(tokens) < 16 {
		return fmt.Errorf("seatfirewall: line %d: unexpected pass rule format", lineNum)
	}
	if !strings.EqualFold(tokens[0], "pass") ||
		!strings.EqualFold(tokens[1], "out") ||
		!strings.EqualFold(tokens[2], "quick") ||
		!strings.EqualFold(tokens[3], "on") ||
		tokens[4] != "lo0" ||
		!strings.EqualFold(tokens[6], "proto") ||
		!strings.EqualFold(tokens[7], "tcp") ||
		!strings.EqualFold(tokens[8], "from") ||
		!strings.EqualFold(tokens[10], "to") ||
		!strings.EqualFold(tokens[12], "port") {
		return fmt.Errorf("seatfirewall: line %d: unexpected pass rule (only outbound quick TCP on lo0 to loopback proxy port is permitted)", lineNum)
	}
	var loopback string
	switch strings.ToLower(tokens[5]) {
	case "inet":
		loopback = "127.0.0.1"
	case "inet6":
		loopback = "::1"
	default:
		return fmt.Errorf("seatfirewall: line %d: pass rule must specify inet or inet6, got %q", lineNum, tokens[5])
	}
	src := strings.ToLower(tokens[9])
	if src != loopback && src != "any" {
		return fmt.Errorf("seatfirewall: line %d: pass rule source %q must be %s or any", lineNum, tokens[9], loopback)
	}
	dst := strings.ToLower(tokens[11])
	if dst != loopback {
		return fmt.Errorf("seatfirewall: line %d: pass rule target %q must be loopback %s", lineNum, tokens[11], loopback)
	}
	i := 13
	if i < len(tokens) && tokens[i] == "=" {
		i++
	}
	if i >= len(tokens) {
		return fmt.Errorf("seatfirewall: line %d: missing port in pass rule", lineNum)
	}
	portTok := tokens[i]
	if portTok == "" || strings.TrimLeft(portTok, "0123456789") != "" {
		return fmt.Errorf("seatfirewall: line %d: pass rule must match exact numeric port, got %q", lineNum, portTok)
	}
	portNum, err := strconv.ParseUint(portTok, 10, 16)
	if err != nil || portNum == 0 {
		return fmt.Errorf("seatfirewall: line %d: invalid TCP port %q in pass rule", lineNum, portTok)
	}
	i++
	if i < len(tokens) && isPFComparisonOrRangeOp(tokens[i]) {
		return fmt.Errorf("seatfirewall: line %d: pass rule forbids port range/comparison operator %q", lineNum, tokens[i])
	}
	if checkPort && uint16(portNum) != proxyPort {
		return fmt.Errorf("seatfirewall: line %d: pass rule port %d does not match expected proxy port %d", lineNum, portNum, proxyPort)
	}
	seenUser := false
	seenFlags := false
	seenKeep := false
	for i < len(tokens) {
		switch strings.ToLower(tokens[i]) {
		case "user":
			if seenUser {
				return fmt.Errorf("seatfirewall: line %d: duplicate 'user' clause in pass rule", lineNum)
			}
			nextIdx, err := consumeExactUser(lineNum, tokens, i, wantUID)
			if err != nil {
				return err
			}
			seenUser = true
			i = nextIdx
		case "flags":
			if seenFlags || i+1 >= len(tokens) || !strings.EqualFold(tokens[i+1], "S/SA") {
				return fmt.Errorf("seatfirewall: line %d: unexpected flags clause in pass rule", lineNum)
			}
			seenFlags = true
			i += 2
		case "keep":
			if seenKeep || i+1 >= len(tokens) || !strings.EqualFold(tokens[i+1], "state") {
				return fmt.Errorf("seatfirewall: line %d: unexpected keep clause in pass rule", lineNum)
			}
			seenKeep = true
			i += 2
		default:
			return fmt.Errorf("seatfirewall: line %d: unexpected token %q in pass rule", lineNum, tokens[i])
		}
	}
	if !seenUser {
		return fmt.Errorf("seatfirewall: line %d: missing required exact 'user %s' match", lineNum, wantUID)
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
	// Mechanically require an exact positive 'user <wantUID>' or macOS
	// `pfctl -sr` canonicalized 'user = <wantUID>' clause.
	matchedUser := 0
	for i := 0; i < len(tokens); {
		if strings.ToLower(tokens[i]) != "user" {
			i++
			continue
		}
		nextIdx, err := consumeExactUser(lineNum, tokens, i, wantUID)
		if err != nil {
			return err
		}
		matchedUser++
		i = nextIdx
	}
	if matchedUser != 1 {
		return fmt.Errorf("seatfirewall: line %d: missing required exact 'user %s' match", lineNum, wantUID)
	}
	return nil
}
