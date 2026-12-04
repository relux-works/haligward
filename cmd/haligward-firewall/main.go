// Command haligward-firewall compiles and mechanically validates dry-run
// per-seat egress firewall plans. It performs ZERO live firewall/PF mutations.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"

	"github.com/relux-works/haligward/internal/seatfirewall"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "plan":
		return cmdPlan(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "haligward-firewall: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage (DRY-RUN ONLY — performs ZERO live PF mutations):
  haligward-firewall plan     --seat <name> --uid <uid> [--proxy-port <port> | --unix-only] [--ipv6] [--json]
  haligward-firewall validate --uid <uid> --rules <path>
`)
}

func cmdPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seat := fs.String("seat", "", "seat name")
	uid := fs.Uint64("uid", 0, "seat OS UID (>= 500, never root or operator)")
	proxyPort := fs.Uint("proxy-port", 0, "loopback TCP port of haligward-proxy")
	unixOnly := fs.Bool("unix-only", false, "deny all TCP/UDP including loopback TCP (ICMP requires OS privilege controls)")
	allowIPv6 := fs.Bool("ipv6", false, "also allow [::1]:proxy-port loopback TCP")
	asJSON := fs.Bool("json", false, "output JSON plan")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *uid > math.MaxUint32 {
		fmt.Fprintln(stderr, "haligward-firewall: --uid must be <= 4294967295")
		return 2
	}
	if *proxyPort > 65535 {
		fmt.Fprintln(stderr, "haligward-firewall: --proxy-port must be <= 65535")
		return 2
	}

	var sudoUID uint32
	if raw := os.Getenv("SUDO_UID"); raw != "" {
		if parsed, err := strconv.ParseUint(raw, 10, 32); err == nil {
			sudoUID = uint32(parsed)
		}
	}
	fw := seatfirewall.NewMacOSPFBackend()
	plan, err := fw.Plan(seatfirewall.Policy{
		SeatName:          *seat,
		SeatUID:           uint32(*uid),
		OperatorUID:       uint32(os.Getuid()),
		SudoUID:           sudoUID,
		ProxyPort:         uint16(*proxyPort),
		UnixSocketOnly:    *unixOnly,
		AllowLoopbackIPv6: *allowIPv6,
	})
	if err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(plan)
		return 0
	}
	fmt.Fprintf(stdout, "Backend:  %s (DRY-RUN ONLY — ZERO LIVE PF MUTATIONS)\n", plan.Backend)
	fmt.Fprintf(stdout, "Anchor:   %s\n", plan.Anchor)
	fmt.Fprintf(stdout, "Teardown: %s\n", plan.TeardownCommand)
	fmt.Fprintf(stdout, "Inspect:  %s\n\n", plan.InspectCommand)
	fmt.Fprint(stdout, plan.Rules)
	return 0
}

func cmdValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	uid := fs.Uint64("uid", 0, "expected seat OS UID")
	rulesPath := fs.String("rules", "", "path to PF rules file to validate")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *uid > math.MaxUint32 {
		fmt.Fprintln(stderr, "haligward-firewall: --uid must be <= 4294967295")
		return 2
	}
	if *rulesPath == "" {
		fmt.Fprintln(stderr, "haligward-firewall: --rules is required")
		return 2
	}
	raw, err := os.ReadFile(*rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: read rules: %v\n", err)
		return 1
	}
	fw := seatfirewall.NewMacOSPFBackend()
	if err := fw.ValidateRules(uint32(*uid), string(raw)); err != nil {
		fmt.Fprintf(stderr, "haligward-firewall: INVALID: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: all PF rules mechanically scoped to user %d\n", *uid)
	return 0
}
