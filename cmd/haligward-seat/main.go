// Command haligward-seat is the zero-side-effect Step-0 OS-isolation and
// credential probe harness for unprivileged macOS seat experiments.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/seatprobe"
)

const usageText = `haligward-seat: Step-0 OS-isolation and credential probe harness (zero hidden OS mutations)

Usage:
  haligward-seat plan --user <name> [--home /Users/<name>] [--group haligward-ipc] [--json]
  haligward-seat check-isolation --user <name> [--home <path>] [--operator-home <path>] [--interactive-sudo] [--json]
  haligward-seat probe --user <name> [--home <path>] [--harnesses <csv>] [--out <dir>] [--exec-mode sudo|asuser] [--interactive-sudo] [--skip-call] [--dry-run] [--json]
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usageText)
		return 0
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "check-isolation":
		return runCheckIsolation(args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "haligward-seat: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func runPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var user, home, group string
	var jsonOut bool
	fs.StringVar(&user, "user", "", "unprivileged macOS seat username (required)")
	fs.StringVar(&home, "home", "", "shifted home directory (defaults to /Users/<user>)")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "optional shared IPC group")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON plan")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: plan accepts flags only")
		return 2
	}
	res, err := seatprobe.BuildPlan(seatprobe.PlanOptions{
		User:  user,
		Home:  home,
		Group: group,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderPlan(res))
	return 0
}

func runCheckIsolation(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-isolation", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var user, home, operatorHome string
	var interactiveSudo, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&user, "user", "", "unprivileged seat username (required)")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory to verify EACCES against")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "allow interactive sudo password prompts instead of sudo -n")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "per-check timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: check-isolation accepts flags only")
		return 2
	}
	rep, err := seatprobe.CheckIsolation(context.Background(), seatprobe.CheckIsolationOptions{
		User:            user,
		SeatHome:        home,
		OperatorHome:    operatorHome,
		InteractiveSudo: interactiveSudo,
		Timeout:         timeout,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, rep); code != 0 {
			return code
		}
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderIsolationReport(rep))
	}
	if !rep.Passed {
		return 1
	}
	return 0
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var user, home, harnessesCSV, outDir, execMode string
	var interactiveSudo, dryRun, skipCall, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&user, "user", "", "unprivileged seat username (required)")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to registered Step-0 matrix)")
	fs.StringVar(&outDir, "out", "", "artifact output directory (defaults to /tmp/haligward-seat-probe-<timestamp>)")
	fs.StringVar(&execMode, "exec-mode", seatprobe.ExecModeSudo, "execution wrapper: sudo or asuser")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "allow interactive sudo password prompts instead of sudo -n")
	fs.BoolVar(&skipCall, "skip-call", false, "skip minimal headless call probe after auth/status probe")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned commands and isolated env without executing")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 25*time.Second, "per-command probe timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: probe accepts flags only")
		return 2
	}
	var harnesses []string
	if strings.TrimSpace(harnessesCSV) != "" {
		harnesses = []string{harnessesCSV}
	}
	rep, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		User:            user,
		SeatHome:        home,
		Harnesses:       harnesses,
		OutDir:          outDir,
		ExecMode:        execMode,
		InteractiveSudo: interactiveSudo,
		DryRun:          dryRun,
		SkipCall:        skipCall,
		Timeout:         timeout,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, rep)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderSummaryMarkdown(rep))
	if rep.OutDir != "" {
		_, _ = fmt.Fprintf(stdout, "\nArtifacts written to: %s/report.json and %s/SUMMARY.md\n", rep.OutDir, rep.OutDir)
	}
	return 0
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_, _ = fmt.Fprintln(stderr, "haligward-seat:", err)
		return 1
	}
	return 0
}
