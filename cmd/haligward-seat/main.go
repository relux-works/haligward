// Command haligward-seat is the Step-0 OS-isolation, seat lifecycle, and
// credential probe CLI for unprivileged macOS seat experiments.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/harnessregistry"
	"github.com/relux-works/haligward/internal/seatplugins"
	"github.com/relux-works/haligward/internal/seatprobe"
)

const usageText = `haligward-seat: Step-0 OS-isolation, seat lifecycle, plugins, and credential probe CLI

Usage:
  haligward-seat init --user <name> [--home /Users/<name>] [--group haligward-ipc] [--full-name <name>] [--hidden=true] [--harnesses <csv>] [--out seat.json] [--force]
  haligward-seat create (--config seat.json | --user <name>) [--home <path>] [--group <name>] [--apply] [--skip-sync-bins] [--skip-plugins] [--skip-isolation-check] [--json]   (alias: provision)
  haligward-seat verify (--config seat.json | --user <name>) [--home <path>] [--operator-home <path>] [--interactive-sudo] [--quiet] [--json]
  haligward-seat sync-bins [--config seat.json] [--harnesses <csv>] [--dest /opt/haligward/bin] [--apply] [--json]
  haligward-seat sync-auth (--config seat.json | --user <name>) [--home <path>] [--harnesses <csv>] [--<harness>-token-file <0600-path>] [--apply] [--json]
  haligward-seat delete (--config seat.json | --user <name>) [--home <path>] [--group <name>] [--remove-group] [--skip-plugins] [--apply] [--json]                              (alias: destroy)
  haligward-seat check-isolation (--config seat.json | --user <name>) [--home <path>] [--operator-home <path>] [--interactive-sudo] [--quiet] [--json]
  haligward-seat login (--config seat.json | --user <name>) --harness <name> [--home <path>] [--exec-mode sudo|asuser] [--interactive-sudo] [--dry-run] [--json]
  haligward-seat probe (--config seat.json | --user <name>) [--home <path>] [--harnesses <csv>] [--out <dir>] [--exec-mode sudo|asuser] [--interactive-sudo] [--skip-call] [--force-unauth-probe] [--call-timeout 25s] [--quiet] [--dry-run] [--json]
  haligward-seat plan (--config seat.json | --user <name>) [--home /Users/<name>] [--group haligward-ipc] [--json]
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
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "create", "provision":
		return runProvision(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "sync-bins":
		return runSyncBins(args[1:], stdout, stderr)
	case "sync-auth":
		return runSyncAuth(args[1:], stdout, stderr)
	case "delete", "destroy":
		return runDestroy(args[1:], stdout, stderr)
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "check-isolation":
		return runCheckIsolation(args[1:], stdout, stderr)
	case "login":
		return runLogin(args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "haligward-seat: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func splitCSV(csv string) []string {
	var out []string
	for _, tok := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func loadAndMergeSeatConfig(fs *flag.FlagSet, configPath, user, home, group, fullName string, hidden bool, harnessesCSV string) (seatprobe.SeatConfig, error) {
	var cfg seatprobe.SeatConfig
	if strings.TrimSpace(configPath) != "" {
		loaded, err := seatprobe.LoadSeatConfig(strings.TrimSpace(configPath))
		if err != nil {
			return seatprobe.SeatConfig{}, err
		}
		cfg = loaded
	} else {
		cfg.Version = seatprobe.SeatConfigSchemaVersion
		cfg.Hidden = true
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if setFlags["user"] {
		cfg.User = strings.TrimSpace(user)
	}
	if setFlags["home"] {
		cfg.Home = strings.TrimSpace(home)
	}
	if setFlags["group"] {
		cfg.Group = strings.TrimSpace(group)
	}
	if setFlags["full-name"] {
		cfg.FullName = strings.TrimSpace(fullName)
	}
	if setFlags["hidden"] {
		cfg.Hidden = hidden
	}
	if setFlags["harnesses"] {
		cfg.Harnesses = splitCSV(harnessesCSV)
	}
	return cfg.WithDefaults(), nil
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var user, home, group, fullName, harnessesCSV, outPath string
	var hidden, force bool
	fs.StringVar(&user, "user", "", "unprivileged macOS seat username (required)")
	fs.StringVar(&home, "home", "", "shifted home directory (defaults to /Users/<user>)")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "shared IPC group")
	fs.StringVar(&fullName, "full-name", "", "account display name")
	fs.BoolVar(&hidden, "hidden", true, "hide account from macOS login window (IsHidden=1)")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to registered Step-0 matrix)")
	fs.StringVar(&outPath, "out", "seat.json", "output config path ('-' prints to stdout)")
	fs.BoolVar(&force, "force", false, "overwrite existing output file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: init accepts flags only")
		return 2
	}
	cfg, err := seatprobe.NewStarterSeatConfig(user, home, group, fullName, hidden, splitCSV(harnessesCSV))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if strings.TrimSpace(outPath) == "-" {
		return writeJSON(stdout, stderr, cfg)
	}
	if err := seatprobe.SaveSeatConfig(outPath, cfg, force); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Wrote starter SeatConfig to %s (user=%s home=%s group=%s)\n", outPath, cfg.User, cfg.Home, cfg.Group)
	return 0
}

type createCLIReport struct {
	seatprobe.ProvisionReport
	Plugins []seatplugins.PluginReport `json:"plugins,omitempty"`
}

type deleteCLIReport struct {
	seatprobe.DestroyReport
	Plugins []seatplugins.PluginReport `json:"plugins,omitempty"`
}

type verifyCLIReport struct {
	OK        bool                       `json:"ok"`
	Isolation seatprobe.IsolationReport  `json:"isolation"`
	Plugins   []seatplugins.PluginReport `json:"plugins,omitempty"`
}

func runProvision(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, group, fullName, sharedBinDir string
	var hidden, apply, skipSync, skipPlugins, skipIso, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "shifted home directory")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "shared IPC group")
	fs.StringVar(&fullName, "full-name", "", "account display name")
	fs.StringVar(&sharedBinDir, "shared-bin-dir", seatprobe.SharedBinDir, "shared read-only binary staging directory")
	fs.BoolVar(&hidden, "hidden", true, "hide account from macOS login window")
	fs.BoolVar(&apply, "apply", false, "apply OS changes (dry-run by default; requires sudo/root)")
	fs.BoolVar(&skipSync, "skip-sync-bins", false, "skip shared binary staging into /opt/haligward/bin")
	fs.BoolVar(&skipPlugins, "skip-plugins", false, "skip configured SeatPlugins provisioning")
	fs.BoolVar(&skipIso, "skip-isolation-check", false, "skip automatic post-create check-isolation")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per-command timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: create accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, group, fullName, hidden, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	ctx := context.Background()
	rep, err := seatprobe.Provision(ctx, seatprobe.ProvisionOptions{
		Config:             cfg,
		Apply:              apply,
		SkipSyncBins:       skipSync,
		SkipIsolationCheck: skipIso,
		SharedBinDir:       sharedBinDir,
		Timeout:            timeout,
	})
	outRep := createCLIReport{ProvisionReport: rep}
	if err != nil {
		if len(rep.Steps) > 0 {
			if jsonOut {
				_ = writeJSON(stdout, stderr, outRep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderProvisionReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		if apply {
			return 1
		}
		return 2
	}
	if !skipPlugins && rep.OK {
		plugins := seatplugins.DefaultRegistry(seatplugins.Runtime{Timeout: timeout})
		plugReps, perr := seatplugins.ProvisionAll(ctx, cfg, apply, plugins)
		outRep.Plugins = plugReps
		if perr != nil {
			outRep.OK = false
			outRep.Error = perr.Error()
		}
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, outRep); code != 0 {
			return code
		}
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderProvisionReport(rep))
		if len(outRep.Plugins) > 0 {
			_, _ = fmt.Fprint(stdout, "\n"+seatplugins.RenderPluginReports(outRep.Plugins))
		}
	}
	if !outRep.OK {
		return 1
	}
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, operatorHome string
	var interactiveSudo, quiet, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory to verify EACCES against")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then run checks with sudo -n")
	fs.BoolVar(&quiet, "quiet", false, "suppress real-time progress logging on stderr")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 25*time.Second, "per-check timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: verify accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	ctx := context.Background()
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	isoRep, err := seatprobe.CheckIsolation(ctx, seatprobe.CheckIsolationOptions{
		User:            cfg.User,
		ConfigPath:      configPath,
		SeatHome:        cfg.Home,
		OperatorHome:    operatorHome,
		InteractiveSudo: interactiveSudo,
		Timeout:         timeout,
		Progress:        progress,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
		return 2
	}
	plugins := seatplugins.DefaultRegistry(seatplugins.Runtime{
		Timeout:         timeout,
		InteractiveSudo: interactiveSudo,
	})
	plugReps, plugsOK := seatplugins.VerifyAll(ctx, cfg, plugins)
	outRep := verifyCLIReport{
		OK:        isoRep.Passed && plugsOK,
		Isolation: isoRep,
		Plugins:   plugReps,
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, outRep); code != 0 {
			return code
		}
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderIsolationReport(isoRep))
		if len(plugReps) > 0 {
			_, _ = fmt.Fprint(stdout, "\n"+seatplugins.RenderPluginReports(plugReps))
		}
	}
	if !outRep.OK {
		return 1
	}
	return 0
}

func runSyncBins(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync-bins", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, harnessesCSV, destDir string
	var apply, jsonOut bool
	fs.StringVar(&configPath, "config", "", "optional path to seat.json config")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to config or registered Step-0 matrix)")
	fs.StringVar(&destDir, "dest", seatprobe.SharedBinDir, "shared read-only binary staging directory")
	fs.BoolVar(&apply, "apply", false, "copy binaries into shared staging dir (dry-run by default; requires sudo/root)")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: sync-bins accepts flags only")
		return 2
	}
	var harnesses []string
	if strings.TrimSpace(configPath) != "" {
		loaded, err := seatprobe.LoadSeatConfig(strings.TrimSpace(configPath))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 2
		}
		harnesses = loaded.Harnesses
	}
	if strings.TrimSpace(harnessesCSV) != "" {
		harnesses = splitCSV(harnessesCSV)
	}
	rep, err := seatprobe.SyncBins(seatprobe.SyncBinsOptions{
		Harnesses: harnesses,
		DestDir:   destDir,
		Apply:     apply,
	})
	if err != nil {
		if len(rep.Items) > 0 {
			if jsonOut {
				_ = writeJSON(stdout, stderr, rep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncBinsReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		if apply {
			return 1
		}
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, rep)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncBinsReport(rep))
	return 0
}

func runSyncAuth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync-auth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, operatorHome, harnessesCSV string
	var apply, jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory (defaults to SUDO_USER or current home)")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to config or registered Step-0 matrix)")
	fs.BoolVar(&apply, "apply", false, "write 0600 seat-owned auth files (dry-run by default; requires sudo/root)")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")

	// Register per-harness optional 0600 token-file flags dynamically from
	// harnessregistry so harness identifiers stay inside the registry owner.
	tokenFlagPtrs := map[string]*string{}
	for _, t := range harnessregistry.DefaultSeatProbeTargets() {
		if t.AuthSync.TokenFileFlag != "" {
			var v string
			fs.StringVar(&v, t.AuthSync.TokenFileFlag, "", fmt.Sprintf("optional 0600 token file for %s (never reads Keychain)", t.Name))
			tokenFlagPtrs[t.Name] = &v
		}
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: sync-auth accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, "", "", true, harnessesCSV)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	tokenFiles := map[string]string{}
	for name, ptr := range tokenFlagPtrs {
		if p := strings.TrimSpace(*ptr); p != "" {
			tokenFiles[name] = p
		}
	}
	rep, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:         cfg.User,
		ConfigPath:   configPath,
		SeatHome:     cfg.Home,
		OperatorHome: operatorHome,
		Harnesses:    cfg.Harnesses,
		TokenFiles:   tokenFiles,
		Apply:        apply,
	})
	if err != nil {
		if len(rep.Harnesses) > 0 {
			if jsonOut {
				_ = writeJSON(stdout, stderr, rep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncAuthReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) || apply {
			return 1
		}
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, rep)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncAuthReport(rep))
	return 0
}

func runDestroy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, group string
	var apply, removeGroup, skipPlugins, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "seat home directory")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "shared IPC group")
	fs.BoolVar(&apply, "apply", false, "apply deletion (dry-run by default; requires sudo/root and valid seat marker)")
	fs.BoolVar(&removeGroup, "remove-group", false, "also delete the shared IPC group")
	fs.BoolVar(&skipPlugins, "skip-plugins", false, "skip revoking registered SeatPlugin Deploy Keys before deletion")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per-command timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: delete accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, group, "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	ctx := context.Background()
	plugins := seatplugins.DefaultRegistry(seatplugins.Runtime{Timeout: timeout})

	// Safety ordering: on --apply, verify marker + root BEFORE revoking any
	// remote plugin keys so refused deletes on non-seat accounts are 100% no-ops.
	var plugReps []seatplugins.PluginReport
	if !skipPlugins && apply {
		if _, merr := seatprobe.VerifySeatMarker(cfg.User, cfg.Home); merr == nil && os.Geteuid() == 0 {
			var perr error
			plugReps, perr = seatplugins.RevokeAll(ctx, cfg, true, plugins)
			if perr != nil {
				outRep := deleteCLIReport{
					DestroyReport: seatprobe.DestroyReport{
						Applied:       true,
						OK:            false,
						User:          cfg.User,
						Home:          cfg.Home,
						Group:         cfg.Group,
						MarkerPath:    seatprobe.MarkerPath(cfg.Home),
						MarkerPresent: true,
						Error:         "plugin revoke failed (aborting seat deletion so state is preserved): " + perr.Error(),
					},
					Plugins: plugReps,
				}
				if jsonOut {
					_ = writeJSON(stdout, stderr, outRep)
				} else {
					_, _ = fmt.Fprint(stdout, seatplugins.RenderPluginReports(plugReps))
					_, _ = fmt.Fprintln(stderr, outRep.Error)
				}
				return 1
			}
		}
	}

	rep, err := seatprobe.Destroy(ctx, seatprobe.DestroyOptions{
		Config:      cfg,
		Apply:       apply,
		RemoveGroup: removeGroup,
		Timeout:     timeout,
	})
	if !skipPlugins && !apply && err == nil {
		plugReps, _ = seatplugins.RevokeAll(ctx, cfg, false, plugins)
	}
	outRep := deleteCLIReport{DestroyReport: rep, Plugins: plugReps}
	if err != nil {
		if rep.User != "" {
			if jsonOut {
				_ = writeJSON(stdout, stderr, outRep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderDestroyReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, outRep); code != 0 {
			return code
		}
	} else {
		if len(plugReps) > 0 {
			_, _ = fmt.Fprint(stdout, seatplugins.RenderPluginReports(plugReps)+"\n")
		}
		_, _ = fmt.Fprint(stdout, seatprobe.RenderDestroyReport(rep))
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func runPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, group string
	var jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged macOS seat username")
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
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, group, "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	res, err := seatprobe.BuildPlan(seatprobe.PlanOptions{
		User:  cfg.User,
		Home:  cfg.Home,
		Group: cfg.Group,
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
	var configPath, user, home, operatorHome string
	var interactiveSudo, quiet, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory to verify EACCES against")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then run checks with sudo -n")
	fs.BoolVar(&quiet, "quiet", false, "suppress real-time progress logging on stderr")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "per-check timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: check-isolation accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	rep, err := seatprobe.CheckIsolation(context.Background(), seatprobe.CheckIsolationOptions{
		User:            cfg.User,
		ConfigPath:      configPath,
		SeatHome:        cfg.Home,
		OperatorHome:    operatorHome,
		InteractiveSudo: interactiveSudo,
		Timeout:         timeout,
		Progress:        progress,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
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

func runLogin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, harness, execMode string
	var interactiveSudo, dryRun, jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&harness, "harness", "", "registered harness name to authenticate (required)")
	fs.StringVar(&execMode, "exec-mode", seatprobe.ExecModeSudo, "execution wrapper: sudo or asuser")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", true, "allow interactive sudo password prompts (set false for sudo -n)")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned interactive login command without executing")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON plan (with --dry-run)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: login accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	plan, code, err := seatprobe.RunLogin(context.Background(), seatprobe.LoginOptions{
		User:            cfg.User,
		ConfigPath:      configPath,
		SeatHome:        cfg.Home,
		Harness:         harness,
		ExecMode:        execMode,
		InteractiveSudo: interactiveSudo,
		DryRun:          dryRun,
		Stdin:           os.Stdin,
		Stdout:          stdout,
		Stderr:          stderr,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if code != 0 {
			return code
		}
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
		return 2
	}
	if dryRun {
		if jsonOut {
			return writeJSON(stdout, stderr, plan)
		}
		_, _ = fmt.Fprint(stdout, seatprobe.RenderLoginPlan(plan))
	}
	return code
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, user, home, harnessesCSV, outDir, execMode string
	var interactiveSudo, dryRun, skipCall, forceUnauth, quiet, jsonOut bool
	var timeout, callTimeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to config or registered Step-0 matrix)")
	fs.StringVar(&outDir, "out", "", "artifact output directory (defaults to /tmp/haligward-seat-probe-<timestamp>)")
	fs.StringVar(&execMode, "exec-mode", seatprobe.ExecModeSudo, "execution wrapper: sudo or asuser")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then run sub-probes with sudo -n")
	fs.BoolVar(&skipCall, "skip-call", false, "skip minimal headless call probe after auth/status probe")
	fs.BoolVar(&forceUnauth, "force-unauth-probe", false, "run auth/call probes even for browser-popup harnesses without local OAuth files")
	fs.BoolVar(&quiet, "quiet", false, "suppress real-time progress logging on stderr")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned commands and isolated env without executing")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 25*time.Second, "per-command probe timeout (lookup/version/auth/dev-tools)")
	fs.DurationVar(&callTimeout, "call-timeout", 25*time.Second, "timeout for each live harness call probe")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: probe accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, user, home, "", "", true, harnessesCSV)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	rep, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		User:             cfg.User,
		ConfigPath:       configPath,
		SeatHome:         cfg.Home,
		Harnesses:        cfg.Harnesses,
		OutDir:           outDir,
		ExecMode:         execMode,
		InteractiveSudo:  interactiveSudo,
		DryRun:           dryRun,
		SkipCall:         skipCall,
		ForceUnauthProbe: forceUnauth,
		Timeout:          timeout,
		CallTimeout:      callTimeout,
		Progress:         progress,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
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
