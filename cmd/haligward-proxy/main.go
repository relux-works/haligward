// Command haligward-proxy runs the host-side zero-secret credential-injecting
// proxy for isolated Haligward seats (Mode A BASE_URL + Mode B selective HTTPS
// MITM with ephemeral CA and pure TCP passthrough on non-allowlisted hosts).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/relux-works/haligward/internal/harnessregistry"
	"github.com/relux-works/haligward/internal/seatproxy"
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
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "exec":
		return cmdExec(args[1:], stdout, stderr)
	case "self-test":
		return cmdSelfTest(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "haligward-proxy: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	var names []string
	for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
		names = append(names, p.Name)
	}
	fmt.Fprintf(w, `Usage:
  haligward-proxy run       [flags]            Start zero-secret broker daemon
  haligward-proxy exec      [flags] -- <cmd>   Run command inside zero-secret proxy env
  haligward-proxy self-test [--json]           Run hermetic Mode A/B + zero-leak self-test

Supported profiles: %s
`, strings.Join(names, ", "))
}

func cmdSelfTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("self-test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep := seatproxy.RunSelfTest()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, c := range rep.Checks {
			status := "PASS"
			if !c.Passed {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "[%s] %s: %s\n", status, c.Name, c.Detail)
		}
	}
	if !rep.Passed {
		return 1
	}
	return 0
}

type runSummary struct {
	ListenAddr   string                    `json:"listen_addr"`
	UnixSocket   string                    `json:"unix_socket,omitempty"`
	CABundlePath string                    `json:"ca_bundle_path,omitempty"`
	SeatEnvDir   string                    `json:"seat_env_dir,omitempty"`
	Profiles     map[string]profileSummary `json:"profiles"`
}

type profileSummary struct {
	Loaded      bool              `json:"loaded"`
	ModeAURL    string            `json:"mode_a_url,omitempty"`
	MissingHint string            `json:"missing_hint,omitempty"`
	SeatEnv     map[string]string `json:"seat_env,omitempty"`
}

func registerTokenFileFlags(fs *flag.FlagSet) map[string]*string {
	out := map[string]*string{}
	for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
		if p.TokenFileFlag != "" {
			out[p.Name] = fs.String(p.TokenFileFlag, "", "optional 0600 operator token file for "+p.Name)
		}
	}
	return out
}

func resolveTokenFiles(flagPtrs map[string]*string) map[string]string {
	out := map[string]string{}
	for k, ptr := range flagPtrs {
		if ptr != nil && strings.TrimSpace(*ptr) != "" {
			out[k] = strings.TrimSpace(*ptr)
		}
	}
	return out
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listenAddr := fs.String("listen", "127.0.0.1:0", "loopback TCP listen address")
	unixSocket := fs.String("unix-socket", "", "optional per-seat Unix socket path")
	allowUID := fs.Int("allow-uid", -1, "required peer UID when --unix-socket is set")
	harnessesCSV := fs.String("harnesses", "", "comma-separated profile names (default: all)")
	seatEnvDir := fs.String("seat-env-dir", "", "optional directory to write CA bundle and dummy seat macro files")
	operatorHome := fs.String("operator-home", "", "operator home directory for file-backed credentials (never reads Keychain)")
	blockUnknown := fs.Bool("block-unknown", false, "return 403 on CONNECT to non-allowlisted hosts instead of pure TCP passthrough")
	readyFile := fs.String("ready-file", "", "optional path to write ready JSON metadata (contains zero real secrets)")
	auditStderr := fs.Bool("audit-stderr", false, "log sanitized proxy audit events to stderr")
	tokFlags := registerTokenFileFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	profiles, err := selectProfiles(*harnessesCSV)
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy: %v\n", err)
		return 2
	}
	opHome := strings.TrimSpace(*operatorHome)
	if opHome == "" {
		opHome, _ = os.UserHomeDir()
	}
	loadOpts := seatproxy.LoadOptions{
		OperatorHome: opHome,
		TokenFiles:   resolveTokenFiles(tokFlags),
	}

	var bindings []*seatproxy.SecretBinding
	summary := runSummary{Profiles: map[string]profileSummary{}}
	for _, p := range profiles {
		bind, found, lerr := seatproxy.LoadBindingForProfile(p, loadOpts)
		if lerr != nil {
			fmt.Fprintf(stderr, "haligward-proxy: %v\n", lerr)
			return 1
		}
		if !found {
			summary.Profiles[p.Name] = profileSummary{Loaded: false, MissingHint: p.MissingCredHint}
			continue
		}
		bindings = append(bindings, bind)
		summary.Profiles[p.Name] = profileSummary{Loaded: true}
	}

	var auditSink func(seatproxy.AuditEvent)
	if *auditStderr {
		auditSink = func(ev seatproxy.AuditEvent) {
			if ev.Error != "" {
				fmt.Fprintf(stderr, "[haligward-proxy] %s %s harness=%s host=%s path=%s injected=%v status=%d err=%q\n",
					ev.Mode, ev.Action, ev.Harness, ev.Host, ev.Path, ev.Injected, ev.Status, ev.Error)
				return
			}
			fmt.Fprintf(stderr, "[haligward-proxy] %s %s harness=%s host=%s path=%s injected=%v status=%d\n",
				ev.Mode, ev.Action, ev.Harness, ev.Host, ev.Path, ev.Injected, ev.Status)
		}
	}

	broker, err := seatproxy.NewBroker(seatproxy.BrokerConfig{
		Bindings:            bindings,
		BlockNonAllowlisted: *blockUnknown,
		AuditSink:           auditSink,
	})
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy: %v\n", err)
		return 1
	}
	defer broker.Close()

	boundAddr, err := broker.StartTCP(*listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy: %v\n", err)
		return 1
	}
	summary.ListenAddr = boundAddr

	if strings.TrimSpace(*unixSocket) != "" {
		if *allowUID < 0 {
			fmt.Fprintln(stderr, "haligward-proxy: --allow-uid is required when --unix-socket is set")
			return 2
		}
		if err := broker.StartUnix(*unixSocket, uint32(*allowUID), 0o660); err != nil {
			fmt.Fprintf(stderr, "haligward-proxy: %v\n", err)
			return 1
		}
		summary.UnixSocket = *unixSocket
	}

	if strings.TrimSpace(*seatEnvDir) != "" {
		caPath := filepath.Join(*seatEnvDir, "ca-bundle.pem")
		if err := broker.CA().WriteCombinedCABundle(caPath); err != nil {
			fmt.Fprintf(stderr, "haligward-proxy: write CA bundle: %v\n", err)
			return 1
		}
		summary.CABundlePath = caPath
		summary.SeatEnvDir = *seatEnvDir
		for _, bind := range bindings {
			envMap, merr := seatproxy.MaterializeSeatMacroFiles(*seatEnvDir, opHome, bind)
			if merr != nil {
				fmt.Fprintf(stderr, "haligward-proxy: materialize seat macros for %s: %v\n", bind.Profile.Name, merr)
				return 1
			}
			for k, v := range seatproxy.BuildSeatProxyEnv("mitm", boundAddr, caPath, bind) {
				envMap[k] = v
			}
			ps := summary.Profiles[bind.Profile.Name]
			ps.SeatEnv = envMap
			if bind.Profile.ModeASupported && bind.Profile.ModeAMount != "" {
				ps.ModeAURL = "http://" + boundAddr + bind.Profile.ModeAMount
			}
			summary.Profiles[bind.Profile.Name] = ps
		}
	}

	metaJSON, _ := json.MarshalIndent(summary, "", "  ")
	metaJSON = append(metaJSON, '\n')
	if strings.TrimSpace(*readyFile) != "" {
		if err := os.WriteFile(*readyFile, metaJSON, 0o600); err != nil {
			fmt.Fprintf(stderr, "haligward-proxy: write ready file: %v\n", err)
			return 1
		}
	}
	_, _ = stdout.Write(metaJSON)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return 0
}

func cmdExec(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	harnessName := fs.String("harness", "", "target profile name")
	mode := fs.String("mode", "auto", "proxy mode: auto | mitm | base-url")
	operatorHome := fs.String("operator-home", "", "operator home directory for file-backed credentials (never reads Keychain)")
	blockUnknown := fs.Bool("block-unknown", false, "return 403 on CONNECT to non-allowlisted hosts instead of pure TCP passthrough")
	auditStderr := fs.Bool("audit-stderr", false, "log sanitized proxy audit events to stderr")
	keepSeatDir := fs.Bool("keep-seat-dir", false, "preserve ephemeral dummy seat directory after exit")
	tokFlags := registerTokenFileFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "haligward-proxy exec: missing command after --")
		return 2
	}
	prof, ok := harnessregistry.ResolveSeatProxyProfile(*harnessName)
	if !ok {
		fmt.Fprintf(stderr, "haligward-proxy exec: unknown --harness %q\n", *harnessName)
		return 2
	}
	if strings.EqualFold(strings.TrimSpace(*mode), "base-url") && !prof.ModeASupported {
		fmt.Fprintf(stderr, "haligward-proxy exec: profile %s does not support --mode base-url; use --mode mitm\n", prof.Name)
		return 2
	}
	opHome := strings.TrimSpace(*operatorHome)
	if opHome == "" {
		opHome, _ = os.UserHomeDir()
	}

	bind, found, err := seatproxy.LoadBindingForProfile(prof, seatproxy.LoadOptions{
		OperatorHome: opHome,
		TokenFiles:   resolveTokenFiles(tokFlags),
	})
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy exec: %v\n", err)
		return 1
	}
	if !found {
		fmt.Fprintf(stderr, "haligward-proxy exec: no credentials available for %s (%s)\n", prof.Name, prof.MissingCredHint)
		return 1
	}

	var auditSink func(seatproxy.AuditEvent)
	if *auditStderr {
		auditSink = func(ev seatproxy.AuditEvent) {
			if ev.Error != "" {
				fmt.Fprintf(stderr, "[haligward-proxy] %s %s harness=%s host=%s path=%s injected=%v status=%d err=%q\n",
					ev.Mode, ev.Action, ev.Harness, ev.Host, ev.Path, ev.Injected, ev.Status, ev.Error)
				return
			}
			fmt.Fprintf(stderr, "[haligward-proxy] %s %s harness=%s host=%s path=%s injected=%v status=%d\n",
				ev.Mode, ev.Action, ev.Harness, ev.Host, ev.Path, ev.Injected, ev.Status)
		}
	}

	broker, err := seatproxy.NewBroker(seatproxy.BrokerConfig{
		Bindings:            []*seatproxy.SecretBinding{bind},
		BlockNonAllowlisted: *blockUnknown,
		AuditSink:           auditSink,
	})
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy exec: %v\n", err)
		return 1
	}
	defer broker.Close()

	boundAddr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy exec: %v\n", err)
		return 1
	}

	seatDir, err := os.MkdirTemp("", "haligward-proxy-seat-*")
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy exec: mktemp: %v\n", err)
		return 1
	}
	if !*keepSeatDir {
		defer os.RemoveAll(seatDir)
	}
	caPath := filepath.Join(seatDir, "ca-bundle.pem")
	if err := broker.CA().WriteCombinedCABundle(caPath); err != nil {
		fmt.Fprintf(stderr, "haligward-proxy exec: write CA bundle: %v\n", err)
		return 1
	}
	seatEnv, err := seatproxy.MaterializeSeatMacroFiles(seatDir, opHome, bind)
	if err != nil {
		fmt.Fprintf(stderr, "haligward-proxy exec: materialize seat macros: %v\n", err)
		return 1
	}
	for k, v := range seatproxy.BuildSeatProxyEnv(*mode, boundAddr, caPath, bind) {
		seatEnv[k] = v
	}
	harnessDir := filepath.Join(seatDir, prof.Name)
	seatEnv["HALIGWARD_PROXY_ADDR"] = boundAddr
	seatEnv["HALIGWARD_SEAT_CA_BUNDLE"] = caPath
	seatEnv["HALIGWARD_SEAT_HARNESS_DIR"] = harnessDir

	// Auto-inject HomeFlag or ModeAConfigFlag when executing the target profile
	// binary directly so operators get clean 1-line invocations without touching
	// operator home directories.
	finalArgs := append([]string(nil), cmdArgs[1:]...)
	if filepath.Base(cmdArgs[0]) == prof.Binary {
		if prof.HomeFlag != "" && !containsFlag(finalArgs, prof.HomeFlag) {
			finalArgs = append([]string{prof.HomeFlag, harnessDir}, finalArgs...)
		}
		if strings.EqualFold(*mode, "base-url") && prof.ModeASupported && prof.ModeAConfigFlag != "" && prof.ModeAMount != "" {
			cfgArg := fmt.Sprintf("%s=http://%s%s", prof.ModeAConfigFlag, boundAddr, prof.ModeAMount)
			finalArgs = append([]string{"-c", cfgArg}, finalArgs...)
		}
	}

	childEnv := buildChildEnv(os.Environ(), seatEnv, prof.TokenEnvVar)
	cmd := exec.Command(cmdArgs[0], finalArgs...)
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(stderr, "haligward-proxy exec: %v\n", err)
		return 1
	}
	return 0
}

func selectProfiles(csv string) ([]harnessregistry.SeatProxyProfile, error) {
	if strings.TrimSpace(csv) == "" {
		return harnessregistry.DefaultSeatProxyProfiles(), nil
	}
	var out []harnessregistry.SeatProxyProfile
	seen := map[string]bool{}
	for _, raw := range strings.Split(csv, ",") {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		p, ok := harnessregistry.ResolveSeatProxyProfile(name)
		if !ok {
			return nil, fmt.Errorf("unknown profile %q", name)
		}
		if !seen[p.Name] {
			seen[p.Name] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no profiles selected")
	}
	return out, nil
}

func containsFlag(args []string, flagName string) bool {
	for _, a := range args {
		if a == flagName || strings.HasPrefix(a, flagName+"=") {
			return true
		}
	}
	return false
}

func buildChildEnv(base []string, overrides map[string]string, scrubKey string) []string {
	merged := map[string]string{}
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if scrubKey != "" && k == scrubKey {
			continue
		}
		merged[k] = v
	}
	for k, v := range overrides {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}
