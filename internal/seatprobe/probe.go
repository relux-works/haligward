package seatprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/harnessregistry"
)

const (
	ProbeReportSchemaVersion   = "seat-probe-report/v1"
	StatusInaccessibleOpBinary = "inaccessible_operator_bin"
)

// ProbeOptions configures Step-0 credential & headless execution probes under
// an unprivileged seat account.
type ProbeOptions struct {
	User             string
	ConfigPath       string
	SeatHome         string
	OperatorHome     string
	Harnesses        []string
	OutDir           string
	ExecMode         string
	InteractiveSudo  bool
	DryRun           bool
	SkipCall         bool
	ForceUnauthProbe bool
	Timeout          time.Duration
	Runner           Runner
	LookupUser       func(string) UserAccount
	LookupUID        func(string) (string, error)
	OperatorLookPath func(binary string) string
}

// CommandProbe captures one redacted sub-probe execution.
type CommandProbe struct {
	Command    []string `json:"command"`
	ExitCode   int      `json:"exit_code"`
	DurationMS int64    `json:"duration_ms"`
	Excerpt    string   `json:"excerpt,omitempty"`
}

// HarnessProbeReport captures observed isolation, auth, and Keychain/GUI block
// evidence for one agent CLI harness.
type HarnessProbeReport struct {
	Name               string            `json:"name"`
	EnvID              string            `json:"env_id"`
	Status             string            `json:"status"` // ok | blocked | unauthenticated | inaccessible_operator_bin | missing | dry-run | error
	BinaryPath         string            `json:"binary_path,omitempty"`
	OperatorBinaryPath string            `json:"operator_binary_path,omitempty"`
	Note               string            `json:"note,omitempty"`
	Version            string            `json:"version,omitempty"`
	IsolatedHome       string            `json:"isolated_home"`
	AppDataDir         string            `json:"app_data_dir,omitempty"`
	IsolatedEnv        map[string]string `json:"isolated_env"`
	CredentialStorage  string            `json:"credential_storage"`
	FoundCredFiles     []string          `json:"found_credential_files,omitempty"`
	KeychainBlocks     []string          `json:"keychain_blocks,omitempty"`
	AuthProbe          *CommandProbe     `json:"auth_probe,omitempty"`
	CallProbe          *CommandProbe     `json:"call_probe,omitempty"`
	TotalLatencyMS     int64             `json:"total_latency_ms"`
}

// DevToolProbeReport captures git/gh/glab availability and auth status under
// the seat UID.
type DevToolProbeReport struct {
	Tool               string        `json:"tool"`
	Status             string        `json:"status"` // ok | unauthenticated | inaccessible_operator_bin | missing | dry-run
	BinaryPath         string        `json:"binary_path,omitempty"`
	OperatorBinaryPath string        `json:"operator_binary_path,omitempty"`
	Note               string        `json:"note,omitempty"`
	Version            string        `json:"version,omitempty"`
	AuthProbe          *CommandProbe `json:"auth_probe,omitempty"`
}

// ProbeReport is the redacted structured artifact written to report.json.
type ProbeReport struct {
	SchemaVersion string               `json:"schema_version"`
	GeneratedAt   string               `json:"generated_at"`
	User          string               `json:"user"`
	SeatHome      string               `json:"seat_home"`
	ExecMode      string               `json:"exec_mode"`
	DryRun        bool                 `json:"dry_run"`
	OutDir        string               `json:"out_dir,omitempty"`
	Harnesses     []HarnessProbeReport `json:"harnesses"`
	DevTools      []DevToolProbeReport `json:"dev_tools"`
}

// RunProbe runs reproducible Step-0 credential and dev-tool probes under
// opts.User, redacting all secrets before returning or writing artifacts.
func RunProbe(ctx context.Context, opts ProbeOptions) (ProbeReport, error) {
	if err := ValidateUserName(opts.User); err != nil {
		return ProbeReport{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mode := strings.ToLower(strings.TrimSpace(opts.ExecMode))
	if mode == "" {
		mode = ExecModeSudo
	}
	if mode != ExecModeSudo && mode != ExecModeAsUser {
		return ProbeReport{}, fmt.Errorf("seatprobe: unsupported --exec-mode %q (want %s or %s)", mode, ExecModeSudo, ExecModeAsUser)
	}
	targets, err := resolveTargets(opts.Harnesses)
	if err != nil {
		return ProbeReport{}, err
	}

	lookupUser := opts.LookupUser
	if lookupUser == nil {
		lookupUser = defaultLookupUser
	}
	var seatAcct UserAccount
	if !opts.DryRun {
		seatAcct = lookupUser(opts.User)
		if !seatAcct.Exists {
			return ProbeReport{}, seatUserNotFoundError(opts.User, opts.ConfigPath)
		}
		if seatAcct.UID < MinSeatUID {
			return ProbeReport{}, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", opts.User, seatAcct.UID, MinSeatUID)
		}
	}

	seatHome := strings.TrimSpace(opts.SeatHome)
	if seatHome == "" {
		if seatAcct.Exists && seatAcct.HomeDir != "" {
			seatHome = seatAcct.HomeDir
		} else if u, uerr := user.Lookup(opts.User); uerr == nil && u.HomeDir != "" {
			seatHome = u.HomeDir
		} else {
			seatHome = filepath.Join("/Users", opts.User)
		}
	}
	seatHome = filepath.Clean(seatHome)

	operatorHome := strings.TrimSpace(opts.OperatorHome)
	if operatorHome == "" {
		operatorHome = defaultSafetyContext().OperatorHome
	}
	if operatorHome != "" {
		operatorHome = filepath.Clean(operatorHome)
	}
	opLookPath := opts.OperatorLookPath
	if opLookPath == nil {
		opLookPath = func(binary string) string {
			return findOperatorBinary(binary, operatorHome)
		}
	}

	var seatUID string
	if mode == ExecModeAsUser {
		lookup := opts.LookupUID
		if lookup == nil {
			lookup = func(name string) (string, error) {
				u, err := user.Lookup(name)
				if err != nil {
					return "", err
				}
				return u.Uid, nil
			}
		}
		if opts.DryRun {
			if uid, uerr := lookup(opts.User); uerr == nil {
				seatUID = uid
			} else {
				seatUID = "<seat-uid>"
			}
		} else {
			uid, uerr := lookup(opts.User)
			if uerr != nil {
				return ProbeReport{}, fmt.Errorf("seatprobe: resolving uid for %q: %w", opts.User, uerr)
			}
			seatUID = uid
		}
	}

	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 25 * time.Second
	}

	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" && !opts.DryRun {
		outDir = fmt.Sprintf("/tmp/haligward-seat-probe-%s", time.Now().UTC().Format("20060102-150405"))
	}

	rep := ProbeReport{
		SchemaVersion: ProbeReportSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		User:          opts.User,
		SeatHome:      seatHome,
		ExecMode:      mode,
		DryRun:        opts.DryRun,
		OutDir:        outDir,
		Harnesses:     make([]HarnessProbeReport, 0, len(targets)),
		DevTools:      make([]DevToolProbeReport, 0, 3),
	}

	runAsSeat := func(extraEnv []string, binary string, args []string) (ExecSpec, ExecResult, error) {
		spec, serr := BuildUserExecSpec(mode, opts.User, seatUID, seatHome, extraEnv, binary, args, opts.InteractiveSudo)
		if serr != nil {
			return ExecSpec{}, ExecResult{}, serr
		}
		if opts.DryRun {
			return spec, ExecResult{}, nil
		}
		pctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(pctx, spec)
		cancel()
		return spec, res, nil
	}

	for _, t := range targets {
		start := time.Now()
		isoHome := filepath.Join(seatHome, ".haligward-seat", t.Name)
		isoEnv := map[string]string{
			"HOME":       seatHome,
			"BROWSER":    "/usr/bin/false",
			"NO_BROWSER": "1",
		}
		extraEnv := []string{
			"BROWSER=/usr/bin/false",
			"NO_BROWSER=1",
		}
		if t.HomeEnvVar != "" {
			isoEnv[t.HomeEnvVar] = isoHome
			extraEnv = append(extraEnv, t.HomeEnvVar+"="+isoHome)
		}
		appDataDir := ""
		if t.AppDataEnvVar != "" {
			appDataDir = filepath.Join(seatHome, ".haligward-seat", t.Name+"-app-data")
			isoEnv[t.AppDataEnvVar] = appDataDir
			extraEnv = append(extraEnv, t.AppDataEnvVar+"="+appDataDir)
		}
		for k, v := range t.ExtraEnv {
			isoEnv[k] = v
			extraEnv = append(extraEnv, k+"="+v)
		}
		sort.Strings(extraEnv)

		prefixArgs := []string{}
		if t.HomeFlag != "" {
			prefixArgs = append(prefixArgs, t.HomeFlag, isoHome)
		}

		hr := HarnessProbeReport{
			Name:         t.Name,
			EnvID:        t.EnvID,
			IsolatedHome: isoHome,
			AppDataDir:   appDataDir,
			IsolatedEnv:  isoEnv,
		}

		authArgs := append(append([]string{}, prefixArgs...), t.AuthStatusArgs...)
		callArgs := append(append([]string{}, prefixArgs...), t.MinimalCallArgs...)

		if opts.DryRun {
			hr.Status = "dry-run"
			hr.CredentialStorage = "dry-run"
			if spec, _, err := runAsSeat(extraEnv, t.Binary, authArgs); err == nil {
				hr.AuthProbe = &CommandProbe{Command: append([]string{spec.Binary}, spec.Args...)}
			}
			if !opts.SkipCall && len(t.MinimalCallArgs) > 0 {
				if spec, _, err := runAsSeat(extraEnv, t.Binary, callArgs); err == nil {
					hr.CallProbe = &CommandProbe{Command: append([]string{spec.Binary}, spec.Args...)}
				}
			}
			rep.Harnesses = append(rep.Harnesses, hr)
			continue
		}

		// 1. Resolve binary path under seat UID.
		_, whichRes, _ := runAsSeat(extraEnv, "/bin/sh", []string{"-c", `command -v "$1"`, "_", t.Binary})
		if whichRes.ExitCode != 0 || strings.TrimSpace(whichRes.Stdout) == "" {
			if opBin := opLookPath(t.Binary); isUnderDir(opBin, operatorHome) {
				hr.Status = StatusInaccessibleOpBinary
				hr.OperatorBinaryPath = opBin
				hr.Note = fmt.Sprintf("installed in operator's 0700 home (%s); run: sudo haligward-seat sync-bins --apply (stages into %s)", opBin, SharedBinDir)
			} else {
				hr.Status = "missing"
			}
			hr.CredentialStorage = "unauthenticated"
			hr.TotalLatencyMS = time.Since(start).Milliseconds()
			rep.Harnesses = append(rep.Harnesses, hr)
			continue
		}
		hr.BinaryPath = strings.TrimSpace(whichRes.Stdout)

		// 1b. Pre-create 0700 isolated harness directories as the seat user so
		// CLIs expecting an existing config/home directory never fail with ENOENT.
		dirsToEnsure := []string{filepath.Dir(isoHome), isoHome}
		if appDataDir != "" {
			dirsToEnsure = append(dirsToEnsure, appDataDir)
		}
		_ = ensureSeatDirsAsUser(runAsSeat, dirsToEnsure...)

		// 2. Version check.
		_, verRes, _ := runAsSeat(extraEnv, hr.BinaryPath, t.VersionArgs)
		if verRes.ExitCode == 0 {
			hr.Version = firstLine(RedactSecrets(verRes.Stdout))
		} else {
			hr.Version = TruncateExcerpt(verRes.Stderr+verRes.Stdout, 120)
		}

		// 3. Check read-only credential file presence inside isolated home/app-data.
		var foundFiles []string
		for _, rel := range t.CredentialFiles {
			candidates := []string{filepath.Join(isoHome, rel)}
			if appDataDir != "" {
				candidates = append(candidates, filepath.Join(appDataDir, rel))
			}
			for _, cand := range candidates {
				_, fRes, _ := runAsSeat(extraEnv, "/bin/sh", []string{"-c", `test -s "$1"`, "_", cand})
				if fRes.ExitCode == 0 {
					foundFiles = append(foundFiles, cand)
				}
			}
		}
		hr.FoundCredFiles = foundFiles

		// 3b. Guard against headless OAuth browser popups when no credential
		// file exists in the isolated seat home yet.
		if t.BrowserPopupOnUnauth && len(foundFiles) == 0 && !opts.ForceUnauthProbe {
			hr.Status = "unauthenticated"
			hr.CredentialStorage = "unauthenticated"
			loginCmd := fmt.Sprintf("haligward-seat login --user %s --harness %s", opts.User, t.Name)
			if strings.TrimSpace(opts.ConfigPath) != "" {
				loginCmd = fmt.Sprintf("haligward-seat login --config %s --harness %s", strings.TrimSpace(opts.ConfigPath), t.Name)
			}
			hr.Note = fmt.Sprintf("no OAuth credential file found in isolated seat home; skipped auth/call probe to avoid browser popup — run: %s (or pass --force-unauth-probe)", loginCmd)
			hr.TotalLatencyMS = time.Since(start).Milliseconds()
			rep.Harnesses = append(rep.Harnesses, hr)
			continue
		}

		// 4. Auth/status probe (if a 0600 seat token file is present, export its
		// token inside the seat shell without ever exposing secret bytes in argv).
		seatTokenFile := ""
		if t.AuthSync.SeatTokenRelPath != "" && t.AuthSync.TokenEnvVar != "" {
			wantTok := filepath.Join(isoHome, filepath.FromSlash(t.AuthSync.SeatTokenRelPath))
			for _, found := range foundFiles {
				if found == wantTok {
					seatTokenFile = wantTok
					hr.IsolatedEnv[t.AuthSync.TokenEnvVar] = "<file:" + wantTok + ">"
					break
				}
			}
		}
		runHarnessCmd := func(args []string) (ExecSpec, ExecResult, error) {
			if seatTokenFile != "" {
				wrapArgs := append([]string{
					"-c",
					`tf="$1"; ev="$2"; shift 2; if [ -s "$tf" ]; then tok="$(tr -d '\r\n' < "$tf")"; export "$ev=$tok"; fi; exec "$@"`,
					"_",
					seatTokenFile,
					t.AuthSync.TokenEnvVar,
					hr.BinaryPath,
				}, args...)
				return runAsSeat(extraEnv, "/bin/sh", wrapArgs)
			}
			return runAsSeat(extraEnv, hr.BinaryPath, args)
		}

		authSpec, authRes, _ := runHarnessCmd(authArgs)
		authCombined := strings.TrimSpace(authRes.Stdout + "\n" + authRes.Stderr)
		hr.AuthProbe = &CommandProbe{
			Command:    append([]string{authSpec.Binary}, authSpec.Args...),
			ExitCode:   authRes.ExitCode,
			DurationMS: authRes.DurationMS,
			Excerpt:    TruncateExcerpt(authCombined, 400),
		}

		// 5. Minimal headless call probe (unless skipped).
		combinedAll := authCombined
		callExit := authRes.ExitCode
		if !opts.SkipCall && len(t.MinimalCallArgs) > 0 {
			callSpec, callRes, _ := runHarnessCmd(callArgs)
			callCombined := strings.TrimSpace(callRes.Stdout + "\n" + callRes.Stderr)
			combinedAll += "\n" + callCombined
			callExit = callRes.ExitCode
			hr.CallProbe = &CommandProbe{
				Command:    append([]string{callSpec.Binary}, callSpec.Args...),
				ExitCode:   callRes.ExitCode,
				DurationMS: callRes.DurationMS,
				Excerpt:    TruncateExcerpt(callCombined, 400),
			}
		}

		blocks := DetectKeychainBlocks(combinedAll)
		hr.KeychainBlocks = blocks
		effectiveExit := authRes.ExitCode
		if hr.CallProbe != nil && effectiveExit == 0 {
			effectiveExit = callExit
		}
		hr.CredentialStorage = ClassifyCredentialStorage(effectiveExit, combinedAll, foundFiles, nil, blocks)
		switch {
		case hr.CredentialStorage == "blocked":
			hr.Status = "blocked"
		case hr.CredentialStorage == "unauthenticated":
			hr.Status = "unauthenticated"
		case effectiveExit == 0:
			hr.Status = "ok"
		default:
			hr.Status = "error"
		}
		hr.TotalLatencyMS = time.Since(start).Milliseconds()
		rep.Harnesses = append(rep.Harnesses, hr)
	}

	// Probe dev tools: git, gh, glab.
	devSpecs := []struct {
		tool     string
		verArgs  []string
		authArgs []string
	}{
		{"git", []string{"--version"}, []string{"config", "--list"}},
		{"gh", []string{"--version"}, []string{"auth", "status"}},
		{"glab", []string{"--version"}, []string{"auth", "status"}},
	}
	for _, ds := range devSpecs {
		dr := DevToolProbeReport{Tool: ds.tool}
		if opts.DryRun {
			dr.Status = "dry-run"
			if spec, _, err := runAsSeat(nil, ds.tool, ds.authArgs); err == nil {
				dr.AuthProbe = &CommandProbe{Command: append([]string{spec.Binary}, spec.Args...)}
			}
			rep.DevTools = append(rep.DevTools, dr)
			continue
		}
		_, whichRes, _ := runAsSeat(nil, "/bin/sh", []string{"-c", `command -v "$1"`, "_", ds.tool})
		if whichRes.ExitCode != 0 || strings.TrimSpace(whichRes.Stdout) == "" {
			if opBin := opLookPath(ds.tool); isUnderDir(opBin, operatorHome) {
				dr.Status = StatusInaccessibleOpBinary
				dr.OperatorBinaryPath = opBin
				dr.Note = fmt.Sprintf("installed in operator's 0700 home (%s); install in /usr/local/bin or /opt/homebrew/bin", opBin)
			} else {
				dr.Status = "missing"
			}
			rep.DevTools = append(rep.DevTools, dr)
			continue
		}
		dr.BinaryPath = strings.TrimSpace(whichRes.Stdout)
		_, verRes, _ := runAsSeat(nil, dr.BinaryPath, ds.verArgs)
		if verRes.ExitCode == 0 {
			dr.Version = firstLine(RedactSecrets(verRes.Stdout))
		}
		authSpec, authRes, _ := runAsSeat(nil, dr.BinaryPath, ds.authArgs)
		combined := strings.TrimSpace(authRes.Stdout + "\n" + authRes.Stderr)
		dr.AuthProbe = &CommandProbe{
			Command:    append([]string{authSpec.Binary}, authSpec.Args...),
			ExitCode:   authRes.ExitCode,
			DurationMS: authRes.DurationMS,
			Excerpt:    TruncateExcerpt(combined, 300),
		}
		if authRes.ExitCode == 0 {
			dr.Status = "ok"
		} else {
			dr.Status = "unauthenticated"
		}
		rep.DevTools = append(rep.DevTools, dr)
	}

	if outDir != "" {
		if err := WriteArtifacts(outDir, rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// SeatHarnessDirs returns the per-seat 0700 isolated harness directory paths
// (<seatHome>/.haligward-seat/<name> and any companion app-data directory) for
// the requested harnesses (defaulting to the registered Step-0 matrix).
func SeatHarnessDirs(seatHome string, harnesses []string) ([]string, error) {
	targets, err := resolveTargets(harnesses)
	if err != nil {
		return nil, err
	}
	root := filepath.Join(filepath.Clean(seatHome), ".haligward-seat")
	dirs := []string{root}
	for _, t := range targets {
		dirs = append(dirs, filepath.Join(root, t.Name))
		if t.AppDataEnvVar != "" {
			dirs = append(dirs, filepath.Join(root, t.Name+"-app-data"))
		}
	}
	return dirs, nil
}

func ensureSeatDirsAsUser(run func(extraEnv []string, binary string, args []string) (ExecSpec, ExecResult, error), dirs ...string) ExecResult {
	var clean []string
	for _, d := range dirs {
		if t := strings.TrimSpace(d); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return ExecResult{ExitCode: 0}
	}
	shArgs := append([]string{"-c", `for d in "$@"; do mkdir -p "$d" && chmod 0700 "$d" || exit 1; done`, "_"}, clean...)
	_, res, _ := run(nil, "/bin/sh", shArgs)
	return res
}

func resolveTargets(requested []string) ([]harnessregistry.SeatProbeTarget, error) {
	if len(requested) == 0 {
		return harnessregistry.DefaultSeatProbeTargets(), nil
	}
	seen := map[string]bool{}
	var out []harnessregistry.SeatProbeTarget
	for _, raw := range requested {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.TrimSpace(tok)
			if name == "" {
				continue
			}
			t, ok := harnessregistry.ResolveSeatProbeTarget(name)
			if !ok {
				return nil, fmt.Errorf("seatprobe: unknown harness %q", name)
			}
			if !seen[t.Name] {
				seen[t.Name] = true
				out = append(out, t)
			}
		}
	}
	if len(out) == 0 {
		return harnessregistry.DefaultSeatProbeTargets(), nil
	}
	return out, nil
}

func findOperatorBinary(binary, operatorHome string) string {
	if operatorHome != "" {
		cand := filepath.Join(operatorHome, ".local", "bin", binary)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath(binary); err == nil {
		return p
	}
	return ""
}

func isUnderDir(path, root string) bool {
	if path == "" || root == "" {
		return false
	}
	hasPrefix := func(p, r string) bool {
		cp := filepath.Clean(p)
		cr := filepath.Clean(r)
		return cp == cr || strings.HasPrefix(cp, cr+string(filepath.Separator))
	}
	if hasPrefix(path, root) {
		return true
	}
	realPath := path
	if rp, err := filepath.EvalSymlinks(path); err == nil {
		realPath = rp
	}
	realRoot := root
	if rr, err := filepath.EvalSymlinks(root); err == nil {
		realRoot = rr
	}
	return hasPrefix(realPath, realRoot)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

// WriteArtifacts persists redacted report.json and SUMMARY.md with 0600 mode.
func WriteArtifacts(outDir string, rep ProbeReport) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	rawJSON, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	rawJSON = append(rawJSON, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "report.json"), rawJSON, 0o600); err != nil {
		return err
	}
	summary := RenderSummaryMarkdown(rep)
	return os.WriteFile(filepath.Join(outDir, "SUMMARY.md"), []byte(summary), 0o600)
}

// RenderSummaryMarkdown formats a concise human-readable Step-0 probe matrix.
func RenderSummaryMarkdown(rep ProbeReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Haligward Step-0 Seat Probe Summary\n\n")
	fmt.Fprintf(&b, "- **User:** `%s` | **Seat Home:** `%s` | **Exec Mode:** `%s` | **Dry Run:** `%v`\n", rep.User, rep.SeatHome, rep.ExecMode, rep.DryRun)
	fmt.Fprintf(&b, "- **Generated At:** `%s`\n\n", rep.GeneratedAt)

	b.WriteString("## Agent Harnesses\n\n")
	b.WriteString("| Harness | Status | Version | Credential Storage | Keychain/GUI Blocks | Auth Exit | Call Exit | Latency |\n")
	b.WriteString("|---------|--------|---------|--------------------|---------------------|-----------|-----------|---------|\n")
	for _, h := range rep.Harnesses {
		blocks := "-"
		if len(h.KeychainBlocks) > 0 {
			blocks = strings.Join(h.KeychainBlocks, ", ")
		}
		authExit := "-"
		if h.AuthProbe != nil {
			authExit = fmt.Sprintf("%d", h.AuthProbe.ExitCode)
		}
		callExit := "-"
		if h.CallProbe != nil {
			callExit = fmt.Sprintf("%d", h.CallProbe.ExitCode)
		}
		ver := h.Version
		if ver == "" {
			ver = "-"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s | %s | %s | %dms |\n",
			h.Name, h.Status, ver, h.CredentialStorage, blocks, authExit, callExit, h.TotalLatencyMS)
	}

	b.WriteString("\n## Developer Tools (`git`, `gh`, `glab`)\n\n")
	b.WriteString("| Tool | Status | Version | Auth/Config Exit |\n")
	b.WriteString("|------|--------|---------|------------------|\n")
	for _, d := range rep.DevTools {
		ver := d.Version
		if ver == "" {
			ver = "-"
		}
		exitStr := "-"
		if d.AuthProbe != nil {
			exitStr = fmt.Sprintf("%d", d.AuthProbe.ExitCode)
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n", d.Tool, d.Status, ver, exitStr)
	}

	var pathNotes []string
	var harnessNotes []string
	for _, h := range rep.Harnesses {
		if h.Note == "" {
			continue
		}
		if h.Status == StatusInaccessibleOpBinary {
			pathNotes = append(pathNotes, fmt.Sprintf("- `%s`: %s", h.Name, h.Note))
		} else {
			harnessNotes = append(harnessNotes, fmt.Sprintf("- `%s`: %s", h.Name, h.Note))
		}
	}
	for _, d := range rep.DevTools {
		if d.Status == StatusInaccessibleOpBinary && d.Note != "" {
			pathNotes = append(pathNotes, fmt.Sprintf("- `%s`: %s", d.Tool, d.Note))
		}
	}
	if len(pathNotes) > 0 {
		b.WriteString("\n## PATH Accessibility Notes\n\n")
		b.WriteString("Shared CLI binaries MUST live in `/opt/haligward/bin`, `/opt/homebrew/bin`, or `/usr/local/bin` (NOT the operator's `0700` `~/.local/bin`). Stage them in one command with `sudo haligward-seat sync-bins --apply`:\n\n")
		for _, note := range pathNotes {
			b.WriteString(note + "\n")
		}
	}
	if len(harnessNotes) > 0 {
		b.WriteString("\n## Harness Notes\n\n")
		for _, note := range harnessNotes {
			b.WriteString(note + "\n")
		}
	}
	return b.String()
}
