package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/relux-works/haligward-pantheon/pkg/agentic"
	"github.com/relux-works/haligward-pantheon/pkg/interactiverun"
	"github.com/relux-works/haligward-pantheon/pkg/launchspec"
	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/envprofile"
	"github.com/relux-works/haligward/internal/envregistry"
	"github.com/relux-works/haligward/internal/seatstore"
)

const nativeRunUsage = "curator: run <env-id> [--seat <name>] [--profile <name>] [--repair] [--model <id>] [--effort|--reasoning <level>] [--permissions <native|yolo>] [--continue|--resume <id>|--new] [--backend <native|tmux>] [--cwd <dir>] [--supervisor <id>] [--tag <tag>] [--once|--no-save] [--dry-run [--json]] [--] [args...]"

type nativeRunOptions struct {
	envID           string
	seat            string
	profile         string
	profileSet      bool
	repair          bool
	model           string
	modelSet        bool
	effort          string
	effortSet       bool
	permissions     string
	permSet         bool
	continueSession bool
	resumeID        string
	resumeNew       bool
	backend         string
	backendSet      bool
	cwd             string
	cwdSet          bool
	supervisor      string
	supSet          bool
	tags            []string
	tagsSet         bool
	once            bool
	dryRun          bool
	jsonOutput      bool
	nativeArgs      []string
}

func (o nativeRunOptions) hasPantheonFlags() bool {
	return o.model != "" || o.effort != "" || o.permissions != "" || o.continueSession || o.resumeID != ""
}

type nativeRunDryRunReport struct {
	Environment string            `json:"environment"`
	System      string            `json:"system"`
	Profile     string            `json:"profile,omitempty"`
	Binary      string            `json:"binary"`
	Argv        []string          `json:"argv"`
	Home        string            `json:"home,omitempty"`
	Permissions string            `json:"permissions"`
	ToolRelease string            `json:"tool_release,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
}

func parseNativeRunArgs(args []string) (nativeRunOptions, string) {
	var (
		opts       nativeRunOptions
		effortVal  string
		reasonVal  string
		seenEffort bool
		seenReason bool
	)
	consumeValue := func(flagName string, idx *int) (string, bool) {
		if *idx+1 >= len(args) {
			return "", false
		}
		*idx++
		return args[*idx], true
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			opts.nativeArgs = append(opts.nativeArgs, args[i+1:]...)
			break
		}
		switch {
		case arg == "--profile":
			val, ok := consumeValue("--profile", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --profile requires a value"
			}
			opts.profile = val
			opts.profileSet = true
			continue
		case strings.HasPrefix(arg, "--profile="):
			val := strings.TrimPrefix(arg, "--profile=")
			if strings.TrimSpace(val) == "" {
				return opts, "curator: run: --profile requires a value"
			}
			opts.profile = val
			opts.profileSet = true
			continue
		case arg == "--seat":
			val, ok := consumeValue("--seat", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --seat requires a non-empty seat name"
			}
			opts.seat = strings.TrimSpace(val)
			continue
		case strings.HasPrefix(arg, "--seat="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--seat="))
			if val == "" {
				return opts, "curator: run: --seat requires a non-empty seat name"
			}
			opts.seat = val
			continue
		case arg == "--once" || arg == "--no-save":
			opts.once = true
			continue
		case arg == "--backend":
			val, ok := consumeValue("--backend", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --backend requires native or tmux"
			}
			opts.backend = strings.TrimSpace(val)
			opts.backendSet = true
			continue
		case strings.HasPrefix(arg, "--backend="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--backend="))
			if val == "" {
				return opts, "curator: run: --backend requires native or tmux"
			}
			opts.backend = val
			opts.backendSet = true
			continue
		case arg == "--cwd":
			val, ok := consumeValue("--cwd", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --cwd requires a path"
			}
			opts.cwd = strings.TrimSpace(val)
			opts.cwdSet = true
			continue
		case strings.HasPrefix(arg, "--cwd="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--cwd="))
			if val == "" {
				return opts, "curator: run: --cwd requires a path"
			}
			opts.cwd = val
			opts.cwdSet = true
			continue
		case arg == "--supervisor":
			val, ok := consumeValue("--supervisor", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --supervisor requires a value"
			}
			opts.supervisor = strings.TrimSpace(val)
			opts.supSet = true
			continue
		case strings.HasPrefix(arg, "--supervisor="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--supervisor="))
			if val == "" {
				return opts, "curator: run: --supervisor requires a value"
			}
			opts.supervisor = val
			opts.supSet = true
			continue
		case arg == "--tag":
			val, ok := consumeValue("--tag", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --tag requires a value"
			}
			opts.tags = append(opts.tags, strings.TrimSpace(val))
			opts.tagsSet = true
			continue
		case strings.HasPrefix(arg, "--tag="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--tag="))
			if val == "" {
				return opts, "curator: run: --tag requires a value"
			}
			opts.tags = append(opts.tags, val)
			opts.tagsSet = true
			continue
		case arg == "--new":
			opts.resumeNew = true
			continue
		case arg == "--repair":
			opts.repair = true
			continue
		case arg == "--model":
			val, ok := consumeValue("--model", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --model requires a non-empty value"
			}
			opts.model = strings.TrimSpace(val)
			opts.modelSet = true
			continue
		case strings.HasPrefix(arg, "--model="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--model="))
			if val == "" {
				return opts, "curator: run: --model requires a non-empty value"
			}
			opts.model = val
			opts.modelSet = true
			continue
		case arg == "--effort":
			val, ok := consumeValue("--effort", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --effort requires a non-empty value"
			}
			effortVal = strings.TrimSpace(val)
			seenEffort = true
			continue
		case strings.HasPrefix(arg, "--effort="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--effort="))
			if val == "" {
				return opts, "curator: run: --effort requires a non-empty value"
			}
			effortVal = val
			seenEffort = true
			continue
		case arg == "--reasoning":
			val, ok := consumeValue("--reasoning", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --reasoning requires a non-empty value"
			}
			reasonVal = strings.TrimSpace(val)
			seenReason = true
			continue
		case strings.HasPrefix(arg, "--reasoning="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--reasoning="))
			if val == "" {
				return opts, "curator: run: --reasoning requires a non-empty value"
			}
			reasonVal = val
			seenReason = true
			continue
		case arg == "--permissions":
			val, ok := consumeValue("--permissions", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --permissions requires native or yolo"
			}
			opts.permissions = strings.TrimSpace(val)
			opts.permSet = true
			continue
		case strings.HasPrefix(arg, "--permissions="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--permissions="))
			if val == "" {
				return opts, "curator: run: --permissions requires native or yolo"
			}
			opts.permissions = val
			opts.permSet = true
			continue
		case arg == "--continue":
			opts.continueSession = true
			continue
		case arg == "--resume":
			val, ok := consumeValue("--resume", &i)
			if !ok || strings.TrimSpace(val) == "" {
				return opts, "curator: run: --resume requires a non-empty session id"
			}
			opts.resumeID = strings.TrimSpace(val)
			continue
		case strings.HasPrefix(arg, "--resume="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--resume="))
			if val == "" {
				return opts, "curator: run: --resume requires a non-empty session id"
			}
			opts.resumeID = val
			continue
		case arg == "--dry-run":
			opts.dryRun = true
			continue
		case arg == "--json":
			opts.jsonOutput = true
			continue
		}
		if opts.envID == "" {
			if strings.HasPrefix(arg, "-") {
				return opts, fmt.Sprintf("curator: run: unknown flag %s before environment operand", arg)
			}
			opts.envID = envregistry.NormalizeEnvID(arg)
			continue
		}
		opts.nativeArgs = append(opts.nativeArgs, arg)
	}

	if opts.envID == "" {
		return opts, nativeRunUsage
	}
	if seenEffort && seenReason && effortVal != reasonVal {
		return opts, fmt.Sprintf("curator: run: conflicting --effort (%q) and --reasoning (%q)", effortVal, reasonVal)
	}
	if seenEffort {
		opts.effort = effortVal
		opts.effortSet = true
	} else if seenReason {
		opts.effort = reasonVal
		opts.effortSet = true
	}
	if opts.permissions != "" {
		if _, err := agentic.PermissionMode(opts.permissions).Resolve(); err != nil {
			return opts, fmt.Sprintf("curator: run: invalid --permissions %q (want native or yolo)", opts.permissions)
		}
	}
	if opts.backendSet {
		b := strings.ToLower(opts.backend)
		if b != launchspec.BackendNative && b != launchspec.BackendTmux {
			return opts, fmt.Sprintf("curator: run: invalid --backend %q (want native or tmux)", opts.backend)
		}
	}
	if opts.seat != "" {
		if err := launchspec.ValidateSeatName(opts.seat); err != nil {
			return opts, fmt.Sprintf("curator: run: %v", err)
		}
	}
	resumeChoices := 0
	if opts.continueSession {
		resumeChoices++
	}
	if opts.resumeID != "" {
		resumeChoices++
	}
	if opts.resumeNew {
		resumeChoices++
	}
	if resumeChoices > 1 {
		return opts, "curator: run: cannot combine --continue, --resume, and --new"
	}
	if opts.jsonOutput && !opts.dryRun {
		return opts, "curator: run: --json requires --dry-run"
	}
	return opts, ""
}

// cmdNativeRun resolves the target environment in-process and plans/launches
// the agent via Pantheon when no external curator-run provider binary is
// installed. When --seat is specified (or a saved launch.json already exists
// for the seat), sticky overrides are persisted unless --once/--no-save is set.
func (c cli) cmdNativeRun(cfg *config.Config, home string, args []string) int {
	opts, usageErr := parseNativeRunArgs(args)
	if usageErr != "" {
		_, _ = fmt.Fprintln(c.stderr, usageErr)
		return exitUsage
	}
	if opts.seat != "" {
		return c.cmdNativeRunSeat(cfg, home, opts)
	}
	if existing, err := seatstore.LoadSpec(home, opts.envID); err == nil && existing.Seat == opts.envID {
		opts.seat = opts.envID
		return c.cmdNativeRunSeat(cfg, home, opts)
	}
	adapter, err := envregistry.ByID(opts.envID)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	if _, err := agentic.NormalizeSystemID(agentic.CanonicalSystemID(opts.envID)); err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	profile := opts.profile
	if profile == "" {
		if scoped, err := envprofile.ScopedCurrents(home); err == nil {
			if p := scoped[opts.envID]; p != "" {
				profile = p
			}
		}
		if profile == "" {
			if cur, err := envprofile.Current(home); err == nil && cur != "" {
				profile = cur
			}
		}
	}
	policy := envprofile.Policy{}
	machine := envregistry.DefaultMachineConfig()
	if cfg != nil {
		policy = envprofile.PolicyFromConfig(cfg)
		machine = machineFromConfig(cfg)
	}
	cwd, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	req := envprofile.ResolveRequest{
		Home:      home,
		Profile:   profile,
		EnvID:     opts.envID,
		LaunchDir: cwd,
		Machine:   machine,
		Repair:    opts.repair,
		Policy:    policy,
	}
	res, err := envprofile.Resolve(req)
	if err != nil && !opts.repair && strings.Contains(err.Error(), envprofile.DiagHomeStale) {
		req.Repair = true
		res, err = envprofile.Resolve(req)
	}
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	for _, warning := range res.Warnings {
		_, _ = fmt.Fprintln(c.stderr, "warning:", warning)
	}
	frag, err := agentic.DecodeCuratorFragment(res.Document)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	managedHome := resolveFragmentManagedHome(adapter, frag)
	parentEnv := c.childEnviron()

	plan, err := interactiverun.Build(context.Background(), interactiverun.Request{
		EnvID:          opts.envID,
		Home:           managedHome,
		WorkDir:        cwd,
		Model:          opts.model,
		Effort:         opts.effort,
		PermissionMode: agentic.PermissionMode(opts.permissions),
		Continue:       opts.continueSession,
		ResumeID:       opts.resumeID,
		NativeArgs:     opts.nativeArgs,
		Context:        frag,
		Env:            parentEnv,
	})
	if err != nil {
		if errors.Is(err, agentic.ErrUnknownSystem) {
			if opts.hasPantheonFlags() {
				_, _ = fmt.Fprintf(c.stderr, "curator: run: environment %s does not have a registered Pantheon interactive launcher for neutral launch flags\n", opts.envID)
				return exitFail
			}
			fallback, fbErr := buildFallbackNativePlan(adapter, frag, managedHome, opts.nativeArgs, parentEnv)
			if fbErr != nil {
				_, _ = fmt.Fprintln(c.stderr, "curator:", fbErr)
				return exitFail
			}
			plan = fallback
		} else {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
	}

	if opts.dryRun {
		if err := c.writeNativeRunDryRun(opts, profile, plan); err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
		return exitOK
	}

	command := exec.Command(plan.Binary, plan.Argv...) // #nosec G204 -- Pantheon-planned binary and argv from validated fragment and operator flags
	command.Env = plan.Env
	command.Stdin = os.Stdin
	command.Stdout = c.stdout
	command.Stderr = c.stderr
	if err := runUmbrellaProvider(command); err != nil {
		if exit, ok := err.(interface{ ExitCode() int }); ok {
			return exit.ExitCode()
		}
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	return exitOK
}

func resolveFragmentManagedHome(adapter envregistry.Adapter, frag *agentic.CuratorContext) string {
	if frag == nil {
		return ""
	}
	if frag.Home != nil && strings.TrimSpace(frag.Home.Path) != "" {
		return strings.TrimSpace(frag.Home.Path)
	}
	if adapter.EnvVar != "" {
		if v := strings.TrimSpace(frag.Env[adapter.EnvVar]); v != "" {
			return v
		}
	}
	if homes, err := frag.MuseHomes(); err == nil && homes.Parent != "" {
		return homes.Parent
	}
	return ""
}

func buildFallbackNativePlan(adapter envregistry.Adapter, frag *agentic.CuratorContext, managedHome string, nativeArgs, parentEnv []string) (interactiverun.Result, error) {
	if len(adapter.Probe) == 0 || adapter.Probe[0] == "" {
		return interactiverun.Result{}, fmt.Errorf("adapter %s has no registered runtime executable", adapter.ID)
	}
	exePath, err := exec.LookPath(adapter.Probe[0])
	if err != nil {
		return interactiverun.Result{}, fmt.Errorf("%s: adapter %s requires runtime %s", envprofile.DiagAdapterRuntimeMissing, adapter.ID, adapter.Probe[0])
	}
	var childArgs []string
	if frag != nil {
		if frag.Home != nil && frag.Home.Transport == agentic.CuratorHomeTransportFlag && frag.Home.Path != "" {
			if adapter.HomeFlag == "" {
				return interactiverun.Result{}, fmt.Errorf("adapter %s uses flag home transport without a registered home flag", adapter.ID)
			}
			childArgs = append(childArgs, adapter.HomeFlag, frag.Home.Path)
		}
		if frag.SystemPrompt != nil && frag.SystemPrompt.Path != "" {
			for _, ch := range frag.SystemPrompt.Channels {
				if ch.Kind == agentic.CuratorDescriptorFlag && ch.Flag != "" {
					childArgs = append(childArgs, ch.Flag, frag.SystemPrompt.Path)
					break
				}
			}
		}
		if frag.MCP != nil && frag.MCP.Path != "" {
			for _, ch := range frag.MCP.Channels {
				if ch.Kind == agentic.CuratorDescriptorFlag && ch.Flag != "" {
					childArgs = append(childArgs, ch.Flag, frag.MCP.Path)
					break
				}
			}
		}
	}
	childArgs = append(childArgs, nativeArgs...)
	overlay := map[string]string{}
	if frag != nil {
		for k, v := range frag.Env {
			overlay[k] = v
		}
	}
	return interactiverun.Result{
		System:         agentic.SystemID(agentic.CanonicalSystemID(adapter.ID)),
		Binary:         exePath,
		Argv:           childArgs,
		Env:            mergeFragmentEnv(parentEnv, frag),
		EnvOverlay:     overlay,
		Home:           managedHome,
		PermissionMode: agentic.PermissionModeNative,
	}, nil
}

func (c cli) writeNativeRunDryRun(opts nativeRunOptions, profile string, plan interactiverun.Result) error {
	report := nativeRunDryRunReport{
		Environment: opts.envID,
		System:      string(plan.System),
		Profile:     profile,
		Binary:      plan.Binary,
		Argv:        plan.Argv,
		Home:        plan.Home,
		Permissions: string(plan.PermissionMode),
		ToolRelease: plan.ToolRelease,
		Env:         plan.EnvOverlay,
	}
	if report.Argv == nil {
		report.Argv = []string{}
	}
	if opts.jsonOutput {
		enc := json.NewEncoder(c.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	_, _ = fmt.Fprintf(c.stdout, "system: %s\n", report.System)
	_, _ = fmt.Fprintf(c.stdout, "binary: %s\n", report.Binary)
	if report.Home != "" {
		_, _ = fmt.Fprintf(c.stdout, "home: %s\n", report.Home)
	}
	_, _ = fmt.Fprintf(c.stdout, "permissions: %s\n", report.Permissions)
	if report.ToolRelease != "" {
		_, _ = fmt.Fprintf(c.stdout, "release: %s\n", report.ToolRelease)
	}
	parts := make([]string, 0, len(report.Argv)+1)
	parts = append(parts, formatShellToken(report.Binary))
	for _, a := range report.Argv {
		parts = append(parts, formatShellToken(a))
	}
	_, _ = fmt.Fprintf(c.stdout, "argv: %s\n", strings.Join(parts, " "))
	if len(report.Env) > 0 {
		keys := make([]string, 0, len(report.Env))
		for k := range report.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = fmt.Fprintln(c.stdout, "env:")
		for _, k := range keys {
			_, _ = fmt.Fprintf(c.stdout, "  %s=%s\n", k, report.Env[k])
		}
	}
	return nil
}

func formatShellToken(token string) string {
	if token == "" {
		return `""`
	}
	for _, r := range token {
		if r <= ' ' || r == '"' || r == '\'' || r == '\\' || r == '$' || r == '`' {
			return strconv.Quote(token)
		}
	}
	return token
}

func mergeFragmentEnv(base []string, frag *agentic.CuratorContext) []string {
	if frag == nil || len(frag.Env) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(frag.Env))
	overridden := make(map[string]bool, len(frag.Env))
	for k := range frag.Env {
		overridden[k] = true
	}
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if overridden[key] {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range frag.Env {
		out = append(out, k+"="+v)
	}
	return out
}

func (c cli) cmdNativeRunSeat(cfg *config.Config, home string, opts nativeRunOptions) int {
	cwd := opts.cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
	}
	existed := true
	base, err := seatstore.LoadSpec(home, opts.seat)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintln(c.stderr, "curator: run:", err)
			return exitFail
		}
		existed = false
		base = launchspec.LaunchSpec{
			Version:     launchspec.CurrentVersion,
			Seat:        opts.seat,
			Environment: opts.profile,
			Harness:     opts.envID,
			Cwd:         cwd,
		}
	}
	var ov launchspec.Overrides
	if opts.profileSet {
		ov.Environment = &opts.profile
	}
	if opts.envID != "" {
		h := opts.envID
		ov.Harness = &h
	}
	if opts.modelSet {
		ov.Model = &opts.model
	}
	if opts.effortSet {
		ov.Effort = &opts.effort
	}
	if opts.permSet {
		ov.Permissions = &opts.permissions
	}
	if opts.cwdSet {
		ov.Cwd = &opts.cwd
	}
	if opts.supSet {
		ov.Supervisor = &opts.supervisor
	}
	if opts.backendSet {
		ov.Backend = &opts.backend
	}
	if opts.tagsSet {
		ov.Tags = opts.tags
		ov.SetTags = true
	}
	if opts.continueSession {
		r := launchspec.ResumeLast
		ov.Resume = &r
	} else if opts.resumeNew {
		r := launchspec.ResumeNew
		ov.Resume = &r
	} else if opts.resumeID != "" {
		ov.Resume = &opts.resumeID
	}

	spec, changed := launchspec.ApplyOverrides(base, ov)
	if err := spec.Validate(); err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator: run:", err)
		return exitUsage
	}

	modeLabel := "up"
	if opts.dryRun {
		modeLabel = "dry-run"
	} else if opts.once {
		modeLabel = "once"
	} else if !existed || changed {
		if err := seatstore.SaveSpec(home, spec); err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator: run: saving launch.json:", err)
			return exitFail
		}
		modeLabel = "saved"
	}

	rt, err := seatstore.LoadRuntime(home, opts.seat)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator: run: reading runtime.json:", err)
		return exitFail
	}
	return c.executeSeatLaunch(cfg, home, spec, rt, opts.nativeArgs, opts.repair, opts.dryRun, opts.jsonOutput, modeLabel)
}
