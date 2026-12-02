package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/envprofile"
	"github.com/relux-works/haligward/internal/envregistry"
	"github.com/relux-works/haligward/internal/launchspec"
	"github.com/relux-works/haligward/internal/providers"
	"github.com/relux-works/haligward/internal/seatstore"
)

const upUsage = "curator: up <seat> [--model <id>] [--effort|--reasoning <level>] [--permissions <native|yolo>] [--continue|--resume <id>|--new] [--backend <native|tmux>] [--cwd <dir>] [--supervisor <id>] [--tag <tag>] [--once|--no-save] [--repair] [--dry-run [--json]] [--] [args...]"

func (c cli) cmdUp(args []string) int {
	var (
		seat            string
		profile         string
		profileSet      bool
		harnessOverride string
		harnessSet      bool
		repair          bool
		model           string
		modelSet        bool
		effortVal       string
		reasonVal       string
		seenEffort      bool
		seenReason      bool
		permissions     string
		permSet         bool
		continueSession bool
		resumeID        string
		resumeNew       bool
		backend         string
		backendSet      bool
		cwdOverride     string
		cwdSet          bool
		supervisor      string
		supSet          bool
		tags            []string
		tagsSet         bool
		once            bool
		dryRun          bool
		jsonOut         bool
		nativeArgs      []string
	)
	consume := func(idx *int) (string, bool) {
		if *idx+1 >= len(args) {
			return "", false
		}
		*idx++
		return args[*idx], true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			nativeArgs = append(nativeArgs, args[i+1:]...)
			break
		}
		switch {
		case arg == "--profile" || arg == "--environment":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintf(c.stderr, "curator: up: %s requires a value\n", arg)
				return exitUsage
			}
			profile, profileSet = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--profile=") || strings.HasPrefix(arg, "--environment="):
			_, v, _ := strings.Cut(arg, "=")
			if strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --profile requires a value")
				return exitUsage
			}
			profile, profileSet = strings.TrimSpace(v), true
		case arg == "--harness":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --harness requires a value")
				return exitUsage
			}
			harnessOverride, harnessSet = envregistry.NormalizeEnvID(strings.TrimSpace(v)), true
		case strings.HasPrefix(arg, "--harness="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--harness="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --harness requires a value")
				return exitUsage
			}
			harnessOverride, harnessSet = envregistry.NormalizeEnvID(v), true
		case arg == "--model":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --model requires a non-empty value")
				return exitUsage
			}
			model, modelSet = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--model="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--model="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --model requires a non-empty value")
				return exitUsage
			}
			model, modelSet = v, true
		case arg == "--effort":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --effort requires a non-empty value")
				return exitUsage
			}
			effortVal, seenEffort = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--effort="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--effort="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --effort requires a non-empty value")
				return exitUsage
			}
			effortVal, seenEffort = v, true
		case arg == "--reasoning":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --reasoning requires a non-empty value")
				return exitUsage
			}
			reasonVal, seenReason = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--reasoning="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--reasoning="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --reasoning requires a non-empty value")
				return exitUsage
			}
			reasonVal, seenReason = v, true
		case arg == "--permissions":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --permissions requires native or yolo")
				return exitUsage
			}
			permissions, permSet = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--permissions="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--permissions="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --permissions requires native or yolo")
				return exitUsage
			}
			permissions, permSet = v, true
		case arg == "--continue":
			continueSession = true
		case arg == "--new":
			resumeNew = true
		case arg == "--resume":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --resume requires a non-empty session id")
				return exitUsage
			}
			resumeID = strings.TrimSpace(v)
		case strings.HasPrefix(arg, "--resume="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--resume="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --resume requires a non-empty session id")
				return exitUsage
			}
			resumeID = v
		case arg == "--backend":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --backend requires native or tmux")
				return exitUsage
			}
			backend, backendSet = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--backend="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--backend="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --backend requires native or tmux")
				return exitUsage
			}
			backend, backendSet = v, true
		case arg == "--cwd":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --cwd requires a path")
				return exitUsage
			}
			cwdOverride, cwdSet = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--cwd="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--cwd="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --cwd requires a path")
				return exitUsage
			}
			cwdOverride, cwdSet = v, true
		case arg == "--supervisor":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --supervisor requires a value")
				return exitUsage
			}
			supervisor, supSet = strings.TrimSpace(v), true
		case strings.HasPrefix(arg, "--supervisor="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--supervisor="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --supervisor requires a value")
				return exitUsage
			}
			supervisor, supSet = v, true
		case arg == "--tag":
			v, ok := consume(&i)
			if !ok || strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --tag requires a value")
				return exitUsage
			}
			tags = append(tags, strings.TrimSpace(v))
			tagsSet = true
		case strings.HasPrefix(arg, "--tag="):
			v := strings.TrimSpace(strings.TrimPrefix(arg, "--tag="))
			if v == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: --tag requires a value")
				return exitUsage
			}
			tags = append(tags, v)
			tagsSet = true
		case arg == "--once" || arg == "--no-save":
			once = true
		case arg == "--repair":
			repair = true
		case arg == "--dry-run":
			dryRun = true
		case arg == "--json":
			jsonOut = true
		default:
			if seat == "" && !strings.HasPrefix(arg, "-") {
				seat = strings.TrimSpace(arg)
				continue
			}
			if seat == "" {
				_, _ = fmt.Fprintf(c.stderr, "curator: up: unknown flag %s\n", arg)
				return exitUsage
			}
			nativeArgs = append(nativeArgs, arg)
		}
	}

	if seat == "" {
		_, _ = fmt.Fprintln(c.stderr, upUsage)
		return exitUsage
	}
	if seenEffort && seenReason && effortVal != reasonVal {
		_, _ = fmt.Fprintf(c.stderr, "curator: up: conflicting --effort (%q) and --reasoning (%q)\n", effortVal, reasonVal)
		return exitUsage
	}
	resumeChoices := 0
	if continueSession {
		resumeChoices++
	}
	if resumeID != "" {
		resumeChoices++
	}
	if resumeNew {
		resumeChoices++
	}
	if resumeChoices > 1 {
		_, _ = fmt.Fprintln(c.stderr, "curator: up: --continue, --resume, and --new are mutually exclusive")
		return exitUsage
	}
	if jsonOut && !dryRun {
		_, _ = fmt.Fprintln(c.stderr, "curator: up: --json requires --dry-run")
		return exitUsage
	}

	home, cfg, ok := c.loadUpHomeAndConfig()
	if !ok {
		return exitFail
	}

	base, err := seatstore.LoadSpec(home, seat)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintf(c.stderr, "curator: up: seat %q has no launch.json (create it first via `haligward run <harness> --seat %s ...`)\n", seat, seat)
		} else {
			_, _ = fmt.Fprintln(c.stderr, "curator: up:", err)
		}
		return exitFail
	}

	var ov launchspec.Overrides
	if profileSet {
		ov.Environment = &profile
	}
	if harnessSet {
		ov.Harness = &harnessOverride
	}
	if modelSet {
		ov.Model = &model
	}
	if seenEffort {
		ov.Effort = &effortVal
	} else if seenReason {
		ov.Effort = &reasonVal
	}
	if permSet {
		ov.Permissions = &permissions
	}
	if cwdSet {
		ov.Cwd = &cwdOverride
	}
	if supSet {
		ov.Supervisor = &supervisor
	}
	if backendSet {
		ov.Backend = &backend
	}
	if tagsSet {
		ov.Tags = tags
		ov.SetTags = true
	}
	if continueSession {
		r := launchspec.ResumeLast
		ov.Resume = &r
	} else if resumeNew {
		r := launchspec.ResumeNew
		ov.Resume = &r
	} else if resumeID != "" {
		ov.Resume = &resumeID
	}

	spec, changed := launchspec.ApplyOverrides(base, ov)
	if err := spec.Validate(); err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator: up:", err)
		return exitUsage
	}

	modeLabel := "up"
	if dryRun {
		modeLabel = "dry-run"
	} else if changed {
		if once {
			modeLabel = "once"
		} else {
			if err := seatstore.SaveSpec(home, spec); err != nil {
				_, _ = fmt.Fprintln(c.stderr, "curator: up: saving launch.json:", err)
				return exitFail
			}
			modeLabel = "saved"
		}
	}

	rt, err := seatstore.LoadRuntime(home, seat)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator: up: reading runtime.json:", err)
		return exitFail
	}

	return c.executeSeatLaunch(cfg, home, spec, rt, nativeArgs, repair, dryRun, jsonOut, modeLabel)
}

func (c cli) loadUpHomeAndConfig() (string, *config.Config, bool) {
	home := filepath.Dir(c.config.Path())
	cfg, err := c.config.Load(func(message string) {
		_, _ = fmt.Fprintln(c.stderr, "warning: "+message)
	})
	if err != nil {
		if errors.Is(err, config.ErrConfigNotFound) {
			return home, nil, true
		}
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return "", nil, false
	}
	return cfg.Home(), cfg, true
}

func (c cli) executeSeatLaunch(
	cfg *config.Config,
	home string,
	spec launchspec.LaunchSpec,
	rt *launchspec.RuntimeSnapshot,
	nativeArgs []string,
	repair bool,
	dryRun bool,
	jsonOut bool,
	modeLabel string,
) int {
	envID := envregistry.NormalizeEnvID(spec.Harness)
	adapter, err := envregistry.ByID(envID)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	profile := spec.Environment
	if profile == "" {
		if scoped, err := envprofile.ScopedCurrents(home); err == nil {
			if p := scoped[envID]; p != "" {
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
	cwd := spec.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
	}
	req := envprofile.ResolveRequest{
		Home:      home,
		Profile:   profile,
		EnvID:     envID,
		LaunchDir: cwd,
		Machine:   machine,
		Repair:    repair,
		Policy:    policy,
	}
	res, err := envprofile.Resolve(req)
	if err != nil && !repair && strings.Contains(err.Error(), envprofile.DiagHomeStale) {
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
	frag, err := providers.DecodeFragmentMeta(res.Document)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	managedHome := resolveFragmentManagedHome(adapter, frag)
	parentEnv := c.childEnviron()

	resolver := &providers.Resolver{Config: cfg}
	plan, err := resolver.LaunchCompile(context.Background(), providers.LaunchCompileRequest{
		Spec:        &spec,
		Runtime:     rt,
		Home:        managedHome,
		FallbackCwd: cwd,
		Context:     res.Document,
		Env:         parentEnv,
		NativeArgs:  nativeArgs,
		BannerMode:  modeLabel,
	})
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}

	banner := plan.Banner
	if banner == "" {
		banner = launchspec.FormatBanner(spec, rt, modeLabel)
	}
	_, _ = fmt.Fprintln(c.stderr, banner)

	if dryRun {
		opts := nativeRunOptions{
			envID:      envID,
			dryRun:     true,
			jsonOutput: jsonOut,
		}
		if err := c.writeNativeRunDryRun(opts, profile, plan); err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
		return exitOK
	}

	// Update runtime.json before and after execution.
	snap := launchspec.RuntimeSnapshot{
		Version:   launchspec.CurrentRuntimeVersion,
		Seat:      spec.Seat,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if rt != nil {
		snap.LastConversationID = rt.LastConversationID
	}
	if frag != nil && frag.Profile.LockSHA256 != "" {
		snap.ProfileRev = frag.Profile.LockSHA256
	}
	if _, rid, _ := launchspec.ResolveResume(spec, rt); rid != "" {
		snap.LastConversationID = rid
	}
	_ = seatstore.SaveRuntime(home, snap)

	command := exec.Command(plan.Binary, plan.Argv...) // #nosec G204 -- Pantheon-compiled LaunchSpec binary and argv
	command.Dir = cwd
	command.Env = plan.Env
	command.Stdin = os.Stdin
	command.Stdout = c.stdout
	command.Stderr = c.stderr
	exitCode := exitOK
	if err := runUmbrellaProvider(command); err != nil {
		if exit, ok := err.(interface{ ExitCode() int }); ok {
			exitCode = exit.ExitCode()
		} else {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			exitCode = exitFail
		}
	}
	snap.ExitStatus = &exitCode
	_ = seatstore.SaveRuntime(home, snap)
	return exitCode
}
