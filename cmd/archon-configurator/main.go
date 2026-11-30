package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/relux-works/archon/internal/config"
	"github.com/relux-works/archon/internal/machineconfig"
	"github.com/relux-works/archon/internal/version"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cfgPath := config.UserPath()
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--config":
			if i+1 >= len(args) {
				_, _ = fmt.Fprintln(stderr, "archon-configurator: --config requires a path")
				return exitUsage
			}
			cfgPath = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--config="):
			cfgPath = strings.TrimPrefix(args[i], "--config=")
		default:
			filtered = append(filtered, args[i])
		}
	}
	args = filtered
	if len(args) == 0 {
		printHelp(stdout, "")
		return exitOK
	}
	if args[0] == "help" {
		topic := strings.Join(args[1:], " ")
		printHelp(stdout, topic)
		return exitOK
	}
	if args[0] == "-h" || args[0] == "--help" {
		printHelp(stdout, "")
		return exitOK
	}
	if hasHelpFlag(args[1:]) {
		printHelp(stdout, args[0])
		return exitOK
	}
	if args[0] == "version" {
		if len(args) > 1 {
			return usageErr(stderr, "version")
		}
		_, _ = fmt.Fprintf(stdout, "archon-configurator %s\n", version.String())
		return exitOK
	}

	if args[0] == "guide" {
		return cmdGuide(cfgPath, args[1:], stdout, stderr)
	}

	cfg, err := config.Load(cfgPath, nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "archon-configurator:", err)
		return exitFail
	}

	switch args[0] {
	case "show":
		return cmdShow(cfg, cfgPath, args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(cfg, cfgPath, args[1:], stdout, stderr)
	case "get":
		return cmdGet(cfg, args[1:], stdout, stderr)
	case "set":
		return cmdSet(cfg, args[1:], stdout, stderr)
	case "unset":
		return cmdUnset(cfg, args[1:], stdout, stderr)
	case "env":
		return cmdEnv(cfg, args[1:], stdout, stderr)
	case "runtime":
		return cmdRuntime(cfg, args[1:], stdout, stderr)
	case "startup-verification":
		return cmdStartupVerification(cfg, cfgPath, args[1:], stdout, stderr)
	default:
		return usageErr(stderr, fmt.Sprintf("unknown command %q", args[0]))
	}
}

func cmdGuide(cfgPath string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("guide", stderr)
	jsonOut := fs.Bool("json", false, "emit JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) > 0 {
		return usageErr(stderr, "guide [--json]")
	}
	var cfg *config.Config
	if _, statErr := os.Stat(cfgPath); statErr == nil {
		loaded, loadErr := config.Load(cfgPath, nil)
		if loadErr != nil {
			_, _ = fmt.Fprintln(stderr, "archon-configurator:", loadErr)
			return exitFail
		}
		cfg = loaded
	} else if !os.IsNotExist(statErr) {
		_, _ = fmt.Fprintln(stderr, "archon-configurator:", statErr)
		return exitFail
	}
	payload := machineconfig.BuildConfiguratorGuide(cfg, cfgPath, nil)
	if *jsonOut {
		return printJSON(stdout, stderr, payload)
	}
	_, _ = fmt.Fprint(stdout, machineconfig.FormatConfiguratorGuideMarkdown(payload))
	return exitOK
}

func cmdShow(cfg *config.Config, cfgPath string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("show", stderr)
	jsonOut := fs.Bool("json", false, "emit JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) > 0 {
		return usageErr(stderr, "show [--json]")
	}
	if *jsonOut {
		return printJSON(stdout, stderr, map[string]any{
			"path":             cfgPath,
			"schema_version":   cfg.Schema,
			"security_posture": cfg.EffectiveSecurityPosture(),
			"locked_keys":      lockedKeys(cfg),
			"config":           cfg.EffectiveJSON(),
		})
	}
	return printJSON(stdout, stderr, cfg.EffectiveJSON())
}

func cmdValidate(cfg *config.Config, cfgPath string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("validate", stderr)
	jsonOut := fs.Bool("json", false, "emit JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) > 0 {
		return usageErr(stderr, "validate [--json]")
	}
	locks := lockedKeys(cfg)
	if *jsonOut {
		return printJSON(stdout, stderr, map[string]any{
			"valid":            true,
			"path":             cfgPath,
			"schema_version":   cfg.Schema,
			"security_posture": cfg.EffectiveSecurityPosture(),
			"locked_keys":      locks,
			"runtimes_count":   len(cfg.Runtimes),
		})
	}
	_, _ = fmt.Fprintf(stdout, "valid: %s (schema_version=%d, security_posture=%s, runtimes=%d, locked=%d)\n",
		cfgPath, cfg.Schema, cfg.EffectiveSecurityPosture(), len(cfg.Runtimes), len(locks))
	return exitOK
}

func cmdGet(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("get", stderr)
	_ = fs.Bool("json", false, "emit JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 {
		return usageErr(stderr, "get <key> [--json]")
	}
	key := pos[0]
	if strings.HasPrefix(key, "environments.") {
		v, opErr := machineconfig.ShowEnv(cfg, strings.TrimPrefix(key, "environments."))
		return emitResult(stdout, stderr, v, opErr)
	}
	v, opErr := machineconfig.ShowTop(cfg, key)
	return emitResult(stdout, stderr, v, opErr)
}

func cmdSet(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("set", stderr)
	_ = fs.Bool("json", false, "emit JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 2 {
		return usageErr(stderr, "set <key> <value>")
	}
	key, val := pos[0], pos[1]
	if strings.HasPrefix(key, "environments.") {
		v, opErr := machineconfig.SetEnv(cfg, strings.TrimPrefix(key, "environments."), val)
		return emitResult(stdout, stderr, v, opErr)
	}
	v, opErr := machineconfig.SetTop(cfg, key, val)
	return emitResult(stdout, stderr, v, opErr)
}

func cmdUnset(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("unset", stderr)
	jsonOut := fs.Bool("json", false, "emit JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 {
		return usageErr(stderr, "unset <key>")
	}
	key := pos[0]
	if strings.HasPrefix(key, "environments.") {
		canon, opErr := machineconfig.UnsetEnv(cfg, strings.TrimPrefix(key, "environments."))
		if opErr != nil {
			return failErr(stderr, opErr)
		}
		if *jsonOut {
			return printJSON(stdout, stderr, map[string]any{"unset": "environments." + canon})
		}
		_, _ = fmt.Fprintf(stdout, "unset environments.%s\n", canon)
		return exitOK
	}
	if opErr := machineconfig.UnsetTop(cfg, key); opErr != nil {
		return failErr(stderr, opErr)
	}
	if *jsonOut {
		return printJSON(stdout, stderr, map[string]any{"unset": key})
	}
	_, _ = fmt.Fprintf(stdout, "unset %s\n", key)
	return exitOK
}

func cmdEnv(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageErr(stderr, "env <show|set|unset> [<knob> [<value>]]")
	}
	switch args[0] {
	case "show":
		fs := newFlagSet("env show", stderr)
		_ = fs.Bool("json", false, "emit JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) > 1 {
			return usageErr(stderr, "env show [<knob>]")
		}
		knob := ""
		if len(pos) == 1 {
			knob = pos[0]
		}
		v, opErr := machineconfig.ShowEnv(cfg, knob)
		return emitResult(stdout, stderr, v, opErr)
	case "set":
		fs := newFlagSet("env set", stderr)
		_ = fs.Bool("json", false, "emit JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) != 2 {
			return usageErr(stderr, "env set <knob> <value>")
		}
		v, opErr := machineconfig.SetEnv(cfg, pos[0], pos[1])
		return emitResult(stdout, stderr, v, opErr)
	case "unset":
		fs := newFlagSet("env unset", stderr)
		jsonOut := fs.Bool("json", false, "emit JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return usageErr(stderr, "env unset <knob>")
		}
		canon, opErr := machineconfig.UnsetEnv(cfg, pos[0])
		if opErr != nil {
			return failErr(stderr, opErr)
		}
		if *jsonOut {
			return printJSON(stdout, stderr, map[string]any{"unset": canon})
		}
		_, _ = fmt.Fprintf(stdout, "unset %s\n", canon)
		return exitOK
	default:
		return usageErr(stderr, fmt.Sprintf("unknown env subcommand %q", args[0]))
	}
}

func cmdStartupVerification(cfg *config.Config, cfgPath string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("startup-verification", stderr)
	jsonOut := fs.Bool("json", false, "emit JSON")
	levelRaw := fs.String("level", "", "startup verification level (1..4)")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) > 0 {
		return usageErr(stderr, "startup-verification [--json | --level 1..4]")
	}
	if *levelRaw != "" {
		level, convErr := strconv.Atoi(*levelRaw)
		if convErr != nil || level < 1 || level > 4 {
			return usageErr(stderr, "startup-verification --level must be 1..4")
		}
		if setErr := config.SetStartupVerification(context.Background(), cfgPath, level); setErr != nil {
			_, _ = fmt.Fprintln(stderr, "archon-configurator:", setErr)
			return exitFail
		}
		reloaded, loadErr := config.Load(cfgPath, nil)
		if loadErr != nil {
			_, _ = fmt.Fprintln(stderr, "archon-configurator:", loadErr)
			return exitFail
		}
		cfg = reloaded
	}
	if *jsonOut {
		return printJSON(stdout, stderr, cfg.StartupProjection())
	}
	_, _ = fmt.Fprintf(stdout, "Startup verification level: %d (%s)\n", cfg.StartupVerification.Level, cfg.StartupVerificationOrigin)
	return exitOK
}

func lockedKeys(cfg *config.Config) []string {
	out := []string{}
	for k, v := range cfg.Locked {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}
