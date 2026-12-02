package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/machineconfig"
)

type providerArgList []string

func (p *providerArgList) String() string { return strings.Join(*p, ",") }
func (p *providerArgList) Set(v string) error {
	*p = append(*p, v)
	return nil
}

func cmdProviders(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "list" {
		rest := args
		if len(rest) > 0 && rest[0] == "list" {
			rest = rest[1:]
		}
		fs := newFlagSet("providers list", stderr)
		jsonOut := fs.Bool("json", false, "emit JSON")
		pos, err := parseInterspersed(fs, rest)
		if err != nil || len(pos) > 0 {
			return usageErr(stderr, "providers list [--json]")
		}
		rows := machineconfig.BuildProviderRows(cfg, nil)
		if *jsonOut {
			return printJSON(stdout, stderr, map[string]any{"providers": rows})
		}
		for _, r := range rows {
			state := "enabled"
			if !r.Enabled {
				state = "disabled"
			}
			avail := "missing"
			if r.Available {
				avail = "available"
			}
			_, _ = fmt.Fprintf(stdout, "%-18s %-8s %-9s exe=%s (env=%s timeout=%ds)\n",
				r.Role, state, avail, r.EffectiveExecutable, r.EnvVar, r.TimeoutSeconds)
		}
		return exitOK
	}
	switch args[0] {
	case "set":
		fs := newFlagSet("providers set", stderr)
		exe := fs.String("executable", "", "provider executable name or path")
		enabledFlag := fs.String("enabled", "", "true or false")
		timeout := fs.Int("timeout", 0, "timeout in seconds (1..300)")
		var extraArgs providerArgList
		fs.Var(&extraArgs, "arg", "prefix argument (repeatable)")
		clearArgs := fs.Bool("clear-args", false, "clear prefix arguments")
		jsonOut := fs.Bool("json", false, "emit JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return usageErr(stderr, "providers set <role> [--executable <path>] [--enabled true|false] [--timeout <sec>] [--arg <v>] [--clear-args] [--json]")
		}
		opts := machineconfig.SetProviderOptions{Executable: *exe}
		if strings.TrimSpace(*enabledFlag) != "" {
			switch strings.ToLower(strings.TrimSpace(*enabledFlag)) {
			case "true", "1", "yes":
				b := true
				opts.Enabled = &b
			case "false", "0", "no":
				b := false
				opts.Enabled = &b
			default:
				return usageErr(stderr, "--enabled must be true or false")
			}
		}
		if *timeout != 0 {
			v := *timeout
			opts.TimeoutSeconds = &v
		}
		if *clearArgs {
			opts.SetArgs = true
		} else if len(extraArgs) > 0 {
			opts.SetArgs = true
			opts.Args = []string(extraArgs)
		}
		pc, role, opErr := machineconfig.SetProvider(cfg, pos[0], opts)
		if opErr != nil {
			return failErr(stderr, opErr)
		}
		if *jsonOut {
			return printJSON(stdout, stderr, map[string]any{"role": role, "provider": pc})
		}
		_, _ = fmt.Fprintf(stdout, "updated providers.%s executable=%s enabled=%v timeout=%ds\n",
			role, pc.Executable, pc.IsEnabled(), pc.EffectiveTimeoutSeconds())
		return exitOK
	case "unset":
		fs := newFlagSet("providers unset", stderr)
		jsonOut := fs.Bool("json", false, "emit JSON")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return usageErr(stderr, "providers unset <role> [--json]")
		}
		role, opErr := machineconfig.UnsetProvider(cfg, pos[0])
		if opErr != nil {
			return failErr(stderr, opErr)
		}
		if *jsonOut {
			return printJSON(stdout, stderr, map[string]any{"unset": "providers." + role})
		}
		_, _ = fmt.Fprintf(stdout, "unset providers.%s\n", role)
		return exitOK
	default:
		return usageErr(stderr, "providers <list|set|unset> ...")
	}
}
