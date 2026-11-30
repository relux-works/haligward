package main

import (
	"encoding/json"
	"fmt"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/machineconfig"
)

// cmdEnvConfig implements `env config show|set|unset` (cli/curator.md) by
// delegating to the shared internal/machineconfig engine.
func (c cli) cmdEnvConfig(cfg *config.Config, args []string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: env config show|set|unset [<knob> [<value>]]")
		_, _ = fmt.Fprintln(c.stderr, envKnobAliasUsage)
		return exitUsage
	}
	switch args[0] {
	case "show":
		return c.cmdEnvConfigShow(cfg, args[1:])
	case "set":
		return c.cmdEnvConfigSet(cfg, args[1:])
	case "unset":
		return c.cmdEnvConfigUnset(cfg, args[1:])
	}
	_, _ = fmt.Fprintf(c.stderr, "curator: unknown env config subcommand %q\n", args[0])
	return exitUsage
}

func (c cli) cmdEnvConfigShow(cfg *config.Config, args []string) int {
	if len(args) > 1 {
		_, _ = fmt.Fprintln(c.stderr, "curator: env config show [<knob>]")
		_, _ = fmt.Fprintln(c.stderr, envKnobAliasUsage)
		return exitUsage
	}
	knob := ""
	if len(args) == 1 {
		knob = args[0]
	}
	value, err := machineconfig.ShowEnv(cfg, knob)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		if machineconfig.IsUsageError(err) {
			return exitUsage
		}
		return exitFail
	}
	return c.printJSON(value)
}

func (c cli) cmdEnvConfigSet(cfg *config.Config, args []string) int {
	if len(args) != 2 {
		_, _ = fmt.Fprintln(c.stderr, "curator: env config set <knob> <value>")
		_, _ = fmt.Fprintln(c.stderr, envKnobAliasUsage)
		return exitUsage
	}
	value, err := machineconfig.SetEnv(cfg, args[0], args[1])
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		if machineconfig.IsUsageError(err) {
			return exitUsage
		}
		return exitFail
	}
	return c.printJSON(value)
}

func (c cli) cmdEnvConfigUnset(cfg *config.Config, args []string) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(c.stderr, "curator: env config unset <knob>")
		_, _ = fmt.Fprintln(c.stderr, envKnobAliasUsage)
		return exitUsage
	}
	canonical, err := machineconfig.UnsetEnv(cfg, args[0])
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		if machineconfig.IsUsageError(err) {
			return exitUsage
		}
		return exitFail
	}
	_, _ = fmt.Fprintf(c.stdout, "unset %s\n", canonical)
	return exitOK
}

func (c cli) printJSON(value any) int {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitFail
	}
	_, _ = fmt.Fprintln(c.stdout, string(payload))
	return exitOK
}
