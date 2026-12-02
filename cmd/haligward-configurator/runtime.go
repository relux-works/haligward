package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/machineconfig"
)

type modelSpecFlags []config.RuntimeModel

func (m *modelSpecFlags) String() string { return "" }
func (m *modelSpecFlags) Set(v string) error {
	model, err := config.ParseRuntimeModelSpec(v)
	if err == nil {
		*m = append(*m, model)
	}
	return err
}

func cmdRuntime(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageErr(stderr, "runtime <guide|list|set|enable|disable|unset> [arguments]")
	}
	switch args[0] {
	case "guide":
		fs := newFlagSet("runtime guide", stderr)
		jsonOut := fs.Bool("json", false, "emit JSON")
		all := fs.Bool("all", false, "include all registered harnesses")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) > 0 {
			return usageErr(stderr, "runtime guide [--json] [--all]")
		}
		payload := machineconfig.BuildRuntimeGuide(cfg, *all, nil)
		if *jsonOut {
			return printJSON(stdout, stderr, payload)
		}
		_, _ = fmt.Fprint(stdout, machineconfig.FormatRuntimeGuideMarkdown(payload, "haligward-configurator"))
		return exitOK
	case "list":
		fs := newFlagSet("runtime list", stderr)
		jsonOut := fs.Bool("json", false, "emit JSON")
		enabled := fs.Bool("enabled", false, "show enabled entries only")
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil || len(pos) > 0 {
			return usageErr(stderr, "runtime list [--json] [--enabled]")
		}
		payload := machineconfig.BuildRuntimeList(cfg, *enabled, nil)
		if *jsonOut {
			return printJSON(stdout, stderr, payload)
		}
		_, _ = fmt.Fprint(stdout, machineconfig.FormatRuntimeListText(payload))
		return exitOK
	case "set":
		return cmdRuntimeSet(cfg, args[1:], stdout, stderr)
	case "enable":
		return cmdRuntimeToggle(cfg, args[1:], true, stdout, stderr)
	case "disable":
		return cmdRuntimeToggle(cfg, args[1:], false, stdout, stderr)
	case "unset":
		return cmdRuntimeUnset(cfg, args[1:], stdout, stderr)
	default:
		return usageErr(stderr, fmt.Sprintf("unknown runtime subcommand %q", args[0]))
	}
}

func cmdRuntimeSet(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("runtime set", stderr)
	enable := fs.Bool("enabled", false, "enable harness")
	disable := fs.Bool("disabled", false, "disable harness")
	binary := fs.String("binary", "", "binary name or path")
	adapter := fs.String("adapter", "", "adapter name")
	store := fs.String("credential-store", "", "credential store (native|file|keychain)")
	var models modelSpecFlags
	fs.Var(&models, "model", "allowed model spec (<id>[:<tiers>[:<reasoning>]])")
	modelsJSON := fs.String("models-json", "", "allowed models JSON array")
	clearModels := fs.Bool("clear-models", false, "clear allowed models")
	notes := fs.String("notes", "", "operational notes")
	clearNotes := fs.Bool("clear-notes", false, "clear notes")
	rawJSON := fs.String("json", "", "replace harness entry JSON")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 || (*enable && *disable) {
		return usageErr(stderr, "runtime set <harness> [flags]")
	}
	opts := machineconfig.SetRuntimeOptions{
		Binary:          *binary,
		Adapter:         *adapter,
		CredentialStore: *store,
		Models:          models,
		ModelsJSON:      *modelsJSON,
		ClearModels:     *clearModels,
		Notes:           *notes,
		ClearNotes:      *clearNotes,
		RawJSON:         *rawJSON,
	}
	if *enable {
		v := true
		opts.Enabled = &v
	} else if *disable {
		v := false
		opts.Enabled = &v
	}
	rt, _, opErr := machineconfig.SetRuntime(cfg, pos[0], opts)
	if opErr != nil {
		return failErr(stderr, opErr)
	}
	return printJSON(stdout, stderr, rt)
}

func cmdRuntimeToggle(cfg *config.Config, args []string, enabled bool, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return usageErr(stderr, "runtime enable|disable <harness>")
	}
	rt, _, opErr := machineconfig.ToggleRuntime(cfg, args[0], enabled)
	if opErr != nil {
		return failErr(stderr, opErr)
	}
	return printJSON(stdout, stderr, rt)
}

func cmdRuntimeUnset(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return usageErr(stderr, "runtime unset <harness>")
	}
	id, opErr := machineconfig.UnsetRuntime(cfg, args[0])
	if opErr != nil {
		return failErr(stderr, opErr)
	}
	_, _ = fmt.Fprintf(stdout, "unset runtimes.%s\n", id)
	return exitOK
}

func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	pos := []string{}
	rest := args
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		tail := fs.Args()
		if len(tail) == 0 {
			break
		}
		if tail[0] == "--" {
			pos = append(pos, tail[1:]...)
			break
		}
		pos = append(pos, tail[0])
		rest = tail[1:]
	}
	return pos, nil
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func printHelp(w io.Writer, topic string) {
	switch strings.TrimSpace(topic) {
	case "guide":
		_, _ = fmt.Fprintln(w, "usage: haligward-configurator [--config <path>] guide [--topic <name>] [--format compact|json]\n\nPrint the self-describing Agent-Facing API playbook and live host status.")
	case "schema":
		_, _ = fmt.Fprintln(w, "usage: haligward-configurator [--config <path>] schema [--format compact|json]\n\nPrint the full agentquery schema (operations, fields, presets, mutations, guides TOC).")
	case "q":
		_, _ = fmt.Fprintln(w, "usage: haligward-configurator [--config <path>] q <dsl> [--format compact|json]\n\nExecute read-only agentquery DSL statements (supports field projection and semicolon batching).")
	case "m":
		_, _ = fmt.Fprintln(w, "usage: haligward-configurator [--config <path>] m <dsl> [--format compact|json] [--dry-run] [--confirm]\n\nExecute guarded machine configuration mutations (destructive unsets require --confirm).")
	case "env":
		_, _ = fmt.Fprintln(w, "usage: haligward-configurator [--config <path>] env <show|set|unset> [<knob> [<value>]]\n\nInspect or edit machine environment configuration knobs.")
	case "runtime":
		_, _ = fmt.Fprintln(w, "usage: haligward-configurator [--config <path>] runtime <guide|list|set|enable|disable|unset> [flags]\n\nInspect or edit the machine runtime registry.")
	default:
		_, _ = fmt.Fprint(w, `usage: haligward-configurator [--config <path>] <command> [arguments]

Agent-Facing API (preferred):
  guide [--topic <name>]          Self-describing playbook + live host status (--format compact|json)
  schema                          Introspect full agentquery schema (--format compact|json)
  q <dsl>                         Read-only DSL query: status(), vocabularies(), knobs(), runtimes(), credential_stores(), env(), top(), validate()
  m <dsl>                         Guarded DSL mutation (--dry-run to preview, --confirm for destructive unsets)

Direct Shorthands (backwards-compatible):
  show [--json]                   Print effective non-secret machine configuration
  validate [--json]               Validate machine configuration and report posture/locks
  get <key> [--json]              Read an approved top-level key (or environments.<knob>)
  set <key> <value>               Set an approved top-level key (or environments.<knob>)
  unset <key>                     Unset an approved top-level key (or environments.<knob>)
  env <show|set|unset> ...        Inspect or edit machine environments knobs
  runtime <guide|list|set|...>    Inspect or edit host harness & model availability
  providers <list|set|unset> ...  Inspect or edit pluggable providers.* subsystem registry
  startup-verification [flags]    Read or set machine startup verification level (1..4)
  version                         Print haligward-configurator version
  help [topic]                    Show command help (zero disk writes)
`)
	}
}

func usageErr(stderr io.Writer, msg string) int {
	_, _ = fmt.Fprintln(stderr, "haligward-configurator:", msg)
	return exitUsage
}

func failErr(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintln(stderr, "haligward-configurator:", err)
	if machineconfig.IsUsageError(err) {
		return exitUsage
	}
	return exitFail
}

func emitResult(stdout, stderr io.Writer, v any, err error) int {
	if err != nil {
		return failErr(stderr, err)
	}
	return printJSON(stdout, stderr, v)
}

func printJSON(stdout, stderr io.Writer, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "haligward-configurator:", err)
		return exitFail
	}
	_, _ = fmt.Fprintln(stdout, string(b))
	return exitOK
}
