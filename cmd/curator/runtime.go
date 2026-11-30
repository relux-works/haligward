package main

import (
	"fmt"
	"strings"

	"github.com/relux-works/haligward/internal/config"
	"github.com/relux-works/haligward/internal/machineconfig"
)

func (c cli) cmdRuntime(args []string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime needs a subcommand: guide | list | set | enable | disable | unset")
		return exitUsage
	}
	if wantsHelp(args) {
		_, _ = fmt.Fprint(c.stdout, "usage: curator runtime <guide|list|set|enable|disable|unset> [arguments]\n\nRequires the global config: "+configNotFoundHint+".\n")
		return exitOK
	}
	cfg, code := c.loadConfig()
	if code != exitOK {
		return code
	}
	switch args[0] {
	case "guide":
		return c.cmdRuntimeGuide(cfg, args[1:])
	case "list":
		return c.cmdRuntimeList(cfg, args[1:])
	case "set":
		return c.cmdRuntimeSet(cfg, args[1:])
	case "enable":
		return c.cmdRuntimeToggle(cfg, args[1:], true)
	case "disable":
		return c.cmdRuntimeToggle(cfg, args[1:], false)
	case "unset":
		return c.cmdRuntimeUnset(cfg, args[1:])
	}
	_, _ = fmt.Fprintf(c.stderr, "curator: unknown runtime subcommand %q\n", args[0])
	return exitUsage
}

func (c cli) binaryAvailable(binary string) bool {
	return machineconfig.BinaryAvailable(binary, c.providerPathOverride)
}

func (c cli) cmdRuntimeGuide(cfg *config.Config, args []string) int {
	flags := c.newFlagSet("runtime guide")
	jsonOut := flags.Bool("json", false, "emit JSON")
	all := flags.Bool("all", false, "include registered harnesses")
	pos, err := parseInterspersed(flags, args)
	if err != nil || len(pos) > 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime guide [--json] [--all]")
		return exitUsage
	}
	payload := machineconfig.BuildRuntimeGuide(cfg, *all, c.providerPathOverride)
	if *jsonOut {
		return c.printJSON(payload)
	}
	_, _ = fmt.Fprint(c.stdout, machineconfig.FormatRuntimeGuideMarkdown(payload, "haligward"))
	return exitOK
}

func (c cli) cmdRuntimeList(cfg *config.Config, args []string) int {
	flags := c.newFlagSet("runtime list")
	jsonOut := flags.Bool("json", false, "emit JSON")
	enabled := flags.Bool("enabled", false, "show enabled entries only")
	pos, err := parseInterspersed(flags, args)
	if err != nil || len(pos) > 0 {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime list [--json] [--enabled]")
		return exitUsage
	}
	payload := machineconfig.BuildRuntimeList(cfg, *enabled, c.providerPathOverride)
	if *jsonOut {
		return c.printJSON(payload)
	}
	_, _ = fmt.Fprint(c.stdout, machineconfig.FormatRuntimeListText(payload))
	return exitOK
}

type modelSpecFlags []config.RuntimeModel

func (m *modelSpecFlags) String() string { return "" }
func (m *modelSpecFlags) Set(v string) error {
	model, err := config.ParseRuntimeModelSpec(v)
	if err == nil {
		*m = append(*m, model)
	}
	return err
}

func (c cli) cmdRuntimeSet(cfg *config.Config, args []string) int {
	flags := c.newFlagSet("runtime set")
	enable := flags.Bool("enabled", false, "enable")
	disable := flags.Bool("disabled", false, "disable")
	binary := flags.String("binary", "", "binary name")
	adapter := flags.String("adapter", "", "adapter name")
	store := flags.String("credential-store", "", "credential store")
	var models modelSpecFlags
	flags.Var(&models, "model", "allowed model specification")
	modelsJSON := flags.String("models-json", "", "models JSON array")
	clearModels := flags.Bool("clear-models", false, "clear models")
	notes := flags.String("notes", "", "notes")
	clearNotes := flags.Bool("clear-notes", false, "clear notes")
	rawJSON := flags.String("json", "", "replace entry JSON")
	pos, err := parseInterspersed(flags, args)
	if err != nil || len(pos) != 1 || (*enable && *disable) {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime set <harness> [flags]")
		return exitUsage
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
		_, _ = fmt.Fprintln(c.stderr, "curator:", opErr)
		if machineconfig.IsUsageError(opErr) {
			return exitUsage
		}
		return exitFail
	}
	return c.printJSON(rt)
}

func (c cli) cmdRuntimeToggle(cfg *config.Config, args []string, enabled bool) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime enable|disable <harness>")
		return exitUsage
	}
	rt, _, opErr := machineconfig.ToggleRuntime(cfg, args[0], enabled)
	if opErr != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", opErr)
		if machineconfig.IsUsageError(opErr) {
			return exitUsage
		}
		return exitFail
	}
	return c.printJSON(rt)
}

func (c cli) cmdRuntimeUnset(cfg *config.Config, args []string) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintln(c.stderr, "curator: runtime unset <harness>")
		return exitUsage
	}
	id, opErr := machineconfig.UnsetRuntime(cfg, args[0])
	if opErr != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", opErr)
		if machineconfig.IsUsageError(opErr) {
			return exitUsage
		}
		return exitFail
	}
	_, _ = fmt.Fprintf(c.stdout, "unset runtimes.%s\n", id)
	return exitOK
}
