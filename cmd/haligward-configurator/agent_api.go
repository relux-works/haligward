package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/relux-works/haligward/internal/agentapi"
	"github.com/relux-works/haligward/internal/agentquery"
	"github.com/relux-works/haligward/internal/config"
)

func loadOptionalConfig(path string) (*config.Config, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return config.Load(path, nil)
}

func runAgentCommand(command, path string, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet(command, stderr)
	format := fs.String("format", "compact", "output format: compact or json")
	topic := fs.String("topic", "", "guide topic name")
	jsonAlias := fs.Bool("json", false, "alias for --format json")
	dryRun := fs.Bool("dry-run", false, "preview mutation without writing")
	confirm := fs.Bool("confirm", false, "confirm destructive mutation")
	pos, parseErr := parseInterspersed(fs, args)
	if parseErr != nil {
		return exitUsage
	}
	mode, err := agentapi.ParseFormat(*format)
	if *jsonAlias {
		mode = agentquery.HumanReadable
		err = nil
	}
	if err != nil {
		return usageErr(stderr, err.Error())
	}

	cfg, loadErr := loadOptionalConfig(path)
	if loadErr != nil && command != "guide" && command != "schema" {
		_, _ = fmt.Fprintln(stderr, "haligward-configurator:", loadErr)
		return exitFail
	}
	opts := agentapi.ConfiguratorOptions{
		Config:     cfg,
		ConfigPath: path,
	}
	schema := agentapi.NewConfiguratorSchema(opts)

	var out []byte
	switch command {
	case "guide":
		if len(pos) > 0 {
			return usageErr(stderr, "guide [--topic <name>] [--format compact|json]")
		}
		out, err = agentapi.RenderGuide(schema, "Haligward Configurator Guide", agentapi.ConfiguratorGuideOverview(opts), *topic, mode)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "haligward-configurator:", err)
			return exitFail
		}
	case "schema":
		if len(pos) > 0 {
			return usageErr(stderr, "schema [--format compact|json]")
		}
		out, err = agentapi.ExecuteQuery(schema, "schema()", mode)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "haligward-configurator:", err)
			return exitFail
		}
	case "q":
		if len(pos) != 1 {
			return usageErr(stderr, "q <dsl> [--format compact|json]")
		}
		out, err = agentapi.ExecuteQuery(schema, pos[0], mode)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "haligward-configurator:", err)
			if strings.Contains(err.Error(), "read-only") || strings.Contains(err.Error(), "unknown") {
				return exitUsage
			}
			return exitFail
		}
	case "m":
		if len(pos) != 1 {
			return usageErr(stderr, "m <dsl> [--format compact|json] [--dry-run] [--confirm]")
		}
		if cfg == nil && !*dryRun {
			_, _ = fmt.Fprintln(stderr, "haligward-configurator: m requires an existing valid machine configuration (or pass --dry-run)")
			return exitFail
		}
		var ok bool
		var usageErrObj error
		out, ok, usageErrObj, err = agentapi.ExecuteMutation(schema, pos[0], mode, *dryRun, *confirm)
		if usageErrObj != nil {
			return usageErr(stderr, usageErrObj.Error())
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "haligward-configurator:", err)
			return exitFail
		}
		writeAgentOut(stdout, out)
		if !ok {
			return exitFail
		}
		return exitOK
	default:
		return usageErr(stderr, fmt.Sprintf("unknown command %q", command))
	}

	writeAgentOut(stdout, out)
	return exitOK
}

func writeAgentOut(w io.Writer, out []byte) {
	if len(out) == 0 {
		return
	}
	_, _ = w.Write(out)
	if out[len(out)-1] != '\n' {
		_, _ = w.Write([]byte("\n"))
	}
}
