package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/relux-works/haligward/internal/agentapi"
	"github.com/relux-works/haligward/internal/agentquery"
	"github.com/relux-works/haligward/internal/config"
)

func (c cli) loadOptionalAgentConfig() (*config.Config, error) {
	path := c.config.Path()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return c.config.Load(nil)
}

func (c cli) runAgentAPI(command string, args []string) int {
	flags := c.newFlagSet(command)
	format := flags.String("format", "compact", "output format: compact or json")
	topic := flags.String("topic", "", "guide topic name")
	dryRun := flags.Bool("dry-run", false, "preview mutation without writing")
	confirm := flags.Bool("confirm", false, "confirm destructive mutation")
	pos, err := parseInterspersed(flags, args)
	if err != nil {
		return exitUsage
	}
	mode, err := agentapi.ParseFormat(*format)
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator:", err)
		return exitUsage
	}

	cfg, loadErr := c.loadOptionalAgentConfig()
	if loadErr != nil && command != "guide" && command != "schema" {
		_, _ = fmt.Fprintln(c.stderr, "curator:", loadErr)
		return exitFail
	}
	opts := agentapi.ClientOptions{
		Config:       cfg,
		ConfigPath:   c.config.Path(),
		PathOverride: c.providerPathOverride,
	}
	schema := agentapi.NewClientSchema(opts)

	var out []byte
	switch command {
	case "guide":
		if len(pos) > 0 {
			_, _ = fmt.Fprintln(c.stderr, "curator: guide [--topic <name>] [--format compact|json]")
			return exitUsage
		}
		out, err = agentapi.RenderGuide(schema, "Haligward Agent Guide", agentapi.ClientGuideOverview(opts), *topic, mode)
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
	case "schema":
		if len(pos) > 0 {
			_, _ = fmt.Fprintln(c.stderr, "curator: schema [--format compact|json]")
			return exitUsage
		}
		out, err = agentapi.ExecuteQuery(schema, "schema()", mode)
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
	case "q":
		if len(pos) != 1 {
			_, _ = fmt.Fprintln(c.stderr, "curator: q <dsl> [--format compact|json]")
			return exitUsage
		}
		out, err = agentapi.ExecuteQuery(schema, pos[0], mode)
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			if strings.Contains(err.Error(), "read-only") || strings.Contains(err.Error(), "unknown") {
				return exitUsage
			}
			return exitFail
		}
	case "m":
		if len(pos) != 1 {
			_, _ = fmt.Fprintln(c.stderr, "curator: m <dsl> [--format compact|json] [--dry-run] [--confirm]")
			return exitUsage
		}
		if cfg == nil {
			_, _ = fmt.Fprintln(c.stderr, "curator: m requires an existing machine configuration")
			return exitFail
		}
		var ok bool
		var usageErr error
		out, ok, usageErr, err = agentapi.ExecuteMutation(schema, pos[0], mode, *dryRun, *confirm)
		if usageErr != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", usageErr)
			return exitUsage
		}
		if err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
		writeOutput(c.stdout, out)
		if !ok {
			return exitFail
		}
		return exitOK
	default:
		return exitUsage
	}

	writeOutput(c.stdout, out)
	return exitOK
}

func writeOutput(w interface{ Write([]byte) (int, error) }, out []byte) {
	if len(out) == 0 {
		return
	}
	_, _ = w.Write(out)
	if out[len(out)-1] != '\n' {
		_, _ = w.Write([]byte("\n"))
	}
}

var _ = agentquery.LLMReadable
