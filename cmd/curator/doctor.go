package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/relux-works/haligward/internal/capabilitydrift"
	"github.com/relux-works/haligward/internal/providers"
)

func (c cli) cmdDoctor(args []string) int {
	var (
		jsonOut bool
		strict  bool
		harness string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--json":
			jsonOut = true
		case arg == "--strict":
			strict = true
		case arg == "--harness":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: doctor: --harness requires a value")
				return exitUsage
			}
			i++
			harness = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--harness="):
			harness = strings.TrimSpace(strings.TrimPrefix(arg, "--harness="))
			if harness == "" {
				_, _ = fmt.Fprintln(c.stderr, "curator: doctor: --harness requires a value")
				return exitUsage
			}
		default:
			_, _ = fmt.Fprintf(c.stderr, "curator: doctor: unknown argument %s\n", arg)
			return exitUsage
		}
	}

	_, cfg, _ := c.loadUpHomeAndConfig()
	res := &providers.Resolver{Config: cfg}
	rep, err := res.Drift(context.Background(), harness, false, c.childEnviron())
	if err != nil {
		_, _ = fmt.Fprintln(c.stderr, "curator: doctor:", err)
		return exitFail
	}

	if jsonOut {
		enc := json.NewEncoder(c.stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			_, _ = fmt.Fprintln(c.stderr, "curator:", err)
			return exitFail
		}
	} else {
		_, _ = fmt.Fprint(c.stdout, capabilitydrift.RenderReport(rep))
	}
	if rep.ErrorCount > 0 || (strict && rep.WarnCount > 0) {
		return exitFail
	}
	return exitOK
}
