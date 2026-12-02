// Package capabilitydrift holds the wire DTOs and human renderer for
// capability-drift reports returned by providers.runtime_provider
// (`runtime-provider/v1` `drift` subcommand).
package capabilitydrift

import (
	"fmt"
	"strings"
)

// Severity classifies a capability-drift finding.
type Severity string

const (
	SeverityOK    Severity = "ok"
	SeverityWarn  Severity = "warn"
	SeverityError Severity = "error"
)

// VersionWindow defines a harness's sliding [current-2..current] minor window.
type VersionWindow struct {
	System              string `json:"system"`
	CurrentRelease      string `json:"current_release"`
	MinWindowRelease    string `json:"min_window_release"`
	FeatureFloorRelease string `json:"feature_floor_release"`
	MaxReleaseExclusive string `json:"max_release_exclusive"`
}

// DriftFinding describes a specific version, flag, subcommand, or schema drift.
type DriftFinding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
	Hint     string   `json:"hint,omitempty"`
}

// HarnessReport records the capability-drift probe outcome for one harness CLI.
type HarnessReport struct {
	System          string         `json:"system"`
	Installed       bool           `json:"installed"`
	Binary          string         `json:"binary,omitempty"`
	DetectedRelease string         `json:"detected_release,omitempty"`
	Window          VersionWindow  `json:"window"`
	Status          Severity       `json:"status"`
	CheckedFlags    []string       `json:"checked_flags,omitempty"`
	CheckedSubcmds  []string       `json:"checked_subcommands,omitempty"`
	MissingFlags    []string       `json:"missing_flags,omitempty"`
	Findings        []DriftFinding `json:"findings"`
}

// Report aggregates capability-drift checks across one or more harnesses.
type Report struct {
	CheckedAt  string          `json:"checked_at"`
	Healthy    bool            `json:"healthy"`
	ErrorCount int             `json:"error_count"`
	WarnCount  int             `json:"warn_count"`
	Harnesses  []HarnessReport `json:"harnesses"`
}

// RenderReport formats a concise human-readable capability-drift report.
func RenderReport(rep Report) string {
	var b strings.Builder
	state := "OK"
	if rep.ErrorCount > 0 {
		state = "DRIFT"
	} else if rep.WarnCount > 0 {
		state = "WARN"
	}
	fmt.Fprintf(&b, "Runtime Provider CLI Capability Doctor: %s (errors=%d warnings=%d)\n", state, rep.ErrorCount, rep.WarnCount)
	for _, hr := range rep.Harnesses {
		if !hr.Installed {
			fmt.Fprintf(&b, "  [SKIP] %-12s not installed on PATH (window [%s..%s], <%s)\n",
				hr.System, hr.Window.MinWindowRelease, hr.Window.CurrentRelease, hr.Window.MaxReleaseExclusive)
			continue
		}
		tag := strings.ToUpper(string(hr.Status))
		fmt.Fprintf(&b, "  [%s] %-12s release=%s binary=%s flags_checked=%d (window [%s..%s], <%s)\n",
			tag, hr.System, hr.DetectedRelease, hr.Binary, len(hr.CheckedFlags),
			hr.Window.MinWindowRelease, hr.Window.CurrentRelease, hr.Window.MaxReleaseExclusive)
		for _, f := range hr.Findings {
			fmt.Fprintf(&b, "         [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Code, f.Detail)
			if f.Hint != "" {
				fmt.Fprintf(&b, "           hint: %s\n", f.Hint)
			}
		}
	}
	return b.String()
}
