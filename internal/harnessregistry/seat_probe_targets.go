package harnessregistry

import "strings"

// SeatProbeTarget describes the harness-owned metadata needed by
// internal/seatprobe to run zero-side-effect Step-0 OS-isolation and
// credential probes without leaking harness literals outside the registry.
type SeatProbeTarget struct {
	Name                 string
	EnvID                string
	Binary               string
	HomeEnvVar           string
	HomeFlag             string
	AppDataEnvVar        string
	VersionArgs          []string
	AuthStatusArgs       []string
	MinimalCallArgs      []string
	LoginArgs            []string
	CredentialFiles      []string
	AuthEnvVars          []string
	BrowserPopupOnUnauth bool
}

// DefaultSeatProbeTargets returns the canonical Step-0 3-harness probe matrix.
func DefaultSeatProbeTargets() []SeatProbeTarget {
	return []SeatProbeTarget{
		{
			Name:            "codex",
			EnvID:           "codex_cli",
			Binary:          "codex",
			HomeEnvVar:      "CODEX_HOME",
			VersionArgs:     []string{"--version"},
			AuthStatusArgs:  []string{"login", "status"},
			MinimalCallArgs: []string{"exec", "--skip-git-repo-check", "Reply with exactly OK."},
			LoginArgs:       []string{"login", "--device-auth"},
			CredentialFiles: []string{"auth.json"},
			AuthEnvVars:     []string{"OPENAI_API_KEY", "CODEX_API_KEY"},
		},
		{
			Name:            "claude",
			EnvID:           "claude_code",
			Binary:          "claude",
			HomeEnvVar:      "CLAUDE_CONFIG_DIR",
			VersionArgs:     []string{"--version"},
			AuthStatusArgs:  []string{"auth", "status"},
			MinimalCallArgs: []string{"-p", "Reply with exactly OK.", "--output-format", "text", "--no-session-persistence"},
			LoginArgs:       []string{"auth", "login"},
			CredentialFiles: []string{".credentials.json", "credentials.json"},
			AuthEnvVars:     []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"},
		},
		{
			Name:                 "agy",
			EnvID:                "antigravity",
			Binary:               "agy",
			HomeFlag:             "--gemini_dir",
			AppDataEnvVar:        "ANTIGRAVITY_APP_DATA_DIR",
			VersionArgs:          []string{"--version"},
			AuthStatusArgs:       []string{"models"},
			MinimalCallArgs:      []string{"-p", "Reply with exactly OK.", "--output-format", "text", "--print-timeout", "20s"},
			LoginArgs:            []string{},
			CredentialFiles:      []string{"antigravity-oauth-token", "antigravity-cli/antigravity-oauth-token"},
			AuthEnvVars:          []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"},
			BrowserPopupOnUnauth: true,
		},
	}
}

// ResolveSeatProbeTarget resolves a short name, canonical EnvID, or binary name
// to its closed SeatProbeTarget descriptor.
func ResolveSeatProbeTarget(name string) (SeatProbeTarget, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, t := range DefaultSeatProbeTargets() {
		if want == t.Name || want == t.EnvID || want == t.Binary || (t.Name == "claude" && want == "claude-code") {
			return t, true
		}
	}
	return SeatProbeTarget{}, false
}
