package seatproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// PolicyConfigSchemaVersion versions the declarative per-seat proxy policy file.
const PolicyConfigSchemaVersion = "haligward-proxy-policy/v1"

// PolicyConfig declaratively configures a dedicated per-seat haligward-proxy
// instance (capability rules + optional sign.sock config). All real secrets
// are loaded strictly from explicit 0600 files or env vars into host RAM —
// NEVER from macOS Keychain or seat home directories.
type PolicyConfig struct {
	Version string            `json:"version"`
	SeatID  string            `json:"seat_id"`
	GitHub  *GitHubPolicySpec `json:"github,omitempty"`
	GitLab  *GitLabPolicySpec `json:"gitlab,omitempty"`
	APIs    []APIPolicySpec   `json:"apis,omitempty"`
}

// GitHubPolicySpec configures scoped GitHub git-HTTPS and REST API access.
type GitHubPolicySpec struct {
	Host           string            `json:"host,omitempty"`
	APIHost        string            `json:"api_host,omitempty"`
	Repos          []string          `json:"repos"`
	Access         string            `json:"access,omitempty"` // "read_only" (default) | "read_write"
	GitMacro       string            `json:"git_macro,omitempty"`
	APIMacro       string            `json:"api_macro,omitempty"`
	TokenFile      string            `json:"token_file,omitempty"`      // FG-PAT 0600 file fallback
	TokenEnv       string            `json:"token_env,omitempty"`       // FG-PAT env fallback
	AppID          string            `json:"app_id,omitempty"`          // GitHub App ID
	InstallationID string            `json:"installation_id,omitempty"` // GitHub App Installation ID
	AppKeyFile     string            `json:"app_key_file,omitempty"`    // 0600 RSA private key PEM
	AppAPIBaseURL  string            `json:"app_api_base_url,omitempty"`
	AppPermissions map[string]string `json:"app_permissions,omitempty"`
}

// GitLabPolicySpec configures scoped GitLab git-HTTPS and REST API access.
type GitLabPolicySpec struct {
	Host      string   `json:"host,omitempty"`
	Repos     []string `json:"repos"`
	Access    string   `json:"access,omitempty"` // "read_only" (default) | "read_write"
	GitMacro  string   `json:"git_macro,omitempty"`
	APIMacro  string   `json:"api_macro,omitempty"`
	TokenFile string   `json:"token_file,omitempty"`
	TokenEnv  string   `json:"token_env,omitempty"`
}

// APIPolicySpec configures Axiloom or any generic HTTPS bearer/header tool.
type APIPolicySpec struct {
	Provider     string   `json:"provider"`
	Host         string   `json:"host,omitempty"`
	Mount        string   `json:"mount,omitempty"`
	Upstream     string   `json:"upstream,omitempty"`
	MacroEnvVar  string   `json:"macro_env_var,omitempty"`
	URLEnvVar    string   `json:"url_env_var,omitempty"`
	MatchPaths   []string `json:"match_paths,omitempty"`
	MatchMethods []string `json:"match_methods,omitempty"`
	DenyMethods  []string `json:"deny_methods,omitempty"`
	Header       string   `json:"header,omitempty"`
	Macro        string   `json:"macro,omitempty"`
	TokenFile    string   `json:"token_file,omitempty"`
	TokenEnv     string   `json:"token_env,omitempty"`
}

// LoadPolicyConfig reads and validates a declarative proxy policy JSON file.
func LoadPolicyConfig(path string) (PolicyConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return PolicyConfig{}, err
	}
	var cfg PolicyConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return PolicyConfig{}, fmt.Errorf("seatproxy: decoding policy %s: %w", path, err)
	}
	if cfg.Version != "" && cfg.Version != PolicyConfigSchemaVersion {
		return PolicyConfig{}, fmt.Errorf("seatproxy: unsupported policy version %q (want %s)", cfg.Version, PolicyConfigSchemaVersion)
	}
	if strings.TrimSpace(cfg.SeatID) == "" {
		return PolicyConfig{}, fmt.Errorf("seatproxy: policy %s requires non-empty seat_id", path)
	}
	return cfg, nil
}

// BuildCapabilityRules materializes live host-RAM TokenSources and L7
// CredentialRules from cfg (NEVER reading macOS Keychain).
func (cfg PolicyConfig) BuildCapabilityRules(lookupEnv func(string) string) ([]CredentialRule, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	var out []CredentialRule

	if gh := cfg.GitHub; gh != nil && len(gh.Repos) > 0 {
		readOnly := !strings.EqualFold(strings.TrimSpace(gh.Access), "read_write")
		var src TokenSource
		var err error
		if strings.TrimSpace(gh.AppID) != "" {
			perms := gh.AppPermissions
			if len(perms) == 0 {
				if readOnly {
					perms = map[string]string{"contents": "read", "metadata": "read"}
				} else {
					perms = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}
				}
			}
			src, err = NewGitHubAppTokenSource(GitHubAppConfig{
				AppID:          gh.AppID,
				InstallationID: gh.InstallationID,
				PrivateKeyFile: gh.AppKeyFile,
				APIBaseURL:     gh.AppAPIBaseURL,
				Repositories:   gh.Repos,
				Permissions:    perms,
			})
		} else {
			src, err = loadFileOrEnvTokenSource("github", gh.TokenFile, gh.TokenEnv, lookupEnv)
		}
		if err != nil {
			return nil, err
		}
		rules, rerr := NewGitHubRepoRules(gh.Host, gh.APIHost, gh.Repos, readOnly, gh.GitMacro, gh.APIMacro, src)
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, rules...)
	}

	if gl := cfg.GitLab; gl != nil && len(gl.Repos) > 0 {
		readOnly := !strings.EqualFold(strings.TrimSpace(gl.Access), "read_write")
		src, err := loadFileOrEnvTokenSource("gitlab", gl.TokenFile, gl.TokenEnv, lookupEnv)
		if err != nil {
			return nil, err
		}
		rules, rerr := NewGitLabRepoRules(gl.Host, gl.Repos, readOnly, gl.GitMacro, gl.APIMacro, src)
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, rules...)
	}

	for _, api := range cfg.APIs {
		src, err := loadFileOrEnvTokenSource(api.Provider, api.TokenFile, api.TokenEnv, lookupEnv)
		if err != nil {
			return nil, err
		}
		rule, rerr := NewBearerAPIRuleWithMount(api.Provider, api.Host, api.MatchPaths, api.MatchMethods, api.DenyMethods, api.Header, api.Macro, src, api.Mount, api.Upstream, api.MacroEnvVar, api.URLEnvVar)
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, rule)
	}

	if err := validateModeAMounts(out, nil); err != nil {
		return nil, err
	}
	return out, nil
}

func loadFileOrEnvTokenSource(name, tokenFile, tokenEnv string, lookupEnv func(string) string) (TokenSource, error) {
	if strings.TrimSpace(tokenFile) != "" {
		return LoadStaticTokenFile(name, tokenFile)
	}
	if strings.TrimSpace(tokenEnv) != "" {
		if val := strings.TrimSpace(lookupEnv(strings.TrimSpace(tokenEnv))); val != "" {
			return NewStaticTokenSource(name, val)
		}
	}
	return nil, fmt.Errorf("seatproxy: %s requires token_file (0600) or token_env (never reads Keychain)", name)
}
