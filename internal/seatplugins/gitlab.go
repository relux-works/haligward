package seatplugins

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/relux-works/haligward/internal/seatprobe"
)

const GitLabPluginName = "gitlab"

// GitLabPlugin provisions per-seat ED25519 SSH keys and scoped GitLab Deploy
// Keys via the operator's authenticated `glab api` CLI (zero operator SSH keys copied).
type GitLabPlugin struct {
	rt Runtime
}

// NewGitLabPlugin creates a GitLab SeatPlugin backed by rt.
func NewGitLabPlugin(rt Runtime) *GitLabPlugin {
	return &GitLabPlugin{rt: rt.normalized()}
}

func (*GitLabPlugin) Name() string { return GitLabPluginName }

func (*GitLabPlugin) Enabled(cfg seatprobe.SeatConfig) bool {
	return cfg.Plugins != nil && cfg.Plugins.GitLab != nil && len(cfg.Plugins.GitLab.Repos) > 0
}

func gitlabProjectDeployKeysEndpoint(repo string) string {
	return fmt.Sprintf("projects/%s/deploy_keys", url.PathEscape(strings.TrimSpace(repo)))
}

func gitlabCanPush(access string) string {
	if access == seatprobe.PluginAccessReadWrite {
		return "true"
	}
	return "false"
}

func (p *GitLabPlugin) Plan(cfg seatprobe.SeatConfig) PluginReport {
	cfg = cfg.WithDefaults()
	rep := PluginReport{
		Plugin: GitLabPluginName,
		Action: "plan",
		OK:     true,
		Steps:  []PluginStep{},
	}
	if !p.Enabled(cfg) {
		return rep
	}
	pcfg := *cfg.Plugins.GitLab
	keyPath := sshKeyPath(cfg.Home, GitLabPluginName)
	title := deployKeyTitle(cfg.User, GitLabPluginName)
	canPush := gitlabCanPush(pcfg.Access)

	rep.Steps = append(rep.Steps,
		PluginStep{
			Name:    "ensure_ssh_keypair",
			Status:  "planned",
			Command: []string{"ssh-keygen", "-t", "ed25519", "-N", "", "-C", title, "-f", keyPath},
		},
		PluginStep{
			Name:   "write_ssh_config",
			Status: "planned",
			Detail: fmt.Sprintf("%s (Host %s, IdentityFile %s, IdentitiesOnly yes)", sshConfigPath(cfg.Home), pcfg.Host, keyPath),
		},
	)
	for _, repo := range pcfg.Repos {
		endpoint := gitlabProjectDeployKeysEndpoint(repo)
		rep.Steps = append(rep.Steps, PluginStep{
			Name: "deploy_key_add:" + repo,
			Status: "planned",
			Command: []string{
				"glab", "api", "--hostname", pcfg.Host, "--method", "POST", endpoint,
				"--raw-field", "title=" + title,
				"--raw-field", "key=<seat-pubkey>",
				"--field", "can_push=" + canPush,
			},
			Detail: fmt.Sprintf("access=%s can_push=%s", pcfg.Access, canPush),
		})
		if pcfg.Clone {
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "git_clone:" + repo,
				Status:  "planned",
				Command: []string{"git", "clone", sshRepoURL(pcfg.Host, repo), repoCloneTarget(cfg.Home, pcfg.CloneDir, repo)},
			})
		}
	}
	return rep
}

func (p *GitLabPlugin) Provision(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !apply {
		rep := p.Plan(cfg)
		rep.Action = "provision"
		return rep, nil
	}
	rep := PluginReport{
		Plugin:  GitLabPluginName,
		Action:  "provision",
		Applied: true,
		OK:      true,
		Steps:   []PluginStep{},
	}
	if !p.Enabled(cfg) {
		return rep, nil
	}
	pcfg := *cfg.Plugins.GitLab

	keyPath, pubKey, err := ensureSeatSSHSetup(ctx, p.rt, cfg, GitLabPluginName, pcfg.Host, &rep.Steps)
	if err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	title := deployKeyTitle(cfg.User, GitLabPluginName)
	pubStr := strings.TrimSpace(string(pubKey))
	wantBody := pubKeyBody(pubKey)
	canPush := gitlabCanPush(pcfg.Access)

	state, err := LoadPluginState(cfg.Home, cfg.User, p.rt.ReadFile)
	if err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	entry := state.Plugins[GitLabPluginName]
	entry.KeyPath = keyPath

	for _, repo := range pcfg.Repos {
		endpoint := gitlabProjectDeployKeysEndpoint(repo)
		existingID, lerr := p.findDeployKeyID(ctx, pcfg.Host, endpoint, title, wantBody)
		if lerr != nil {
			rep.OK = false
			rep.Error = lerr.Error()
			rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_list:" + repo, Status: "error", Detail: lerr.Error()})
			return rep, lerr
		}
		keyID := existingID
		if keyID != "" {
			rep.Steps = append(rep.Steps, PluginStep{
				Name:   "deploy_key_add:" + repo,
				Status: "skipped",
				Detail: fmt.Sprintf("already registered (key_id=%s)", keyID),
			})
		} else {
			addArgs := []string{
				"api", "--hostname", pcfg.Host, "--method", "POST", endpoint,
				"--raw-field", "title=" + title,
				"--raw-field", "key=" + pubStr,
				"--field", "can_push=" + canPush,
			}
			spec, res := p.rt.RunAsOperator(ctx, "glab", addArgs...)
			displayCmd := []string{
				spec.Binary, "api", "--hostname", pcfg.Host, "--method", "POST", endpoint,
				"--raw-field", "title=" + title, "--raw-field", "key=<seat-pubkey>", "--field", "can_push=" + canPush,
			}
			if res.ExitCode != 0 {
				detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 300)
				rep.OK = false
				rep.Error = fmt.Sprintf("glab deploy_key POST %s failed: %s", repo, detail)
				rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_add:" + repo, Status: "error", Command: displayCmd, Detail: detail})
				return rep, fmt.Errorf("%s", rep.Error)
			}
			var created glDeployKeyItem
			if json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &created) == nil {
				keyID = stringifyID(created.ID)
			}
			if keyID == "" {
				keyID, _ = p.findDeployKeyID(ctx, pcfg.Host, endpoint, title, wantBody)
			}
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "deploy_key_add:" + repo,
				Status:  "applied",
				Command: displayCmd,
				Detail:  fmt.Sprintf("key_id=%s access=%s can_push=%s", keyID, pcfg.Access, canPush),
			})
		}
		entry.DeployKeys = upsertDeployKeyRecord(entry.DeployKeys, DeployKeyRecord{
			Host:   pcfg.Host,
			Repo:   repo,
			KeyID:  keyID,
			Access: pcfg.Access,
			Title:  title,
		})

		if pcfg.Clone {
			if cerr := cloneOrFetchRepoAsSeat(ctx, p.rt, cfg, pcfg.Host, repo, pcfg.CloneDir, &rep.Steps); cerr != nil {
				rep.OK = false
				rep.Error = cerr.Error()
				return rep, cerr
			}
		}
	}

	state.Plugins[GitLabPluginName] = entry
	if err := SavePluginState(cfg.Home, state); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	return rep, nil
}

func (p *GitLabPlugin) Verify(ctx context.Context, cfg seatprobe.SeatConfig) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitLabPluginName, Action: "verify", OK: true}, nil
	}
	return verifyGitHostAsSeat(ctx, p.rt, cfg, GitLabPluginName, *cfg.Plugins.GitLab)
}

func (p *GitLabPlugin) Revoke(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	rep := PluginReport{
		Plugin:  GitLabPluginName,
		Action:  "revoke",
		Applied: apply,
		OK:      true,
		Steps:   []PluginStep{},
	}

	state, _ := LoadPluginState(cfg.Home, cfg.User, p.rt.ReadFile)
	records := state.Plugins[GitLabPluginName].DeployKeys
	title := deployKeyTitle(cfg.User, GitLabPluginName)

	if len(records) == 0 && p.Enabled(cfg) {
		pcfg := *cfg.Plugins.GitLab
		for _, repo := range pcfg.Repos {
			keyID := "<lookup-by-title>"
			if apply {
				if found, err := p.findDeployKeyID(ctx, pcfg.Host, gitlabProjectDeployKeysEndpoint(repo), title, ""); err == nil && found != "" {
					keyID = found
				} else {
					rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_delete:" + repo, Status: "skipped", Detail: "no matching deploy key found"})
					continue
				}
			}
			records = append(records, DeployKeyRecord{Host: pcfg.Host, Repo: repo, KeyID: keyID, Title: title})
		}
	}

	if !apply {
		for _, rec := range records {
			endpoint := fmt.Sprintf("%s/%s", gitlabProjectDeployKeysEndpoint(rec.Repo), rec.KeyID)
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "deploy_key_delete:" + rec.Repo,
				Status:  "planned",
				Command: []string{"glab", "api", "--hostname", rec.Host, "--method", "DELETE", endpoint},
			})
		}
		return rep, nil
	}

	var remaining []DeployKeyRecord
	for _, rec := range records {
		if rec.KeyID == "" {
			rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_delete:" + rec.Repo, Status: "skipped", Detail: "empty key_id"})
			continue
		}
		endpoint := fmt.Sprintf("%s/%s", gitlabProjectDeployKeysEndpoint(rec.Repo), rec.KeyID)
		spec, res := p.rt.RunAsOperator(ctx, "glab", "api", "--hostname", rec.Host, "--method", "DELETE", endpoint)
		if res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			rep.OK = false
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("glab deploy_key DELETE %s (%s) failed: %s", rec.Repo, rec.KeyID, detail)
			}
			rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_delete:" + rec.Repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
			remaining = append(remaining, rec)
			continue
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_delete:" + rec.Repo, Status: "revoked", Command: append([]string{spec.Binary}, spec.Args...)})
	}

	if len(remaining) == 0 {
		delete(state.Plugins, GitLabPluginName)
	} else {
		e := state.Plugins[GitLabPluginName]
		e.DeployKeys = remaining
		state.Plugins[GitLabPluginName] = e
	}
	_ = SavePluginState(cfg.Home, state)
	if !rep.OK {
		return rep, fmt.Errorf("%s", rep.Error)
	}
	return rep, nil
}

type glDeployKeyItem struct {
	ID      any    `json:"id"`
	Title   string `json:"title"`
	Key     string `json:"key"`
	CanPush bool   `json:"can_push"`
}

func (p *GitLabPlugin) findDeployKeyID(ctx context.Context, host, endpoint, title, keyBody string) (string, error) {
	_, res := p.rt.RunAsOperator(ctx, "glab", "api", "--hostname", host, "--method", "GET", endpoint)
	if res.ExitCode != 0 {
		return "", fmt.Errorf("glab api GET %s (%s) failed (exit=%d): %s", endpoint, host, res.ExitCode, seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240))
	}
	trimmed := strings.TrimSpace(res.Stdout)
	if trimmed == "" || trimmed == "[]" {
		return "", nil
	}
	var items []glDeployKeyItem
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return "", fmt.Errorf("parsing glab deploy_keys list: %w", err)
	}
	for _, it := range items {
		if (title != "" && it.Title == title) || (keyBody != "" && pubKeyBody([]byte(it.Key)) == keyBody) {
			return stringifyID(it.ID), nil
		}
	}
	return "", nil
}
