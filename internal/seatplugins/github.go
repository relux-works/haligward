package seatplugins

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/relux-works/haligward/internal/seatprobe"
)

const GitHubPluginName = "github"

// GitHubPlugin provisions per-seat ED25519 SSH keys and scoped GitHub Deploy
// Keys via the operator's authenticated `gh` CLI (zero operator SSH keys copied).
type GitHubPlugin struct {
	rt Runtime
}

// NewGitHubPlugin creates a GitHub SeatPlugin backed by rt.
func NewGitHubPlugin(rt Runtime) *GitHubPlugin {
	return &GitHubPlugin{rt: rt.normalized()}
}

func (*GitHubPlugin) Name() string { return GitHubPluginName }

func (*GitHubPlugin) Enabled(cfg seatprobe.SeatConfig) bool {
	return cfg.Plugins != nil && cfg.Plugins.GitHub != nil && len(cfg.Plugins.GitHub.Repos) > 0
}

func ghRepoSpec(host, repo string) string {
	h := strings.TrimSpace(host)
	r := strings.TrimSpace(repo)
	if h == "" || strings.EqualFold(h, "github.com") {
		return r
	}
	return h + "/" + r
}

func (p *GitHubPlugin) Plan(cfg seatprobe.SeatConfig) PluginReport {
	cfg = cfg.WithDefaults()
	rep := PluginReport{
		Plugin: GitHubPluginName,
		Action: "plan",
		OK:     true,
		Steps:  []PluginStep{},
	}
	if !p.Enabled(cfg) {
		return rep
	}
	pcfg := *cfg.Plugins.GitHub
	keyPath := sshKeyPath(cfg.Home, GitHubPluginName)
	title := deployKeyTitle(cfg.User, GitHubPluginName)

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
		args := []string{"gh", "repo", "deploy-key", "add", keyPath + ".pub", "-R", ghRepoSpec(pcfg.Host, repo), "-t", title}
		if pcfg.Access == seatprobe.PluginAccessReadWrite {
			args = append(args, "--allow-write")
		}
		rep.Steps = append(rep.Steps, PluginStep{
			Name:    "deploy_key_add:" + repo,
			Status:  "planned",
			Command: args,
			Detail:  fmt.Sprintf("access=%s", pcfg.Access),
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

func (p *GitHubPlugin) Provision(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !apply {
		rep := p.Plan(cfg)
		rep.Action = "provision"
		return rep, nil
	}
	rep := PluginReport{
		Plugin:  GitHubPluginName,
		Action:  "provision",
		Applied: true,
		OK:      true,
		Steps:   []PluginStep{},
	}
	if !p.Enabled(cfg) {
		return rep, nil
	}
	pcfg := *cfg.Plugins.GitHub

	keyPath, pubKey, err := ensureSeatSSHSetup(ctx, p.rt, cfg, GitHubPluginName, pcfg.Host, &rep.Steps)
	if err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	title := deployKeyTitle(cfg.User, GitHubPluginName)
	wantBody := pubKeyBody(pubKey)

	state, err := LoadPluginState(cfg.Home, cfg.User, p.rt.ReadFile)
	if err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	entry := state.Plugins[GitHubPluginName]
	entry.KeyPath = keyPath

	for _, repo := range pcfg.Repos {
		repoSpec := ghRepoSpec(pcfg.Host, repo)
		existingID, lerr := p.findDeployKeyID(ctx, repoSpec, title, wantBody)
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
			tmpPub, cleanup, terr := p.rt.TempPubFile(pubKey)
			if terr != nil {
				rep.OK = false
				rep.Error = terr.Error()
				return rep, terr
			}
			addArgs := []string{"repo", "deploy-key", "add", tmpPub, "-R", repoSpec, "-t", title}
			if pcfg.Access == seatprobe.PluginAccessReadWrite {
				addArgs = append(addArgs, "--allow-write")
			}
			spec, res := p.rt.RunAsOperator(ctx, "gh", addArgs...)
			cleanup()
			if res.ExitCode != 0 {
				detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 300)
				rep.OK = false
				rep.Error = fmt.Sprintf("gh deploy-key add %s failed: %s", repo, detail)
				rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_add:" + repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
				return rep, fmt.Errorf("%s", rep.Error)
			}
			keyID, _ = p.findDeployKeyID(ctx, repoSpec, title, wantBody)
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "deploy_key_add:" + repo,
				Status:  "applied",
				Command: append([]string{spec.Binary}, spec.Args...),
				Detail:  fmt.Sprintf("key_id=%s access=%s", keyID, pcfg.Access),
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

	state.Plugins[GitHubPluginName] = entry
	if err := SavePluginState(cfg.Home, state); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	return rep, nil
}

func (p *GitHubPlugin) Verify(ctx context.Context, cfg seatprobe.SeatConfig) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitHubPluginName, Action: "verify", OK: true}, nil
	}
	return verifyGitHostAsSeat(ctx, p.rt, cfg, GitHubPluginName, *cfg.Plugins.GitHub)
}

func (p *GitHubPlugin) Revoke(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	rep := PluginReport{
		Plugin:  GitHubPluginName,
		Action:  "revoke",
		Applied: apply,
		OK:      true,
		Steps:   []PluginStep{},
	}

	state, _ := LoadPluginState(cfg.Home, cfg.User, p.rt.ReadFile)
	records := state.Plugins[GitHubPluginName].DeployKeys
	title := deployKeyTitle(cfg.User, GitHubPluginName)

	// If no persisted records exist yet, plan/lookup against configured repos.
	if len(records) == 0 && p.Enabled(cfg) {
		pcfg := *cfg.Plugins.GitHub
		for _, repo := range pcfg.Repos {
			keyID := "<lookup-by-title>"
			if apply {
				if found, err := p.findDeployKeyID(ctx, ghRepoSpec(pcfg.Host, repo), title, ""); err == nil && found != "" {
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
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "deploy_key_delete:" + rec.Repo,
				Status:  "planned",
				Command: []string{"gh", "repo", "deploy-key", "delete", rec.KeyID, "-R", ghRepoSpec(rec.Host, rec.Repo)},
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
		spec, res := p.rt.RunAsOperator(ctx, "gh", "repo", "deploy-key", "delete", rec.KeyID, "-R", ghRepoSpec(rec.Host, rec.Repo))
		if res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			rep.OK = false
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("gh deploy-key delete %s (%s) failed: %s", rec.Repo, rec.KeyID, detail)
			}
			rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_delete:" + rec.Repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
			remaining = append(remaining, rec)
			continue
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: "deploy_key_delete:" + rec.Repo, Status: "revoked", Command: append([]string{spec.Binary}, spec.Args...)})
	}

	if len(remaining) == 0 {
		delete(state.Plugins, GitHubPluginName)
	} else {
		e := state.Plugins[GitHubPluginName]
		e.DeployKeys = remaining
		state.Plugins[GitHubPluginName] = e
	}
	_ = SavePluginState(cfg.Home, state)
	if !rep.OK {
		return rep, fmt.Errorf("%s", rep.Error)
	}
	return rep, nil
}

type ghDeployKeyItem struct {
	ID       any    `json:"id"`
	Title    string `json:"title"`
	Key      string `json:"key"`
	ReadOnly bool   `json:"readOnly"`
}

func (p *GitHubPlugin) findDeployKeyID(ctx context.Context, repoSpec, title, keyBody string) (string, error) {
	_, res := p.rt.RunAsOperator(ctx, "gh", "repo", "deploy-key", "list", "-R", repoSpec, "--json", "id,title,key,readOnly")
	if res.ExitCode != 0 {
		return "", fmt.Errorf("gh repo deploy-key list -R %s failed (exit=%d): %s", repoSpec, res.ExitCode, seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240))
	}
	trimmed := strings.TrimSpace(res.Stdout)
	if trimmed == "" || trimmed == "[]" {
		return "", nil
	}
	var items []ghDeployKeyItem
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return "", fmt.Errorf("parsing gh deploy-key list: %w", err)
	}
	for _, it := range items {
		if (title != "" && it.Title == title) || (keyBody != "" && pubKeyBody([]byte(it.Key)) == keyBody) {
			return stringifyID(it.ID), nil
		}
	}
	return "", nil
}

func stringifyID(v any) string {
	switch id := v.(type) {
	case string:
		return strings.TrimSpace(id)
	case float64:
		return strconv.FormatInt(int64(id), 10)
	case int:
		return strconv.Itoa(id)
	case int64:
		return strconv.FormatInt(id, 10)
	default:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func upsertDeployKeyRecord(list []DeployKeyRecord, rec DeployKeyRecord) []DeployKeyRecord {
	for i := range list {
		if list[i].Host == rec.Host && list[i].Repo == rec.Repo {
			list[i] = rec
			return list
		}
	}
	return append(list, rec)
}
