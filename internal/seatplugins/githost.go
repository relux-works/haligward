package seatplugins

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/relux-works/haligward/internal/seatprobe"
)

func gitSSHEnv(seatHome string) []string {
	cfgPath := sshConfigPath(seatHome)
	return []string{fmt.Sprintf("GIT_SSH_COMMAND=ssh -F %s -o BatchMode=yes", cfgPath)}
}

func sshRepoURL(host, repo string) string {
	return fmt.Sprintf("git@%s:%s.git", strings.TrimSpace(host), strings.TrimSpace(repo))
}

func repoCloneTarget(seatHome, cloneDir, repo string) string {
	return filepath.Join(filepath.Clean(seatHome), filepath.FromSlash(cloneDir), filepath.FromSlash(repo))
}

// pubKeyBody returns "<key-type> <base64-blob>" without trailing comment for
// reliable matching against remote API key listings.
func pubKeyBody(raw []byte) string {
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	if len(fields) >= 2 {
		return fields[0] + " " + fields[1]
	}
	return strings.TrimSpace(string(raw))
}

// ensureSeatSSHSetup generates a dedicated per-seat ED25519 keypair (never
// copying operator SSH keys!) and writes an isolated host stanza into
// <seatHome>/.ssh/config with IdentitiesOnly yes.
func ensureSeatSSHSetup(ctx context.Context, rt Runtime, cfg seatprobe.SeatConfig, pluginName, host string, steps *[]PluginStep) (keyPath string, pubKey []byte, err error) {
	keyPath = sshKeyPath(cfg.Home, pluginName)
	pubPath := keyPath + ".pub"
	sshDir := filepath.Dir(keyPath)

	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		*steps = append(*steps, PluginStep{Name: "ensure_ssh_dir", Status: "error", Detail: err.Error()})
		return "", nil, err
	}
	if rt.GetEUID() == 0 {
		// Ensure the seat owns .ssh before running ssh-keygen as the seat user.
		chownSpec := seatprobe.ExecSpec{Binary: "chown", Args: []string{"-R", cfg.User + ":staff", sshDir}}
		cctx, cancel := context.WithTimeout(ctx, rt.Timeout)
		_ = rt.Runner.Run(cctx, chownSpec)
		cancel()
	}

	// Idempotent per-seat ED25519 key generation.
	_, privErr := os.Stat(keyPath)
	_, pubErr := os.Stat(pubPath)
	if privErr == nil && pubErr == nil {
		*steps = append(*steps, PluginStep{
			Name:   "ensure_ssh_keypair",
			Status: "skipped",
			Detail: fmt.Sprintf("existing seat keypair %s", keyPath),
		})
	} else {
		comment := deployKeyTitle(cfg.User, pluginName)
		spec, res, rerr := rt.RunAsSeat(ctx, cfg, nil, "ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment, "-f", keyPath)
		if rerr != nil || res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			if rerr != nil {
				detail = rerr.Error()
			}
			*steps = append(*steps, PluginStep{Name: "ensure_ssh_keypair", Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
			return "", nil, fmt.Errorf("seatplugins(%s): ssh-keygen failed: %s", pluginName, detail)
		}
		*steps = append(*steps, PluginStep{
			Name:    "ensure_ssh_keypair",
			Status:  "applied",
			Command: append([]string{spec.Binary}, spec.Args...),
			Detail:  keyPath,
		})
	}

	// Write isolated host stanza into <seatHome>/.ssh/config (IdentitiesOnly yes).
	cfgPath, cerr := UpsertSeatSSHConfig(cfg.Home, pluginName, host, keyPath)
	if cerr != nil {
		*steps = append(*steps, PluginStep{Name: "write_ssh_config", Status: "error", Detail: cerr.Error()})
		return "", nil, cerr
	}
	if rt.GetEUID() == 0 {
		chownSpec := seatprobe.ExecSpec{Binary: "chown", Args: []string{"-R", cfg.User + ":staff", sshDir}}
		cctx, cancel := context.WithTimeout(ctx, rt.Timeout)
		_ = rt.Runner.Run(cctx, chownSpec)
		cancel()
	}
	*steps = append(*steps, PluginStep{
		Name:   "write_ssh_config",
		Status: "applied",
		Detail: fmt.Sprintf("%s (Host %s, IdentitiesOnly yes)", cfgPath, host),
	})

	pubKey, err = rt.ReadFile(pubPath)
	if err != nil {
		*steps = append(*steps, PluginStep{Name: "read_public_key", Status: "error", Detail: err.Error()})
		return "", nil, fmt.Errorf("seatplugins(%s): reading public key %s: %w", pluginName, pubPath, err)
	}
	return keyPath, pubKey, nil
}

func cloneOrFetchRepoAsSeat(ctx context.Context, rt Runtime, cfg seatprobe.SeatConfig, host, repo, cloneDir string, steps *[]PluginStep) error {
	target := repoCloneTarget(cfg.Home, cloneDir, repo)
	remoteURL := sshRepoURL(host, repo)
	env := gitSSHEnv(cfg.Home)

	_, checkRes, _ := rt.RunAsSeat(ctx, cfg, env, "/bin/sh", "-c", `test -d "$1/.git"`, "_", target)
	if checkRes.ExitCode == 0 {
		spec, res, rerr := rt.RunAsSeat(ctx, cfg, env, "git", "-C", target, "fetch", "--prune", "origin")
		if rerr != nil || res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			if rerr != nil {
				detail = rerr.Error()
			}
			*steps = append(*steps, PluginStep{Name: "git_fetch:" + repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
			return fmt.Errorf("git fetch %s failed: %s", repo, detail)
		}
		*steps = append(*steps, PluginStep{Name: "git_fetch:" + repo, Status: "applied", Command: append([]string{spec.Binary}, spec.Args...), Detail: target})
		return nil
	}

	parent := filepath.Dir(target)
	_, mkRes, mkErr := rt.RunAsSeat(ctx, cfg, env, "mkdir", "-p", parent)
	if mkErr != nil || mkRes.ExitCode != 0 {
		detail := seatprobe.TruncateExcerpt(mkRes.Stderr+mkRes.Stdout, 200)
		if mkErr != nil {
			detail = mkErr.Error()
		}
		*steps = append(*steps, PluginStep{Name: "git_clone:" + repo, Status: "error", Detail: "mkdir failed: " + detail})
		return fmt.Errorf("mkdir %s failed: %s", parent, detail)
	}

	spec, res, rerr := rt.RunAsSeat(ctx, cfg, env, "git", "clone", remoteURL, target)
	if rerr != nil || res.ExitCode != 0 {
		detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
		if rerr != nil {
			detail = rerr.Error()
		}
		*steps = append(*steps, PluginStep{Name: "git_clone:" + repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
		return fmt.Errorf("git clone %s failed: %s", repo, detail)
	}
	*steps = append(*steps, PluginStep{Name: "git_clone:" + repo, Status: "applied", Command: append([]string{spec.Binary}, spec.Args...), Detail: target})
	return nil
}

func verifyGitHostAsSeat(ctx context.Context, rt Runtime, cfg seatprobe.SeatConfig, pluginName string, pcfg seatprobe.GitHostPluginConfig) (PluginReport, error) {
	rep := PluginReport{
		Plugin: pluginName,
		Action: "verify",
		OK:     true,
		Steps:  []PluginStep{},
	}
	failStep := func(name string, cmd []string, detail string) {
		rep.OK = false
		if rep.Error == "" {
			rep.Error = fmt.Sprintf("%s: %s", name, detail)
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: name, Status: "fail", Command: cmd, Detail: detail})
	}

	keyPath := sshKeyPath(cfg.Home, pluginName)
	env := gitSSHEnv(cfg.Home)

	// 1. Verify seat keypair exists & readable by seat user.
	_, keyRes, kerr := rt.RunAsSeat(ctx, cfg, env, "/bin/sh", "-c", `test -f "$1" && test -f "$1.pub"`, "_", keyPath)
	if kerr != nil || keyRes.ExitCode != 0 {
		detail := fmt.Sprintf("missing keypair %s(.pub)", keyPath)
		if kerr != nil {
			detail = kerr.Error()
		}
		failStep("ssh_keypair", nil, detail)
	} else {
		rep.Steps = append(rep.Steps, PluginStep{Name: "ssh_keypair", Status: "pass", Detail: keyPath})
	}

	// 2. Verify isolated ~/.ssh/config has IdentitiesOnly yes for host.
	cfgPath := sshConfigPath(cfg.Home)
	_, cfgRes, cerr := rt.RunAsSeat(ctx, cfg, env, "/bin/sh", "-c", `grep -q "IdentitiesOnly yes" "$1" && grep -q "$2" "$1"`, "_", cfgPath, keyPath)
	if cerr != nil || cfgRes.ExitCode != 0 {
		failStep("ssh_config", nil, fmt.Sprintf("%s missing IdentitiesOnly/IdentityFile for %s", cfgPath, pcfg.Host))
	} else {
		rep.Steps = append(rep.Steps, PluginStep{Name: "ssh_config", Status: "pass", Detail: fmt.Sprintf("%s configured for %s", cfgPath, pcfg.Host)})
	}

	// 3. Verify SSH auth via `git ls-remote` AS seat user for every configured repo.
	for _, repo := range pcfg.Repos {
		remoteURL := sshRepoURL(pcfg.Host, repo)
		spec, res, rerr := rt.RunAsSeat(ctx, cfg, env, "git", "ls-remote", remoteURL, "HEAD")
		cmd := append([]string{spec.Binary}, spec.Args...)
		if rerr != nil || res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			if rerr != nil {
				detail = rerr.Error()
			}
			failStep("git_ls_remote:"+repo, cmd, fmt.Sprintf("exit=%d %s", res.ExitCode, detail))
		} else {
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "git_ls_remote:" + repo,
				Status:  "pass",
				Command: cmd,
				Detail:  seatprobe.TruncateExcerpt(res.Stdout, 120),
			})
		}

		if pcfg.Clone {
			target := repoCloneTarget(cfg.Home, pcfg.CloneDir, repo)
			fspec, fres, ferr := rt.RunAsSeat(ctx, cfg, env, "git", "-C", target, "ls-remote", "--exit-code", "origin", "HEAD")
			fcmd := append([]string{fspec.Binary}, fspec.Args...)
			if ferr != nil || fres.ExitCode != 0 {
				detail := seatprobe.TruncateExcerpt(fres.Stderr+fres.Stdout, 240)
				if ferr != nil {
					detail = ferr.Error()
				}
				failStep("git_clone_check:"+repo, fcmd, fmt.Sprintf("exit=%d %s", fres.ExitCode, detail))
			} else {
				rep.Steps = append(rep.Steps, PluginStep{
					Name:    "git_clone_check:" + repo,
					Status:  "pass",
					Command: fcmd,
					Detail:  target,
				})
			}
		}
	}

	if !rep.OK {
		return rep, fmt.Errorf("seatplugins(%s): %s", pluginName, rep.Error)
	}
	return rep, nil
}
