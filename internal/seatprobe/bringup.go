package seatprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/haligward/internal/seatfirewall"
	"golang.org/x/sys/unix"
)

type seatEngine struct {
	manifestAccess
	runner  Runner
	timeout time.Duration
	groups  func(string) ([]uint32, error)
}

func newSeatEngine(safety *SafetyContext, euid int, r Runner, timeout time.Duration, groups func(string) ([]uint32, error)) seatEngine {
	if r == nil {
		r = OSRunner{}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if groups == nil {
		groups = seatGroups
	}
	return seatEngine{newManifestAccess(euid, safety), r, timeout, groups}
}

func seatGroups(name string) ([]uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, id := range ids {
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

func (e seatEngine) credential(m registeredManifest, needGroups bool) (*ExecCredential, error) {
	acct, err := ValidateSafety(m.cfg.User, m.cfg.Home, e.safety)
	if err != nil {
		return nil, err
	}
	if !acct.Exists {
		return nil, seatUserNotFoundError(m.cfg.User, m.path)
	}
	invalidID := acct.UID < MinSeatUID || acct.GID <= 0 || acct.GID == 80 || uint64(acct.UID) >= 1<<32-1 || uint64(acct.GID) >= 1<<32-1
	privileged := acct.UID == e.operator || acct.UID == e.euid || acct.UID == e.sudo || acct.UID == int(m.owner)
	if invalidID || privileged {
		return nil, fmt.Errorf("unsafe seat identity uid=%d gid=%d (must be distinct from operator, sudo and manifest owner)", acct.UID, acct.GID)
	}
	cred := &ExecCredential{UID: uint32(acct.UID), GID: uint32(acct.GID)}
	if !needGroups {
		return cred, nil
	}
	groups, err := e.groups(m.cfg.User)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g == 0 || g == 80 {
			return nil, fmt.Errorf("refusing privileged supplementary gid %d", g)
		}
	}
	cred.Groups = groups
	return cred, nil
}

func checkZeroSymlinks(ctx context.Context, root string) error {
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink refused: %s", path)
		}
		return nil
	})
}

// checkSeatSymlinks verifies zero symlinks along all control, metadata, and
// workspace paths under seat home without unbounded walks over vendored build
// trees (e.g. node_modules or target).
func checkSeatSymlinks(ctx context.Context, cfg SeatConfig) error {
	rt := cfg.Runtime
	if info, err := os.Lstat(cfg.Home); err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symlink refused: %s", cfg.Home)
	}
	entries, err := os.ReadDir(cfg.Home)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink refused: %s", filepath.Join(cfg.Home, entry.Name()))
		}
	}
	for _, sub := range []string{".haligward", ".ssh"} {
		p := filepath.Join(cfg.Home, sub)
		if info, err := os.Lstat(p); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink refused: %s", p)
			}
			if info.IsDir() {
				if err := checkZeroSymlinks(ctx, p); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, target := range []string{rt.Workspace, rt.SanctuaryHome, sessionDir(*rt), rt.PlanFile, MarkerPath(cfg.Home)} {
		if target == "" || !isUnderDir(target, cfg.Home) {
			continue
		}
		rel, err := filepath.Rel(cfg.Home, target)
		if err != nil || rel == "." {
			continue
		}
		cur := cfg.Home
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			info, err := os.Lstat(cur)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink refused: %s", cur)
			}
		}
	}
	return nil
}

func checkNode(path string, kind os.FileMode, uid uint32, forbidden os.FileMode, executable bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	mode := info.Mode()
	owner := effectiveOwnerUID(path, *info.Sys().(*syscall.Stat_t))
	unsafeExecutable := executable && (mode.Perm()&0111 == 0 || mode&(os.ModeSetuid|os.ModeSetgid) != 0)
	if mode.Type() != kind || owner != uid || mode.Perm()&forbidden != 0 || unsafeExecutable {
		return fmt.Errorf("unsafe type, owner or mode for %s", path)
	}
	return nil
}

func (e seatEngine) checkBinaries(ctx context.Context, rt SeatRuntimeConfig) error {
	d, err := openDirChain(rt.SharedBinDir, false, 0, e.trusts)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := checkNode(rt.SharedBinDir, os.ModeDir, 0, 0022, false); err != nil {
		return err
	}
	if err := checkZeroSymlinks(ctx, rt.SharedBinDir); err != nil {
		return err
	}
	for _, bin := range []string{"haligward-sanctuary", "haligward"} {
		if err := checkNode(filepath.Join(rt.SharedBinDir, bin), 0, 0, 0022, true); err != nil {
			return err
		}
	}
	return nil
}

func sessionDir(rt SeatRuntimeConfig) string {
	return filepath.Join(rt.SanctuaryHome, "sessions", rt.Execution)
}

func checkSeatFiles(ctx context.Context, cfg SeatConfig, uid uint32) error {
	rt := cfg.Runtime
	if err := checkNode(cfg.Home, os.ModeDir, uid, 0077, false); err != nil {
		return err
	}
	if _, err := VerifySeatMarker(cfg.User, cfg.Home); err != nil {
		return err
	}
	if err := checkSeatSymlinks(ctx, cfg); err != nil {
		return err
	}
	if !isUnderDir(rt.Workspace, cfg.Home) || rt.Workspace == cfg.Home {
		return errors.New("workspace must be inside seat home")
	}
	if err := checkNode(rt.Workspace, os.ModeDir, uid, 0022, false); err != nil {
		return err
	}
	if rt.Adapter == "json-fixture" {
		if !isUnderDir(rt.PlanFile, sessionDir(*rt)) {
			return errors.New("fixture plan must be inside execution session")
		}
		return checkNode(rt.PlanFile, 0, uid, 0077, false)
	}
	return nil
}

func (e seatEngine) proxy(ctx context.Context, seat string, rt SeatRuntimeConfig, uid uint32, client *http.Client) ProxyCheckResult {
	r := ProxyCheckResult{ReadyFile: rt.ProxyReadyFile}
	raw, err := proxyMetadata(rt.ProxyReadyFile, e.manifestAccess, int(uid))
	if err == nil {
		r.ListenAddr, r.Port, err = readyAddress(raw, seat)
	}
	if err == nil && rt.ProxyPort != 0 && r.Port != rt.ProxyPort {
		err = fmt.Errorf("proxy port %d differs from manifest port %d", r.Port, rt.ProxyPort)
	}
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	c := http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if client != nil && client.Transport != nil {
		if t, ok := client.Transport.(*http.Transport); ok {
			tr := t.Clone()
			tr.Proxy = nil
			tr.DisableKeepAlives = true
			c.Transport = tr
		} else {
			c.Transport = client.Transport
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.ListenAddr+"/healthz", nil)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	resp, err := c.Do(req)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	r.Healthy = err == nil && len(body) <= 4096 && resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok"
	if !r.Healthy {
		r.Detail = fmt.Sprintf("invalid /healthz response (HTTP %d)", resp.StatusCode)
	}
	return r
}

func sanctuarySpec(cfg SeatConfig, cred *ExecCredential, args ...string) ExecSpec {
	rt := cfg.Runtime
	if cred == nil {
		// Non-root operator read-only status must keep the operator environment
		// instead of pointing HOME into the seat's private 0700 home.
		return ExecSpec{
			Binary: filepath.Join(rt.SharedBinDir, "haligward-sanctuary"),
			Args:   args,
			Dir:    neutralSeatExecDir,
		}
	}
	tmpDir := "/tmp"
	if seatTmp := filepath.Join(cfg.Home, ".tmp"); checkNode(seatTmp, os.ModeDir, cred.UID, 0077, false) == nil {
		tmpDir = seatTmp
	}
	return ExecSpec{
		Binary: filepath.Join(rt.SharedBinDir, "haligward-sanctuary"),
		Args:   args, Credential: cred, Dir: rt.Workspace,
		Env: []string{
			"HOME=" + cfg.Home, "USER=" + cfg.User, "LOGNAME=" + cfg.User,
			"PATH=" + rt.SharedBinDir + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
			"TMPDIR=" + tmpDir, "AXILOOM_HOME=" + rt.AxiloomHome, "AXILOOM_HOST=" + rt.AxiloomHost,
		},
	}
}

func startSpec(cfg SeatConfig, cred *ExecCredential) ExecSpec {
	rt := cfg.Runtime
	args := []string{
		"start", "--detach", "--home", rt.SanctuaryHome, "--execution", rt.Execution,
		"--workspace", rt.Workspace, "--haligward-bin", filepath.Join(rt.SharedBinDir, "haligward"),
		"--socket", rt.Socket, "--socket-group", rt.SocketGroup, "--socket-mode", rt.SocketMode,
		"--adapter", rt.Adapter,
	}
	if rt.Adapter == "json-fixture" {
		args = append(args, "--plan", rt.PlanFile)
	}
	args = append(args, "--mode", rt.Mode, "--resume-stopped=true")
	for _, opt := range [][2]string{{"--vendor", rt.Vendor}, {"--model", rt.Model}, {"--reasoning", rt.Reasoning}, {"--supervisor", rt.Supervisor}} {
		if opt[1] != "" {
			args = append(args, opt[0], opt[1])
		}
	}
	return sanctuarySpec(cfg, cred, args...)
}

func (e seatEngine) run(ctx context.Context, spec ExecSpec) (ExecResult, error) {
	c, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	if err := c.Err(); err != nil {
		return ExecResult{}, err
	}
	r := e.runner.Run(c, spec)
	if c.Err() != nil {
		return r, c.Err()
	}
	if r.TimedOut {
		return r, context.DeadlineExceeded
	}
	if r.ExitCode != 0 || r.Err != nil {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" && r.Err != nil {
			msg = r.Err.Error()
		}
		return r, fmt.Errorf("%s %s exited %d: %s", filepath.Base(spec.Binary), spec.Args[0], r.ExitCode, TruncateExcerpt(msg, 300))
	}
	return r, nil
}

func (e seatEngine) step(ctx context.Context, steps *[]LifecycleStep, name string, spec ExecSpec, dry bool) (ExecResult, error) {
	s := LifecycleStep{Name: name, Command: append([]string{spec.Binary}, spec.Args...), Status: "planned", Detail: spec.Dir}
	var r ExecResult
	var err error
	if !dry {
		r, err = e.run(ctx, spec)
		s.Status = "applied"
		if err != nil {
			s.Status = "failed"
			s.Detail = err.Error()
		}
	}
	*steps = append(*steps, s)
	return r, err
}

func pfSpec(args ...string) ExecSpec { return ExecSpec{Binary: "/sbin/pfctl", Args: args} }

var pfEnabledRe = regexp.MustCompile(`(?m)^Status:\s*Enabled\b`)

func pfTokenPresent(output, token string) bool {
	if token == "" {
		return false
	}
	for i := 0; i < len(output); {
		idx := strings.Index(output[i:], token)
		if idx < 0 {
			return false
		}
		start := i + idx
		end := start + len(token)
		leftOK := start == 0 || output[start-1] < '0' || output[start-1] > '9'
		rightOK := end == len(output) || output[end] < '0' || output[end] > '9'
		if leftOK && rightOK {
			return true
		}
		i = start + 1
	}
	return false
}

func (e seatEngine) pfEnabled(ctx context.Context) (bool, error) {
	r, err := e.run(ctx, pfSpec("-s", "info"))
	if err != nil {
		return false, err
	}
	return pfEnabledRe.MatchString(r.Stdout + "\n" + r.Stderr), nil
}

func (e seatEngine) pfTokenLive(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	r, err := e.run(ctx, pfSpec("-s", "References"))
	if err != nil {
		return false, err
	}
	return pfTokenPresent(r.Stdout+"\n"+r.Stderr, token), nil
}

func (e seatEngine) inspectPF(ctx context.Context, pf *PFCheckResult, uid uint32, expectedPort uint16) error {
	enabled, err := e.pfEnabled(ctx)
	if err != nil {
		pf.Status = "failed"
		pf.Detail = err.Error()
		return err
	}
	if !enabled {
		pf.Status = "disabled"
		pf.Detail = "PF is disabled in kernel (pfctl -s info)"
		return errors.New(pf.Detail)
	}
	mainRules, err := e.run(ctx, pfSpec("-sr"))
	if err != nil {
		pf.Status = "failed"
		pf.Detail = err.Error()
		return err
	}
	if !strings.Contains(mainRules.Stdout, `anchor "com.apple/*"`) {
		pf.Status = "failed"
		pf.Detail = `main PF ruleset does not evaluate anchor "com.apple/*"`
		return errors.New(pf.Detail)
	}
	r, err := e.run(ctx, pfSpec("-a", pf.Anchor, "-sr"))
	if err == nil && strings.TrimSpace(r.Stdout) == "" {
		pf.Status = "empty"
		pf.Detail = "no rules loaded"
		return errors.New(pf.Detail)
	}
	if err == nil {
		fw := seatfirewall.NewMacOSPFBackend()
		if expectedPort > 0 {
			err = fw.ValidateLoadedRules(uid, expectedPort, r.Stdout)
		} else {
			err = fw.ValidateRules(uid, r.Stdout)
		}
	}
	if err != nil {
		pf.Status = "failed"
		pf.Detail = err.Error()
		return err
	}
	pf.Status = "loaded"
	pf.RuleCount = 0
	for _, line := range strings.Split(r.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			pf.RuleCount++
		}
	}
	return nil
}

func socketState(rt SeatRuntimeConfig, expectedUID uint32) (SanctuaryCheckResult, error) {
	r := SanctuaryCheckResult{Execution: rt.Execution, Socket: rt.Socket}
	info, err := os.Lstat(rt.Socket)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if info.Mode().Type() != os.ModeSocket {
		return r, fmt.Errorf("expected Unix socket at %s", rt.Socket)
	}
	if expectedUID > 0 {
		owner := effectiveOwnerUID(rt.Socket, *info.Sys().(*syscall.Stat_t))
		if owner != expectedUID {
			return r, fmt.Errorf("host socket %s owned by uid %d (want %d)", rt.Socket, owner, expectedUID)
		}
	}
	r.SocketExists = true
	return r, nil
}

var errStatusExit = errors.New("Sanctuary status returned a nonzero exit code")

func (e seatEngine) probe(ctx context.Context, cfg SeatConfig, cred *ExecCredential, seatUID uint32) (SanctuaryCheckResult, error) {
	rt := cfg.Runtime
	r, err := socketState(*rt, seatUID)
	if err != nil {
		r.Detail = err.Error()
		return r, err
	}
	spec := sanctuarySpec(cfg, cred, "status", "--socket", rt.Socket)
	raw, err := e.run(ctx, spec)
	if err != nil {
		if raw.ExitCode > 0 && !raw.TimedOut && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", errStatusExit, err)
		}
		r.Detail = err.Error()
		return r, err
	}
	var data struct {
		Code          string `json:"code"`
		HostPID       int    `json:"host_pid"`
		RunnerPID     int    `json:"runner_pid"`
		InputState    string `json:"input_state"`
		StopRequested bool   `json:"stop_requested"`
		State         *struct {
			HostPID       int    `json:"host_pid"`
			RunnerPID     int    `json:"runner_pid"`
			InputState    string `json:"input_state"`
			StopRequested bool   `json:"stop_requested"`
		} `json:"state"`
	}
	if strings.TrimSpace(raw.Stdout) != "" {
		if err = json.Unmarshal([]byte(raw.Stdout), &data); err != nil {
			r.Detail = err.Error()
			return r, err
		}
		if data.Code != "" && data.Code != "ok" {
			err = fmt.Errorf("Sanctuary status returned code %q", data.Code)
			r.Detail = err.Error()
			return r, err
		}
	}
	r.HostPID, r.RunnerPID, r.InputState, r.StopRequested = data.HostPID, data.RunnerPID, data.InputState, data.StopRequested
	if data.State != nil {
		if data.State.HostPID > 0 {
			r.HostPID = data.State.HostPID
		}
		if data.State.RunnerPID > 0 {
			r.RunnerPID = data.State.RunnerPID
		}
		if data.State.InputState != "" {
			r.InputState = data.State.InputState
		}
		if data.State.StopRequested {
			r.StopRequested = true
		}
	}
	r.Alive = !r.StopRequested
	if r.StopRequested {
		r.Detail = "stop_requested"
	}
	return r, nil
}

// A failed status RPC can also mean permission denied, timeout, or an
// incompatible server. Only an absent/refusing Unix endpoint permits cleanup.
func socketInactive(ctx context.Context, path string) error {
	c, err := (&net.Dialer{Timeout: 150 * time.Millisecond}).DialContext(ctx, "unix", path)
	if err == nil {
		c.Close()
		return fmt.Errorf("socket %s still accepts connections", path)
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func socketParent(rt SeatRuntimeConfig, uid uint32) (*os.File, error) {
	parentPath := filepath.Dir(rt.Socket)
	dir, err := openPathDir(parentPath, false, 0)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat()
	if err == nil {
		owner := effectiveOwnerUID(parentPath, *info.Sys().(*syscall.Stat_t))
		mode := info.Mode().Perm()
		if (owner != 0 && owner != uid) || (mode != 0700 && mode != 0770) {
			err = fmt.Errorf("unsafe socket directory %s", dir.Name())
		}
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func cleanupStale(rt SeatRuntimeConfig, uid uint32) error {
	socketDir, err := socketParent(rt, uid)
	if err != nil {
		return err
	}
	defer socketDir.Close()
	session, err := openPathDir(sessionDir(rt), false, 0)
	if err != nil {
		return err
	}
	defer session.Close()
	// Check host.lock with non-blocking flock BEFORE unlinking anything so we
	// never defeat a live starting/running Sanctuary instance's flock.
	var lockFile *os.File
	lockFd, lockErr := unix.Openat(int(session.Fd()), "host.lock", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if lockErr == nil {
		lockFile = os.NewFile(uintptr(lockFd), "host.lock")
		defer lockFile.Close()
		var lst syscall.Stat_t
		if err := syscall.Fstat(lockFd, &lst); err != nil {
			return err
		}
		if lst.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("unsafe stale file host.lock")
		}
		if err := unix.Flock(lockFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return errors.New("Sanctuary host.lock is actively held; refusing stale cleanup")
			}
			return err
		}
	} else if !errors.Is(lockErr, os.ErrNotExist) {
		return lockErr
	}
	files := []struct {
		d    *os.File
		name string
		kind uint32
	}{
		{socketDir, filepath.Base(rt.Socket), unix.S_IFSOCK}, {session, "host.lock", unix.S_IFREG}, {session, "runner.sock", unix.S_IFSOCK},
	}
	// Validate every entry before unlinking any. unlinkat never follows a
	// replaced leaf, and pinned parents prevent redirection through a symlink.
	var present []int
	for i, item := range files {
		var st unix.Stat_t
		err := unix.Fstatat(int(item.d.Fd()), item.name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if uint32(st.Mode)&unix.S_IFMT != item.kind {
			return fmt.Errorf("unsafe stale file %s", item.name)
		}
		present = append(present, i)
	}
	for _, i := range present {
		item := files[i]
		if err := unix.Unlinkat(int(item.d.Fd()), item.name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Hold the root-owned token directory lock across the complete transition so
// overlapping up/down commands cannot acquire two references or flush a start.
func lockPF(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, err := openDirChain(path, true, 0700, func(uid uint32) bool { return uid == 0 })
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err == nil && (effectiveOwnerUID(path, *info.Sys().(*syscall.Stat_t)) != 0 || info.Mode().Perm() != 0700) {
		err = fmt.Errorf("unsafe PF token directory %s", path)
	}
	for err == nil {
		err = unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			break
		}
		select {
		case <-ctx.Done():
			d.Close()
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
			err = nil
		}
	}
	d.Close()
	return nil, err
}

var tokenDigits = regexp.MustCompile(`^[0-9]+$`)
var tokenLine = regexp.MustCompile(`(?m)^[ \t]*Token[ \t]*:[ \t]*([0-9]+)[ \t\r]*$`)

func readPFToken(dir *os.File, name string) (string, error) {
	fullPath := filepath.Join(dir.Name(), name)
	raw, _, err := readMetadata(dir, name, func(st syscall.Stat_t) error {
		if effectiveOwnerUID(fullPath, st) != 0 || st.Mode&07777 != 0600 || st.Nlink != 1 {
			return fmt.Errorf("unsafe PF token %s", name)
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	token := strings.TrimSuffix(string(raw), "\n")
	if !tokenDigits.MatchString(token) {
		return "", fmt.Errorf("invalid PF token %s", name)
	}
	return token, nil
}

func (e seatEngine) applyPF(ctx context.Context, plan seatfirewall.Plan, d *os.File, r *SeatUpResult) error {
	name := r.Seat + ".token"
	var existing string
	var err error
	if !r.DryRun {
		existing, err = readPFToken(d, name)
		if err != nil {
			return err
		}
		// Verify any persisted token is actually live in the kernel (tokens do
		// not survive reboot or an external pfctl -d).
		if existing != "" {
			enabled, eErr := e.pfEnabled(ctx)
			live, lErr := e.pfTokenLive(ctx, existing)
			if eErr != nil {
				return eErr
			}
			if lErr != nil {
				return lErr
			}
			if !enabled || !live {
				if err := unix.Unlinkat(int(d.Fd()), name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				_ = d.Sync()
				existing = ""
			}
		}
	}
	for _, op := range []struct {
		name string
		spec ExecSpec
	}{
		{"pf_validate", pfSpec("-n", "-a", plan.Anchor, "-f", "-")}, {"pf_load", pfSpec("-a", plan.Anchor, "-f", "-")},
	} {
		op.spec.Stdin = plan.Rules
		if _, err = e.step(ctx, &r.Steps, op.name, op.spec, r.DryRun); err != nil {
			return err
		}
	}
	if existing != "" {
		r.Steps = append(r.Steps, LifecycleStep{Name: "pf_enable", Status: "skipped", Detail: "reference already held"})
		return nil
	}
	out, err := e.step(ctx, &r.Steps, "pf_enable", pfSpec("-E"), r.DryRun)
	if err != nil || r.DryRun {
		return err
	}
	match := tokenLine.FindAllStringSubmatch(out.Stdout+"\n"+out.Stderr, -1)
	if len(match) != 1 {
		return errors.New("pfctl -E did not return one numeric enable token")
	}
	token := match[0][1]
	if err = publishPrivate(d, name, []byte(token+"\n"), 0, false); err != nil {
		// A directory sync error can follow successful publication.
		if saved, _ := readPFToken(d, name); saved == token {
			return err
		}
		_, releaseErr := e.run(context.WithoutCancel(ctx), pfSpec("-X", token))
		return errors.Join(err, releaseErr)
	}
	return nil
}

func (e seatEngine) up(ctx context.Context, m registeredManifest, o SeatUpOptions, r *SeatUpResult) error {
	cfg, rt := m.cfg, *m.cfg.Runtime
	cred, err := e.credential(m, true)
	if err != nil {
		return err
	}
	r.UID = int(cred.UID)
	if err = e.checkBinaries(ctx, rt); err != nil {
		return err
	}
	if err = checkSeatFiles(ctx, cfg, cred.UID); err != nil {
		if !o.DryRun || e.euid == 0 || !errors.Is(err, os.ErrPermission) {
			return err
		}
		r.Steps = append(r.Steps, LifecycleStep{Name: "seat_files", Status: "skipped", Detail: "private seat files require root to verify"})
	}
	r.Proxy = e.proxy(ctx, cfg.Seat, rt, cred.UID, o.HTTPClient)
	if !r.Proxy.Healthy {
		return errors.New(r.Proxy.Detail)
	}
	fw := seatfirewall.NewMacOSPFBackend()
	plan, err := fw.Plan(seatfirewall.Policy{SeatName: cfg.Seat, SeatUID: cred.UID, OperatorUID: uint32(e.operator), SudoUID: uint32(max(0, e.sudo)), ProxyPort: r.Proxy.Port})
	if err != nil {
		return err
	}
	if strings.Count(plan.Anchor, "/") != 1 || !strings.HasPrefix(plan.Anchor, seatfirewall.MacOSAnchorPrefix+"-") {
		return fmt.Errorf("unsafe PF anchor %s", plan.Anchor)
	}
	if err = fw.ValidateLoadedRules(cred.UID, r.Proxy.Port, plan.Rules); err != nil {
		return err
	}
	tokenDir := fallback(o.PFTokenDir, DefaultPFTokenDir)
	r.PF = PFCheckResult{Anchor: plan.Anchor, TokenFile: filepath.Join(tokenDir, cfg.Seat+".token"), Status: "planned"}
	var d *os.File
	if !o.DryRun {
		d, err = lockPF(ctx, tokenDir)
		if err != nil {
			return err
		}
		defer d.Close()
	}
	if err = e.applyPF(ctx, plan, d, r); err != nil {
		r.PF.Status = "failed"
		r.PF.Detail = err.Error()
		return err
	}
	if !o.DryRun {
		r.PF.Status = "loaded"
	}
	r.Sanctuary = SanctuaryCheckResult{Socket: rt.Socket, Execution: rt.Execution}
	start := startSpec(cfg, cred)
	if o.DryRun {
		_, err = e.step(ctx, &r.Steps, "sanctuary_start", start, true)
		return err
	}
	r.Sanctuary, err = e.probe(ctx, cfg, cred, cred.UID)
	if err == nil && r.Sanctuary.Alive {
		r.Steps = append(r.Steps, LifecycleStep{Name: "sanctuary_start", Status: "skipped", Detail: "already running"})
	} else {
		if err == nil && r.Sanctuary.StopRequested {
			return errors.New("Sanctuary process is still listening with stop_requested=true; run down before up")
		}
		if !errors.Is(err, errStatusExit) {
			return err
		}
		if err = socketInactive(ctx, rt.Socket); err != nil {
			return err
		}
		if err = cleanupStale(rt, cred.UID); err != nil {
			return err
		}
		res, err := e.step(ctx, &r.Steps, "sanctuary_start", start, false)
		if err != nil {
			return err
		}
		var launched struct {
			HostPID int `json:"host_pid"`
		}
		_ = json.Unmarshal([]byte(res.Stdout), &launched)
		// Wait briefly for detached Sanctuary to bind host.sock and answer status.
		waitLimit := min(e.timeout, 3*time.Second)
		waitCtx, cancel := context.WithTimeout(ctx, waitLimit)
		defer cancel()
		for {
			probed, pErr := e.probe(waitCtx, cfg, cred, cred.UID)
			if pErr == nil && probed.SocketExists && probed.Alive {
				if probed.HostPID == 0 && launched.HostPID > 0 {
					probed.HostPID = launched.HostPID
				}
				probed.Detail = "started"
				r.Sanctuary = probed
				break
			}
			select {
			case <-waitCtx.Done():
				r.Sanctuary = probed
				if pErr != nil {
					return fmt.Errorf("Sanctuary did not become ready on %s: %w", rt.Socket, pErr)
				}
				return fmt.Errorf("Sanctuary did not become ready on %s", rt.Socket)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	if o.Verify {
		v := &VerifyCheckResult{}
		r.Verify = v
		prevHostPID := r.Sanctuary.HostPID
		r.Sanctuary, err = e.probe(ctx, cfg, cred, cred.UID)
		if r.Sanctuary.HostPID == 0 && prevHostPID > 0 {
			r.Sanctuary.HostPID = prevHostPID
		}
		v.HostSockAlive = err == nil && r.Sanctuary.SocketExists && r.Sanctuary.Alive
		if err == nil && !v.HostSockAlive {
			err = errors.New("Sanctuary host socket is missing")
		}
		pfErr := e.inspectPF(ctx, &r.PF, cred.UID, r.Proxy.Port)
		v.PFAnchorLoaded = pfErr == nil
		homeErr, binErr := checkSeatSymlinks(ctx, cfg), checkZeroSymlinks(ctx, rt.SharedBinDir)
		v.ZeroSymlinksHome, v.ZeroSymlinksShared = homeErr == nil, binErr == nil
		if err = errors.Join(err, pfErr, homeErr, binErr); err != nil {
			v.Detail = err.Error()
			return err
		}
		v.Passed = true
	}
	return nil
}

// SeatUp brings up the selected seats in registry order and records per-seat failures.
func SeatUp(ctx context.Context, opts SeatUpOptions) (SeatUpBatchResult, error) {
	b := SeatUpBatchResult{DryRun: opts.DryRun}
	euid := effectiveUID(opts.GetEUID)
	err := validateTarget(opts.Seat, opts.All, opts.ConfigPath)
	if err == nil && !opts.DryRun && euid != 0 {
		err = errors.New("seatprobe: up requires root (run via sudo haligward-seat up ...)")
	}
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	e := newSeatEngine(opts.Safety, euid, opts.Runner, opts.Timeout, opts.LookupGroups)
	manifests, err := resolveTargetManifests(opts.Seat, opts.All, opts.ConfigPath, opts.RegistryDir, opts.SharedBinDir, e.manifestAccess)
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	b.OK = true
	progress := newProgressLogger(opts.Progress, "up")
	for _, m := range manifests {
		r := SeatUpResult{Seat: m.cfg.Seat, User: m.cfg.User, Home: m.cfg.Home, ManifestPath: m.path, DryRun: opts.DryRun}
		progress.printf("%s", r.Seat)
		err = e.up(ctx, m, opts, &r)
		r.OK = err == nil
		if err != nil {
			r.Error = err.Error()
			b.OK = false
		}
		b.Seats = append(b.Seats, r)
	}
	return b, nil
}

func (e seatEngine) stop(ctx context.Context, cfg SeatConfig, cred *ExecCredential, r *SeatDownResult) error {
	rt := *cfg.Runtime
	r.Sanctuary = SanctuaryCheckResult{Socket: rt.Socket, Execution: rt.Execution}
	spec := sanctuarySpec(cfg, cred, "stop", "--socket", rt.Socket)
	if r.DryRun {
		_, err := e.step(ctx, &r.Steps, "sanctuary_stop", spec, true)
		return err
	}
	var err error
	r.Sanctuary, err = socketState(rt, cred.UID)
	if err != nil {
		return err
	}
	if !r.Sanctuary.SocketExists {
		r.Steps = append(r.Steps, LifecycleStep{Name: "sanctuary_stop", Status: "skipped", Detail: "socket absent"})
		return nil
	}
	if err = e.checkBinaries(ctx, rt); err != nil {
		return err
	}
	if _, err = VerifySeatMarker(cfg.User, cfg.Home); err != nil {
		return err
	}
	parent, err := socketParent(rt, cred.UID)
	if err != nil {
		return err
	}
	parent.Close()
	result, err := e.step(ctx, &r.Steps, "sanctuary_stop", spec, false)
	if err != nil {
		msg := strings.ToLower(result.Stderr + " " + result.Stdout)
		if result.TimedOut || result.ExitCode <= 0 || ctx.Err() != nil {
			return err
		}
		if !strings.Contains(msg, "not running") && !strings.Contains(msg, "connection refused") && !strings.Contains(msg, "no such file") {
			return err
		}
		r.Steps[len(r.Steps)-1].Status = "skipped"
		r.Steps[len(r.Steps)-1].Detail = "not running"
	}
	stopWait := min(e.timeout, 10*time.Second)
	wait, cancel := context.WithTimeout(ctx, stopWait)
	defer cancel()
	for {
		status, probeErr := e.probe(wait, cfg, cred, cred.UID)
		if errors.Is(probeErr, errStatusExit) && wait.Err() == nil && socketInactive(wait, rt.Socket) == nil {
			if err = cleanupStale(rt, cred.UID); err != nil {
				return err
			}
			r.Sanctuary.SocketExists = false
			r.Sanctuary.Detail = "stopped"
			return nil
		}
		r.Sanctuary = status
		select {
		case <-wait.Done():
			return fmt.Errorf("unable to confirm Sanctuary stopped: %w", wait.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (e seatEngine) down(ctx context.Context, m registeredManifest, o SeatDownOptions, r *SeatDownResult) error {
	cred, err := e.credential(m, true)
	if err != nil {
		return err
	}
	r.UID = int(cred.UID)
	anchor, err := seatfirewall.SubAnchorForSeat(m.cfg.Seat)
	if err != nil {
		return err
	}
	path, name := fallback(o.PFTokenDir, DefaultPFTokenDir), m.cfg.Seat+".token"
	r.PF = PFCheckResult{Anchor: anchor, TokenFile: filepath.Join(path, name), Status: "planned"}
	var dir *os.File
	var token string
	if !o.DryRun {
		dir, err = lockPF(ctx, path)
		if err != nil {
			return err
		}
		defer dir.Close()
		if token, err = readPFToken(dir, name); err != nil {
			return err
		}
	}
	if err = e.stop(ctx, m.cfg, cred, r); err != nil {
		return err
	}
	if _, err = e.step(ctx, &r.Steps, "pf_flush", pfSpec("-a", anchor, "-F", "all"), o.DryRun); err != nil {
		r.PF.Status = "failed"
		return err
	}
	if o.DryRun {
		r.Steps = append(r.Steps, LifecycleStep{Name: "pf_release", Status: "planned", Detail: "release saved token if present"})
		return nil
	}
	r.PF.Status = "flushed"
	if token != "" {
		if _, err = e.step(ctx, &r.Steps, "pf_release", pfSpec("-X", token), false); err != nil {
			// If the token is already absent in pfctl -s References (e.g. after
			// reboot or external pfctl -d), clean up the stale token file so
			// subsequent up/down transitions self-heal.
			live, lErr := e.pfTokenLive(ctx, token)
			if lErr != nil || live {
				return err
			}
			r.Steps[len(r.Steps)-1].Status = "skipped"
			r.Steps[len(r.Steps)-1].Detail = "stale PF token removed"
		}
		if err = unix.Unlinkat(int(dir.Fd()), name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return dir.Sync()
	}
	return nil
}

// SeatDown stops each selected Sanctuary before releasing its PF isolation.
func SeatDown(ctx context.Context, opts SeatDownOptions) (SeatDownBatchResult, error) {
	b := SeatDownBatchResult{DryRun: opts.DryRun}
	euid := effectiveUID(opts.GetEUID)
	if !opts.DryRun && euid != 0 {
		b.Error = "seatprobe: down requires root (run via sudo haligward-seat down ...)"
		return b, errors.New(b.Error)
	}
	e := newSeatEngine(opts.Safety, euid, opts.Runner, opts.Timeout, opts.LookupGroups)
	manifests, err := resolveTargetManifests(opts.Seat, opts.All, opts.ConfigPath, opts.RegistryDir, opts.SharedBinDir, e.manifestAccess)
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	b.OK = true
	progress := newProgressLogger(opts.Progress, "down")
	for _, m := range manifests {
		r := SeatDownResult{Seat: m.cfg.Seat, User: m.cfg.User, Home: m.cfg.Home, ManifestPath: m.path, DryRun: opts.DryRun}
		progress.printf("%s", r.Seat)
		err = e.down(ctx, m, opts, &r)
		r.OK = err == nil
		if err != nil {
			r.Error = err.Error()
			b.OK = false
		}
		b.Seats = append(b.Seats, r)
	}
	return b, nil
}

func (e seatEngine) status(ctx context.Context, m registeredManifest, opts SeatStatusOptions, r *SeatStatusResult) error {
	cfg, rt := m.cfg, *m.cfg.Runtime
	cred, err := e.credential(m, e.euid == 0)
	if err != nil {
		return err
	}
	r.UID = int(cred.UID)
	r.PF.Anchor, err = seatfirewall.SubAnchorForSeat(cfg.Seat)
	if err != nil {
		return err
	}
	r.Proxy = e.proxy(ctx, cfg.Seat, rt, cred.UID, opts.HTTPClient)
	var pfErr error
	seatUID := cred.UID
	if e.euid == 0 {
		expectedPort := r.Proxy.Port
		if expectedPort == 0 {
			expectedPort = rt.ProxyPort
		}
		pfErr = e.inspectPF(ctx, &r.PF, seatUID, expectedPort)
	} else {
		r.PF.Status = "skipped"
		r.PF.Detail = "requires root (sudo) to inspect PF anchor"
		r.PFUnverifiedNonRoot = true
		cred = nil
	}
	r.Sanctuary = SanctuaryCheckResult{Execution: rt.Execution, Socket: rt.Socket}
	if err = e.checkBinaries(ctx, rt); err == nil {
		r.Sanctuary, err = e.probe(ctx, cfg, cred, seatUID)
		if err == nil && !r.Sanctuary.SocketExists {
			r.Sanctuary.Alive = false
			err = errors.New("host socket absent")
		}
	}
	if err != nil {
		r.Sanctuary.Detail = err.Error()
	}
	var proxyErr error
	if !r.Proxy.Healthy {
		proxyErr = errors.New(r.Proxy.Detail)
	}
	return errors.Join(proxyErr, err, pfErr)
}

// SeatStatus reports the selected seats’ proxy, Sanctuary and PF health.
func SeatStatus(ctx context.Context, opts SeatStatusOptions) (SeatStatusBatchResult, error) {
	var b SeatStatusBatchResult
	euid := effectiveUID(opts.GetEUID)
	e := newSeatEngine(opts.Safety, euid, opts.Runner, opts.Timeout, opts.LookupGroups)
	manifests, err := resolveTargetManifests(opts.Seat, opts.All, opts.ConfigPath, opts.RegistryDir, opts.SharedBinDir, e.manifestAccess)
	if err != nil {
		b.Error = err.Error()
		return b, err
	}
	b.OK = true
	for _, m := range manifests {
		r := SeatStatusResult{Seat: m.cfg.Seat, User: m.cfg.User, Home: m.cfg.Home, ManifestPath: m.path}
		err = e.status(ctx, m, opts, &r)
		r.OK = r.Proxy.Healthy && r.Sanctuary.Alive && (r.PF.Status == "loaded" || r.PFUnverifiedNonRoot)
		if err != nil {
			r.Error = err.Error()
		}
		b.OK = b.OK && r.OK
		b.Seats = append(b.Seats, r)
	}
	return b, nil
}

func renderResult(b *strings.Builder, seat string, ok bool, steps []LifecycleStep, detail string) {
	state := "failed"
	if ok {
		state = "ok"
	}
	fmt.Fprintf(b, "%s  %s\n", seat, state)
	for _, s := range steps {
		fmt.Fprintf(b, "  %s  %s", s.Name, s.Status)
		if len(s.Command) > 0 {
			fmt.Fprintf(b, "  %s", strings.Join(s.Command, " "))
		}
		if s.Detail != "" {
			fmt.Fprintf(b, "  (%s)", s.Detail)
		}
		b.WriteByte('\n')
	}
	if detail != "" {
		fmt.Fprintf(b, "  %s\n", detail)
	}
}

// RenderSeatUpBatch formats planned or executed bring-up steps.
func RenderSeatUpBatch(r SeatUpBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		renderResult(&b, s.Seat, s.OK, s.Steps, s.Error)
		if s.Proxy.ReadyFile != "" {
			fmt.Fprintf(&b, "  proxy %s  healthy=%t\n", s.Proxy.ListenAddr, s.Proxy.Healthy)
		}
		if s.Verify != nil {
			fmt.Fprintf(&b, "  verified=%t\n", s.Verify.Passed)
		}
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}

// RenderSeatDownBatch formats planned or executed teardown steps.
func RenderSeatDownBatch(r SeatDownBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		renderResult(&b, s.Seat, s.OK, s.Steps, s.Error)
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}

// RenderSeatStatusBatch formats per-seat health and verification details.
func RenderSeatStatusBatch(r SeatStatusBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		renderResult(&b, s.Seat, s.OK, nil, s.Error)
		fmt.Fprintf(&b, "  proxy %s  healthy=%t\n", s.Proxy.ListenAddr, s.Proxy.Healthy)
		host := s.Sanctuary
		fmt.Fprintf(&b, "  sanctuary %s  alive=%t  host_pid=%d  runner_pid=%d  input_state=%s  stop_requested=%t\n",
			host.Socket, host.Alive, host.HostPID, host.RunnerPID, host.InputState, host.StopRequested)
		fmt.Fprintf(&b, "  PF %s  %s  %s\n", s.PF.Anchor, s.PF.Status, s.PF.Detail)
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}

// RenderRegisterBatch formats manifest registration outcomes.
func RenderRegisterBatch(r RegisterBatchResult) string {
	var b strings.Builder
	for _, s := range r.Seats {
		fmt.Fprintf(&b, "%s  %s  %s\n", s.Seat, s.Status, s.ManifestPath)
		if s.Error != "" {
			fmt.Fprintf(&b, "  %s\n", s.Error)
		}
	}
	if r.Error != "" {
		fmt.Fprintln(&b, r.Error)
	}
	return b.String()
}
