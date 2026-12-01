package seatprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	ExecModeSudo   = "sudo"
	ExecModeAsUser = "asuser"
	safeSeatPATH   = "/opt/haligward/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
)

// ExecSpec describes one command invocation executed directly by a Runner.
type ExecSpec struct {
	Binary string
	Args   []string
}

// ExecResult records the bounded output and exit status of one command.
type ExecResult struct {
	ExitCode   int
	Stdout     string
	Stderr     string
	DurationMS int64
	Err        error
}

// Runner abstracts subprocess execution for hermetic unit testing.
type Runner interface {
	Run(ctx context.Context, spec ExecSpec) ExecResult
}

// OSRunner executes commands via os/exec with context timeouts.
type OSRunner struct{}

func (OSRunner) Run(ctx context.Context, spec ExecSpec) ExecResult {
	start := time.Now()
	cmd := exec.CommandContext(ctx, spec.Binary, spec.Args...) // #nosec G204 -- explicit validated argv without shell interpolation
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := ExecResult{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: time.Since(start).Milliseconds(),
		Err:        err,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}
	return res
}

// BuildUserExecSpec wraps binary+args inside an isolated env -i invocation as
// targetUser with cwd shifted into seatHome (so the seat never inherits the
// operator's 0700 working directory) using either sudo or macOS launchctl asuser.
func BuildUserExecSpec(mode, targetUser, targetUID, seatHome string, extraEnv []string, binary string, args []string, interactiveSudo bool) (ExecSpec, error) {
	if err := ValidateUserName(targetUser); err != nil {
		return ExecSpec{}, err
	}
	seatPath := filepath.Join(seatHome, ".local", "bin") + ":" + safeSeatPATH
	// macOS /usr/bin/env does not support -C; shift cwd cleanly via POSIX /bin/sh
	// positional arguments (zero string interpolation) before exec /usr/bin/env -i.
	shArgs := []string{
		"/bin/sh", "-c",
		`cd "$1" 2>/dev/null || cd /tmp; shift; exec /usr/bin/env -i "$@"`,
		"_",
		seatHome,
		"HOME=" + seatHome,
		"USER=" + targetUser,
		"LOGNAME=" + targetUser,
		"PATH=" + seatPath,
		"TMPDIR=/tmp",
	}
	shArgs = append(shArgs, extraEnv...)
	shArgs = append(shArgs, binary)
	shArgs = append(shArgs, args...)

	sudoArgs := []string{}
	if !interactiveSudo {
		sudoArgs = append(sudoArgs, "-n")
	}
	sudoArgs = append(sudoArgs, "-u", targetUser, "--")
	sudoArgs = append(sudoArgs, shArgs...)

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ExecModeSudo:
		return ExecSpec{Binary: "sudo", Args: sudoArgs}, nil
	case ExecModeAsUser:
		uid := strings.TrimSpace(targetUID)
		if uid == "" {
			return ExecSpec{}, fmt.Errorf("seatprobe: exec-mode %q requires resolved numeric uid for %q", ExecModeAsUser, targetUser)
		}
		launchArgs := append([]string{"asuser", uid, "sudo"}, sudoArgs...)
		return ExecSpec{Binary: "launchctl", Args: launchArgs}, nil
	default:
		return ExecSpec{}, fmt.Errorf("seatprobe: unsupported exec-mode %q (want %s or %s)", mode, ExecModeSudo, ExecModeAsUser)
	}
}

// HomeMeta captures permission and ownership metadata for a seat home directory.
type HomeMeta struct {
	Exists bool
	IsDir  bool
	Mode   fs.FileMode
	UID    int
	Err    error
}

// CheckIsolationOptions configures read-only OS-isolation verification.
type CheckIsolationOptions struct {
	User            string
	ConfigPath      string
	SeatHome        string
	OperatorHome    string
	OperatorUID     int
	InteractiveSudo bool
	Timeout         time.Duration
	Runner          Runner
	LookupUser      func(string) UserAccount
	StatHome        func(string) HomeMeta
	PathExists      func(string) bool
}

// IsolationCheck records a single pass/fail/skip check.
type IsolationCheck struct {
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// IsolationReport is the structured output of CheckIsolation.
type IsolationReport struct {
	CheckedAt    string           `json:"checked_at"`
	User         string           `json:"user"`
	SeatUID      int              `json:"seat_uid,omitempty"`
	OperatorUID  int              `json:"operator_uid"`
	SeatHome     string           `json:"seat_home"`
	OperatorHome string           `json:"operator_home"`
	HomeMode     string           `json:"home_mode,omitempty"`
	Passed       bool             `json:"passed"`
	ErrorCount   int              `json:"error_count"`
	Checks       []IsolationCheck `json:"checks"`
}

// CheckIsolation executes read-only identity, home permission (0700), and
// negative operator-home boundary probes as opts.User.
func CheckIsolation(ctx context.Context, opts CheckIsolationOptions) (IsolationReport, error) {
	if err := ValidateUserName(opts.User); err != nil {
		return IsolationReport{}, err
	}
	lookupUser := opts.LookupUser
	if lookupUser == nil {
		lookupUser = defaultLookupUser
	}
	acct := lookupUser(opts.User)
	if !acct.Exists {
		return IsolationReport{}, seatUserNotFoundError(opts.User, opts.ConfigPath)
	}
	if acct.UID < MinSeatUID {
		return IsolationReport{}, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", opts.User, acct.UID, MinSeatUID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	opUID := opts.OperatorUID
	opHome := strings.TrimSpace(opts.OperatorHome)
	if (opUID <= 0 || opHome == "") && os.Geteuid() == 0 {
		if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" {
			if su, uerr := user.Lookup(sudoUser); uerr == nil {
				if opUID <= 0 {
					if parsed, perr := strconv.Atoi(su.Uid); perr == nil {
						opUID = parsed
					}
				}
				if opHome == "" {
					opHome = su.HomeDir
				}
			}
		}
	}
	if opUID <= 0 {
		opUID = os.Getuid()
	}
	if opHome == "" {
		if h, err := os.UserHomeDir(); err == nil {
			opHome = h
		}
	}
	seatHome := strings.TrimSpace(opts.SeatHome)
	if seatHome == "" {
		if u, err := user.Lookup(opts.User); err == nil && u.HomeDir != "" {
			seatHome = u.HomeDir
		} else {
			seatHome = filepath.Join("/Users", opts.User)
		}
	}
	statFn := opts.StatHome
	if statFn == nil {
		statFn = defaultStatHome
	}
	existsFn := opts.PathExists
	if existsFn == nil {
		existsFn = func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		}
	}

	rep := IsolationReport{
		CheckedAt:    time.Now().UTC().Format(time.RFC3339),
		User:         opts.User,
		OperatorUID:  opUID,
		SeatHome:     filepath.Clean(seatHome),
		OperatorHome: filepath.Clean(opHome),
		Passed:       true,
		Checks:       []IsolationCheck{},
	}
	add := func(c IsolationCheck) {
		if c.Status == "fail" {
			rep.ErrorCount++
			rep.Passed = false
		}
		rep.Checks = append(rep.Checks, c)
	}

	// 1. Probe UID and shifted $HOME running as target user (with cwd shifted out of operator's 0700 dir).
	idArgs := []string{}
	if !opts.InteractiveSudo {
		idArgs = append(idArgs, "-n")
	}
	idArgs = append(idArgs, "-u", opts.User, "-H", "--", "/bin/sh", "-c", `cd /tmp && printf "%s\n%s\n" "$(id -u)" "$HOME"`)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	idRes := runner.Run(cctx, ExecSpec{Binary: "sudo", Args: idArgs})
	cancel()
	if idRes.ExitCode != 0 {
		add(IsolationCheck{
			Name:   "seat_identity",
			Status: "fail",
			Detail: fmt.Sprintf("unable to execute read-only identity probe as %s (exit=%d): %s", opts.User, idRes.ExitCode, TruncateExcerpt(idRes.Stderr+idRes.Stdout, 240)),
		})
		return rep, nil
	}
	lines := strings.Split(strings.TrimSpace(idRes.Stdout), "\n")
	if len(lines) < 2 {
		add(IsolationCheck{Name: "seat_identity", Status: "fail", Detail: fmt.Sprintf("unexpected identity output %q", TruncateExcerpt(idRes.Stdout, 120))})
		return rep, nil
	}
	seatUID, uerr := strconv.Atoi(strings.TrimSpace(lines[0]))
	actualHome := filepath.Clean(strings.TrimSpace(lines[1]))
	if uerr != nil || seatUID <= 0 {
		add(IsolationCheck{Name: "seat_uid_distinct", Status: "fail", Detail: fmt.Sprintf("unparseable or root uid %q", lines[0])})
	} else {
		rep.SeatUID = seatUID
		if seatUID == opUID {
			add(IsolationCheck{Name: "seat_uid_distinct", Status: "fail", Detail: fmt.Sprintf("seat uid %d matches operator uid %d", seatUID, opUID)})
		} else {
			add(IsolationCheck{Name: "seat_uid_distinct", Status: "pass", Detail: fmt.Sprintf("seat_uid=%d != operator_uid=%d", seatUID, opUID)})
		}
	}
	if actualHome != rep.SeatHome {
		add(IsolationCheck{Name: "seat_home_shifted", Path: actualHome, Status: "fail", Detail: fmt.Sprintf("HOME=%s does not match expected %s", actualHome, rep.SeatHome)})
	} else {
		add(IsolationCheck{Name: "seat_home_shifted", Path: actualHome, Status: "pass", Detail: fmt.Sprintf("HOME=%s", actualHome)})
	}

	// 2. Verify seat home exists, mode 0700, owned by seat UID.
	meta := statFn(rep.SeatHome)
	if !meta.Exists || !meta.IsDir {
		detail := "home directory does not exist"
		if meta.Err != nil {
			detail = meta.Err.Error()
		}
		add(IsolationCheck{Name: "seat_home_mode_0700", Path: rep.SeatHome, Status: "fail", Detail: detail})
	} else {
		perm := meta.Mode.Perm()
		rep.HomeMode = fmt.Sprintf("%04o", perm)
		if perm != 0o700 {
			add(IsolationCheck{Name: "seat_home_mode_0700", Path: rep.SeatHome, Status: "fail", Detail: fmt.Sprintf("mode=%04o (want 0700)", perm)})
		} else {
			add(IsolationCheck{Name: "seat_home_mode_0700", Path: rep.SeatHome, Status: "pass", Detail: "mode=0700"})
		}
		if rep.SeatUID > 0 && meta.UID != rep.SeatUID {
			add(IsolationCheck{Name: "seat_home_owner", Path: rep.SeatHome, Status: "fail", Detail: fmt.Sprintf("owner_uid=%d (want %d)", meta.UID, rep.SeatUID)})
		} else if rep.SeatUID > 0 {
			add(IsolationCheck{Name: "seat_home_owner", Path: rep.SeatHome, Status: "pass", Detail: fmt.Sprintf("owner_uid=%d", meta.UID)})
		}
	}

	// 3. Negative boundary checks: seat user MUST get EACCES reading operator $HOME targets.
	boundaryTargets := []struct {
		name string
		rel  string
	}{
		{"deny_operator_home", ""},
		{"deny_operator_ssh", ".ssh"},
		{"deny_operator_keychains", filepath.Join("Library", "Keychains")},
		{"deny_operator_documents", "Documents"},
	}
	for _, bt := range boundaryTargets {
		targetPath := rep.OperatorHome
		if bt.rel != "" {
			targetPath = filepath.Join(rep.OperatorHome, bt.rel)
		}
		if rep.OperatorHome == "" || rep.OperatorHome == "." || !existsFn(targetPath) {
			add(IsolationCheck{Name: bt.name, Path: targetPath, Status: "skip", Detail: "target path absent on host"})
			continue
		}
		spec, err := BuildUserExecSpec(ExecModeSudo, opts.User, "", rep.SeatHome, nil, "/bin/sh", []string{"-c", `ls -A "$1" >/dev/null 2>&1 || test -r "$1"`, "_", targetPath}, opts.InteractiveSudo)
		if err != nil {
			add(IsolationCheck{Name: bt.name, Path: targetPath, Status: "fail", Detail: err.Error()})
			continue
		}
		pctx, pcancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(pctx, spec)
		pcancel()
		if res.ExitCode == 0 {
			add(IsolationCheck{
				Name:   bt.name,
				Path:   targetPath,
				Status: "fail",
				Detail: fmt.Sprintf("ISOLATION BREACH: user %s can read operator path %s (expected EACCES)", opts.User, targetPath),
			})
		} else {
			add(IsolationCheck{
				Name:   bt.name,
				Path:   targetPath,
				Status: "pass",
				Detail: fmt.Sprintf("denied as expected (exit=%d)", res.ExitCode),
			})
		}
	}

	return rep, nil
}

func defaultStatHome(path string) HomeMeta {
	info, err := os.Stat(path)
	if err != nil {
		return HomeMeta{Exists: false, Err: err}
	}
	meta := HomeMeta{
		Exists: true,
		IsDir:  info.IsDir(),
		Mode:   info.Mode(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.UID = int(st.Uid)
	}
	return meta
}

// RenderIsolationReport formats IsolationReport for human inspection.
func RenderIsolationReport(rep IsolationReport) string {
	var b strings.Builder
	verdict := "PASS"
	if !rep.Passed {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "Seat Isolation Check: %s (user=%s uid=%d operator_uid=%d home=%s errors=%d)\n",
		verdict, rep.User, rep.SeatUID, rep.OperatorUID, rep.SeatHome, rep.ErrorCount)
	for _, c := range rep.Checks {
		tag := strings.ToUpper(c.Status)
		if c.Path != "" {
			fmt.Fprintf(&b, "  [%s] %s (%s): %s\n", tag, c.Name, c.Path, c.Detail)
		} else {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", tag, c.Name, c.Detail)
		}
	}
	return b.String()
}
