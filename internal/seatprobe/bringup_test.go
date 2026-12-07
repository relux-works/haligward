package seatprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

type nativeRunner func(context.Context, ExecSpec) ExecResult

func (r nativeRunner) Run(ctx context.Context, s ExecSpec) ExecResult { return r(ctx, s) }

func nativeTemp(t *testing.T) string {
	t.Helper()
	p, err := os.MkdirTemp("/tmp", "hwseat-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(p); err != nil {
			t.Error(err)
		}
	})
	return p
}

func nativeDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
}

func nativeWrite(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, b, mode); err != nil {
		t.Fatal(err)
	}
}

func nativeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, path, raw, 0600)
}

func nativeLink(t *testing.T, path string) {
	t.Helper()
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
}

func nativeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != mode {
		t.Fatalf("%s mode %o want %o", path, fi.Mode().Perm(), mode)
	}
}

func nativeSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
}

type nativeFixture struct {
	t                                                                               *testing.T
	root, seat, user, home, registry, bin, session, workspace, ready, socket, token string
	uid                                                                             int
	port                                                                            uint16
	unhealthy                                                                       atomic.Bool
	healthCalls                                                                     atomic.Int32
	safety                                                                          SafetyContext
	ownerOverrides                                                                  map[string]uint32
}

func newNativeFixture(t *testing.T) *nativeFixture {
	t.Helper()
	t.Setenv("SUDO_UID", "")
	f := &nativeFixture{t: t, root: nativeTemp(t), seat: "fixture", uid: 64001}
	f.user = DefaultUserPrefix + f.seat
	f.home = filepath.Join(f.root, "seats", f.seat)
	f.bin = filepath.Join(f.root, "bin")
	f.registry = filepath.Join(f.root, "registry")
	f.session = filepath.Join(f.home, ".haligward", "sanctuary", "sessions", "existing")
	f.workspace = filepath.Join(f.home, "src", f.seat)
	f.ready = filepath.Join(f.root, "run", f.seat, "proxy-ready.json")
	f.socket = filepath.Join(f.root, "s", "host.sock")
	f.token = filepath.Join(f.root, "tokens")
	for _, p := range []string{f.session, f.workspace, f.bin, filepath.Dir(f.ready), filepath.Dir(f.socket)} {
		nativeDir(t, p)
	}
	for _, b := range []string{"haligward", "haligward-sanctuary"} {
		nativeWrite(t, filepath.Join(f.bin, b), []byte("mock runner only"), 0755)
	}
	nativeJSON(t, MarkerPath(f.home), SeatMarker{Version: SeatMarkerSchemaVersion, User: f.user, Home: f.home})
	nativeJSON(t, filepath.Join(f.session, "launch.json"), map[string]string{"seat": f.seat, "cwd": f.workspace, "harness": "codex_cli", "mode": "headless", "model": "fixture-model", "effort": "high", "supervisor": "cto"})
	nativeWrite(t, filepath.Join(f.session, "plan.json"), []byte("{}\n"), 0600)
	for _, name := range []string{"state.json", "runtime.json", "voxloomd.json"} {
		nativeWrite(t, filepath.Join(f.session, name), []byte("persistent "+name), 0600)
	}
	nativeWrite(t, filepath.Join(f.workspace, "keep"), []byte("workspace data"), 0600)

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		f.healthCalls.Add(1)
		if f.unhealthy.Load() {
			fmt.Fprint(w, "unhealthy")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(s.Close)
	f.port = uint16(s.Listener.Addr().(*net.TCPAddr).Port)
	nativeJSON(t, f.ready, map[string]string{"listen_addr": s.Listener.Addr().String()})
	f.safety.LookupUser = func(name string) UserAccount {
		return UserAccount{Exists: name == f.user, UID: f.uid, GID: 64002}
	}
	return f
}

func (f *nativeFixture) registerOptions() RegisterOptions {
	return RegisterOptions{Discover: true, SeatsRoot: filepath.Dir(f.home), RegistryDir: f.registry, RunDir: filepath.Join(f.root, "run"), SharedBinDir: f.bin, Safety: &f.safety}
}

func (f *nativeFixture) register() SeatConfig {
	f.t.Helper()
	b, err := RegisterSeats(f.registerOptions())
	if err != nil || !b.OK || len(b.Seats) != 1 {
		f.t.Fatalf("register %+v %v", b, err)
	}
	return b.Seats[0].Config
}

func (f *nativeFixture) persistentFiles() map[string]string {
	f.t.Helper()
	files := make(map[string]string)
	for _, p := range []string{filepath.Join(f.session, "launch.json"), filepath.Join(f.session, "plan.json"), filepath.Join(f.session, "state.json"), filepath.Join(f.session, "runtime.json"), filepath.Join(f.session, "voxloomd.json"), filepath.Join(f.workspace, "keep")} {
		b, err := os.ReadFile(p)
		if err != nil {
			f.t.Fatal(err)
		}
		files[p] = string(b)
	}
	return files
}

func TestNativeRegistrationDiscovery(t *testing.T) {
	f := newNativeFixture(t)
	nativeDir(t, filepath.Join(filepath.Dir(f.home), "unmarked"))
	nativeLink(t, filepath.Join(filepath.Dir(f.home), "link"))
	before := f.persistentFiles()
	o := f.registerOptions()
	o.DryRun = true
	b, err := RegisterSeats(o)
	if err != nil || !b.OK || b.Seats[0].Status != "planned" {
		t.Fatalf("dry register %+v %v", b, err)
	}
	if _, err = os.Stat(f.registry); !os.IsNotExist(err) {
		t.Fatal("dry run created registry")
	}
	cfg := f.register()
	rt := cfg.Runtime
	if rt.Execution != "existing" || rt.Workspace != f.workspace || rt.ProxyPort != f.port || rt.ProxyReadyFile != f.ready || rt.Socket != filepath.Join(f.root, "run", "existing", "host.sock") || rt.PlanFile != filepath.Join(f.session, "plan.json") || rt.Vendor != "openai" || rt.Model != "fixture-model" || rt.Reasoning != "high" || rt.Supervisor != "cto" {
		t.Fatalf("discovered runtime %+v", rt)
	}
	nativeMode(t, f.registry, 0700)
	nativeMode(t, filepath.Join(f.registry, f.seat+".json"), 0600)
	o.DryRun = false
	b, err = RegisterSeats(o)
	if err != nil || !b.OK || b.Seats[0].Status != "skipped" {
		t.Fatalf("repeat %+v %v", b, err)
	}
	o.Force = true
	b, err = RegisterSeats(o)
	if err != nil || !b.OK || b.Seats[0].Status != "updated" {
		t.Fatalf("force %+v %v", b, err)
	}
	if !reflect.DeepEqual(before, f.persistentFiles()) {
		t.Fatal("registration changed existing session/workspace")
	}
	bad := filepath.Join(filepath.Dir(f.home), "broken")
	nativeDir(t, bad)
	nativeLink(t, MarkerPath(bad))
	b, err = RegisterSeats(o)
	if err != nil || b.OK || len(b.Seats) != 2 || b.Seats[0].Status != "failed" {
		t.Fatalf("symlink marker %+v %v", b, err)
	}
}

func TestNativeManifestRefusals(t *testing.T) {
	for _, tc := range []string{"registry-symlink", "registry-mode", "manifest-symlink", "manifest-mode", "seat-owner", "unknown-field", "trailing", "oversize", "fifo", "seat-mismatch"} {
		t.Run(tc, func(t *testing.T) {
			f := newNativeFixture(t)
			f.register()
			dir, path := f.registry, filepath.Join(f.registry, f.seat+".json")
			a := newManifestAccess(os.Geteuid(), &f.safety)
			switch tc {
			case "registry-symlink":
				dir += "-link"
				if err := os.Symlink(f.registry, dir); err != nil {
					t.Fatal(err)
				}
			case "registry-mode":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "manifest-symlink", "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if tc == "fifo" {
					if err := syscall.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					nativeLink(t, path)
				}
			case "manifest-mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "seat-owner":
				// Keep the actual file owner trusted by the directory policy.
				// Resolve the seat to that same owner; the separate seat guard must fire.
				f.uid = os.Geteuid()
				if f.uid < MinSeatUID {
					f.uid = 64003
					a.sudo = f.uid
					if err := os.Chown(path, f.uid, -1); err != nil {
						t.Fatal(err)
					}
				}
			case "unknown-field":
				nativeWrite(t, path, []byte(`{"unrecognized":true}`), 0600)
			case "trailing":
				nativeWrite(t, path, []byte(`{} {}`), 0600)
			case "oversize":
				nativeWrite(t, path, make([]byte, metadataLimit+1), 0600)
			case "seat-mismatch":
				if err := os.Rename(path, filepath.Join(dir, "different.json")); err != nil {
					t.Fatal(err)
				}
				f.seat = "different"
			}
			_, err := resolveTargetManifests(f.seat, false, "", dir, "", a)
			if err == nil {
				t.Fatal("unsafe manifest accepted")
			}
			if tc == "seat-owner" && !strings.Contains(err.Error(), "owned by seat UID") {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeExplicitTargetsAndDefaults(t *testing.T) {
	f := newNativeFixture(t)
	cfg := f.register()
	cfg.Runtime.Execution = ""
	cfg.Runtime.PlanFile = ""
	nativeDir(t, filepath.Join(filepath.Dir(f.session), f.seat+"-lead"))
	src := filepath.Join(f.root, "config.json")
	nativeJSON(t, src, cfg)
	o := RegisterOptions{ConfigPath: src, RegistryDir: f.registry, Force: true, Safety: &f.safety, Runtime: SeatRuntimeConfig{Model: "updated"}}
	b, err := RegisterSeats(o)
	if err != nil || !b.OK {
		t.Fatalf("%+v %v", b, err)
	}
	rt := b.Seats[0].Config.Runtime
	if rt.Execution != f.seat+"-lead" || rt.Model != "updated" || rt.Vendor != "openai" || rt.ProxyPort != f.port {
		t.Fatal(rt)
	}
	a := newManifestAccess(os.Geteuid(), &f.safety)
	for _, tc := range []struct {
		s    string
		all  bool
		path string
	}{{"", false, ""}, {f.seat, true, ""}, {f.seat, false, src}, {"", true, src}, {"../bad", false, ""}} {
		if _, err := resolveTargetManifests(tc.s, tc.all, tc.path, f.registry, "", a); err == nil {
			t.Fatal(tc)
		}
	}
	if _, err := resolveTargetManifests("", true, "", filepath.Join(f.root, "empty"), "", a); err == nil || !strings.Contains(err.Error(), "register --discover") {
		t.Fatal(err)
	}
	if m, err := resolveTargetManifests("", false, src, "", "", a); err != nil || len(m) != 1 {
		t.Fatal(m, err)
	}
	second := "another"
	b, err = RegisterSeats(RegisterOptions{Seat: second, RegistryDir: f.registry, Safety: &f.safety, Runtime: SeatRuntimeConfig{ProxyPort: 1234}})
	if err != nil || !b.OK {
		t.Fatal(b, err)
	}
	nativeLink(t, filepath.Join(f.registry, "ignored.json"))
	m, err := resolveTargetManifests("", true, "", f.registry, "", a)
	if err != nil || len(m) != 2 || m[0].cfg.Seat != second {
		t.Fatal(m, err)
	}
	b, err = RegisterSeats(RegisterOptions{Seat: second, RegistryDir: f.registry, Safety: &f.safety})
	if err != nil || b.OK {
		t.Fatal("missing port accepted", b, err)
	}
}

func nativeNoCommands(t *testing.T) Runner {
	return nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		t.Fatalf("unexpected command %v", s)
		return ExecResult{}
	})
}

func TestNativeRootGate(t *testing.T) {
	uid := func() int { return MinSeatUID + 1 }
	ctx := context.Background()
	u, err := SeatUp(ctx, SeatUpOptions{Seat: "fixture", GetEUID: uid, Runner: nativeNoCommands(t)})
	if err == nil || u.Error != "seatprobe: up requires root (run via sudo haligward-seat up ...)" {
		t.Fatal(u, err)
	}
	d, err := SeatDown(ctx, SeatDownOptions{Seat: "fixture", GetEUID: uid, Runner: nativeNoCommands(t)})
	if err == nil || d.Error != "seatprobe: down requires root (run via sudo haligward-seat down ...)" {
		t.Fatal(d, err)
	}
}

func normalizeTestPath(p string) string {
	clean := filepath.Clean(p)
	if strings.HasPrefix(clean, "/private/tmp/") || clean == "/private/tmp" {
		return strings.TrimPrefix(clean, "/private")
	}
	return clean
}

func (f *nativeFixture) setOwner(path string, uid uint32) {
	f.t.Helper()
	if os.Geteuid() == 0 {
		if err := os.Chown(path, int(uid), -1); err != nil {
			f.t.Fatal(err)
		}
		return
	}
	if f.ownerOverrides == nil {
		f.ownerOverrides = map[string]uint32{}
	}
	f.ownerOverrides[normalizeTestPath(path)] = uid
}

func (f *nativeFixture) liveOptions() SeatUpOptions {
	f.t.Helper()
	cfg := f.register()
	cfg.Runtime.Socket = f.socket
	nativeJSON(f.t, filepath.Join(f.registry, f.seat+".json"), cfg)
	if os.Geteuid() == 0 {
		err := filepath.WalkDir(f.home, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Chown(p, f.uid, 64002)
		})
		if err != nil {
			f.t.Fatal(err)
		}
		if err = os.Chown(filepath.Dir(f.socket), f.uid, 64002); err != nil {
			f.t.Fatal(err)
		}
	} else {
		prevOwner := effectiveOwnerUID
		prevChown := chownPrivateFile
		f.t.Cleanup(func() {
			effectiveOwnerUID = prevOwner
			chownPrivateFile = prevChown
		})
		chownPrivateFile = func(_ *os.File, _ int) error { return nil }
		normRoot := normalizeTestPath(f.root)
		normHome := normalizeTestPath(f.home)
		normSockDir := normalizeTestPath(filepath.Dir(f.socket))
		effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
			np := normalizeTestPath(path)
			if ov, ok := f.ownerOverrides[np]; ok {
				return ov
			}
			if np == normHome || strings.HasPrefix(np, normHome+"/") || np == normSockDir || strings.HasPrefix(np, normSockDir+"/") {
				return uint32(f.uid)
			}
			if np == normRoot || strings.HasPrefix(np, normRoot+"/") {
				return 0
			}
			return st.Uid
		}
	}
	return SeatUpOptions{Seat: f.seat, RegistryDir: f.registry, PFTokenDir: f.token, Verify: true, GetEUID: func() int { return 0 }, Safety: &f.safety,
		LookupGroups: func(string) ([]uint32, error) { return []uint32{64002, 64003}, nil }, Runner: nativeNoCommands(f.t)}
}

func TestNativeLifecycle(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	ctx := context.Background()
	before := f.persistentFiles()
	nativeSocket(t, f.socket)
	runnerSock := filepath.Join(f.session, "runner.sock")
	lock := filepath.Join(f.session, "host.lock")
	nativeSocket(t, runnerSock)
	nativeWrite(t, lock, []byte("stale"), 0600)
	var calls []string
	var rules string
	pfOn := false
	liveToken := ""
	alive := false
	anchor := "com.apple/works.relux.haligward-seat-" + f.seat
	statusNonroot := false
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		args := strings.Join(s.Args, " ")
		calls = append(calls, filepath.Base(s.Binary)+" "+args)
		if s.Binary == "/sbin/pfctl" {
			if s.Credential != nil {
				t.Fatal(s)
			}
			switch args {
			case "-n -a " + anchor + " -f -":
				rules = s.Stdin
				if !strings.Contains(rules, "user "+strconv.Itoa(f.uid)) || strings.Count(anchor, "/") != 1 {
					t.Fatal(rules)
				}
			case "-a " + anchor + " -f -":
				if s.Stdin != rules || rules == "" {
					t.Fatal("wrong PF rules")
				}
			case "-E":
				pfOn = true
				liveToken = "123456"
				return ExecResult{Stderr: "pf enabled\nToken : 123456\n"}
			case "-s info":
				if pfOn {
					return ExecResult{Stdout: "Status: Enabled for 0 days 00:01:00\n"}
				}
				return ExecResult{Stdout: "Status: Disabled\n"}
			case "-s References":
				if liveToken != "" {
					return ExecResult{Stdout: "Token : " + liveToken + "\n"}
				}
				return ExecResult{Stdout: ""}
			case "-sr":
				return ExecResult{Stdout: "anchor \"com.apple/*\" all\n"}
			case "-a " + anchor + " -sr":
				if rules == "" {
					return ExecResult{Stdout: ""}
				}
				// Emit exact macOS BSD pfctl -sr canonicalized readback format.
				return ExecResult{Stdout: fmt.Sprintf(
					"pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = %d user = %d flags S/SA keep state\n"+
						"block return out quick proto tcp all user = %d\n"+
						"block return out quick proto udp all user = %d\n",
					f.port, f.uid, f.uid, f.uid,
				)}
			case "-a " + anchor + " -F all":
				rules = ""
			case "-X 123456":
				liveToken = ""
			default:
				t.Fatalf("unexpected PF mutation %q", args)
			}
			return ExecResult{}
		}
		if s.Binary != filepath.Join(f.bin, "haligward-sanctuary") {
			t.Fatal(s)
		}
		if statusNonroot {
			if s.Credential != nil || s.Dir != neutralSeatExecDir || s.Env != nil {
				t.Fatal(s)
			}
		} else {
			if s.Credential == nil || s.Credential.UID != uint32(f.uid) || s.Credential.GID != 64002 || !slices.Equal(s.Credential.Groups, []uint32{64002, 64003}) || s.Dir != f.workspace {
				t.Fatal(s)
			}
			wantEnv := []string{"HOME=" + f.home, "USER=" + f.user, "LOGNAME=" + f.user, "PATH=" + f.bin + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "TMPDIR=/tmp", "AXILOOM_HOME=" + filepath.Join(f.session, "axiloom"), "AXILOOM_HOST=" + f.seat}
			if !slices.Equal(s.Env, wantEnv) {
				t.Fatal(s.Env)
			}
		}
		switch s.Args[0] {
		case "start":
			want := []string{"start", "--detach", "--home", filepath.Dir(filepath.Dir(f.session)), "--execution", "existing", "--workspace", f.workspace, "--haligward-bin", filepath.Join(f.bin, "haligward"), "--socket", f.socket, "--socket-group", DefaultIPCGroup, "--socket-mode", "0660", "--adapter", "json-fixture", "--plan", filepath.Join(f.session, "plan.json"), "--mode", "headless", "--resume-stopped=true", "--vendor", "openai", "--model", "fixture-model", "--reasoning", "high", "--supervisor", "cto"}
			if !slices.Equal(s.Args, want) {
				t.Fatal(s.Args)
			}
			for _, p := range []string{f.socket, runnerSock, lock} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("stale path %s survived", p)
				}
			}
			nativeSocket(t, f.socket)
			alive = true
			return ExecResult{Stdout: `{"host_pid":31}`}
		case "status":
			if args != "status --socket "+f.socket {
				t.Fatal(args)
			}
			if !alive {
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			}
			return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":32,"input_state":"idle","stop_requested":false}}`}
		case "stop":
			if args != "stop --socket "+f.socket {
				t.Fatal(args)
			}
			alive = false
			return ExecResult{}
		default:
			t.Fatal(s)
			return ExecResult{}
		}
	})
	b, err := SeatUp(ctx, o)
	if err != nil || !b.OK || len(b.Seats) != 1 || b.Seats[0].Verify == nil || !b.Seats[0].Verify.Passed || b.Seats[0].Sanctuary.HostPID != 31 || b.Seats[0].Sanctuary.RunnerPID != 32 {
		t.Fatalf("up %+v %v", b, err)
	}
	token := filepath.Join(f.token, f.seat+".token")
	nativeMode(t, token, 0600)
	nativeMode(t, f.token, 0700)
	raw, err := os.ReadFile(token)
	if err != nil || strings.TrimSpace(string(raw)) != "123456" {
		t.Fatal(string(raw), err)
	}
	wantPF := []string{"pfctl -n -a " + anchor + " -f -", "pfctl -a " + anchor + " -f -", "pfctl -E"}
	if !slices.Equal(calls[:3], wantPF) {
		t.Fatal(calls)
	}
	nativeWrite(t, lock, []byte("live"), 0600)
	nativeSocket(t, runnerSock)
	fi, err := os.Lstat(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	calls = nil
	b, err = SeatUp(ctx, o)
	if err != nil || !b.OK || b.Seats[0].Steps[len(b.Seats[0].Steps)-1].Status != "skipped" {
		t.Fatalf("repeat %+v %v", b, err)
	}
	fj, err := os.Lstat(f.socket)
	if err != nil || !os.SameFile(fi, fj) {
		t.Fatal("replaced live socket")
	}
	liveLock, err := os.ReadFile(lock)
	if err != nil || string(liveLock) != "live" {
		t.Fatal("live host lock changed", err)
	}
	if info, err := os.Lstat(runnerSock); err != nil || info.Mode().Type() != os.ModeSocket {
		t.Fatal("live runner socket changed", err)
	}
	if !slices.Equal(calls, []string{
		"pfctl -s info", "pfctl -s References",
		wantPF[0], wantPF[1],
		"haligward-sanctuary status --socket " + f.socket,
		"haligward-sanctuary status --socket " + f.socket,
		"pfctl -s info", "pfctl -sr", "pfctl -a " + anchor + " -sr",
	}) {
		t.Fatal(calls)
	}
	s := SeatStatusOptions{Seat: f.seat, RegistryDir: f.registry, Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups}
	sb, err := SeatStatus(ctx, s)
	if err != nil || !sb.OK || sb.Seats[0].PF.Status != "loaded" || sb.Seats[0].Sanctuary.RunnerPID != 32 || sb.Seats[0].Sanctuary.InputState != "idle" || sb.Seats[0].Sanctuary.StopRequested {
		t.Fatal(sb, err)
	}
	rules = ""
	sb, err = SeatStatus(ctx, s)
	if err != nil || sb.OK || sb.Seats[0].PF.Status != "empty" {
		t.Fatal(sb, err)
	}
	s.GetEUID = func() int { return MinSeatUID + 1 }
	statusNonroot = true
	calls = nil
	sb, err = SeatStatus(ctx, s)
	if err != nil || !sb.OK || !sb.Seats[0].PFUnverifiedNonRoot || sb.Seats[0].PF.Status != "skipped" || len(calls) != 1 {
		t.Fatal(sb, err, calls)
	}
	statusNonroot = false
	calls = nil
	d := SeatDownOptions{Seat: f.seat, RegistryDir: f.registry, PFTokenDir: f.token, Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups}
	db, err := SeatDown(ctx, d)
	if err != nil || !db.OK || db.Seats[0].PF.Status != "flushed" {
		t.Fatal(db, err)
	}
	if !slices.Equal(calls, []string{"haligward-sanctuary stop --socket " + f.socket, "haligward-sanctuary status --socket " + f.socket, "pfctl -a " + anchor + " -F all", "pfctl -X 123456"}) {
		t.Fatal(calls)
	}
	for _, p := range []string{f.socket, runnerSock, lock, token} {
		if _, err = os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s survived down", p)
		}
	}
	if !reflect.DeepEqual(before, f.persistentFiles()) {
		t.Fatal("persistent state changed")
	}
}

func TestNativeUpDryRun(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	o.DryRun = true
	o.GetEUID = func() int { return MinSeatUID + 1 }
	b, err := SeatUp(context.Background(), o)
	if err != nil || !b.OK {
		t.Fatal(b, err)
	}
	r := b.Seats[0]
	if !r.Proxy.Healthy || f.healthCalls.Load() != 1 || r.PF.Status != "planned" || r.Verify != nil || len(r.Steps) != 4 {
		t.Fatal(r)
	}
	for _, s := range r.Steps {
		if s.Status != "planned" || len(s.Command) == 0 {
			t.Fatal(s)
		}
	}
	if r.Steps[3].Detail != f.workspace {
		t.Fatal(r.Steps[3])
	}
	if _, err = os.Stat(f.token); !os.IsNotExist(err) {
		t.Fatal("dry run created token directory")
	}
}

func TestNativeUpPreflightRefusals(t *testing.T) {
	for _, tc := range []string{"bin-link", "home-link", "writable-bin", "writable-executable", "unhealthy", "port-mismatch", "foreign-ready", "missing-plan", "root", "system", "operator", "sudo", "root-group", "admin-group"} {
		t.Run(tc, func(t *testing.T) {
			f := newNativeFixture(t)
			o := f.liveOptions()
			switch tc {
			case "bin-link":
				nativeLink(t, filepath.Join(f.bin, "link"))
			case "home-link":
				nativeLink(t, filepath.Join(f.home, ".haligward", "link"))
			case "writable-bin":
				if err := os.Chmod(f.bin, 0775); err != nil {
					t.Fatal(err)
				}
			case "writable-executable":
				if err := os.Chmod(filepath.Join(f.bin, "haligward"), 0775); err != nil {
					t.Fatal(err)
				}
			case "unhealthy":
				f.unhealthy.Store(true)
			case "port-mismatch":
				nativeJSON(t, f.ready, map[string]string{"listen_addr": "127.0.0.1:1"})
			case "foreign-ready":
				f.setOwner(f.ready, uint32(f.uid))
			case "missing-plan":
				if err := os.Remove(filepath.Join(f.session, "plan.json")); err != nil {
					t.Fatal(err)
				}
			case "root":
				f.uid = 0
			case "system":
				f.uid = MinSeatUID - 1
			case "operator":
				o.DryRun = true
				o.GetEUID = func() int { return f.uid }
			case "sudo":
				t.Setenv("SUDO_UID", strconv.Itoa(f.uid))
			case "root-group":
				o.LookupGroups = func(string) ([]uint32, error) { return []uint32{64002, 0}, nil }
			case "admin-group":
				o.LookupGroups = func(string) ([]uint32, error) { return []uint32{64002, 80}, nil }
			}
			b, err := SeatUp(context.Background(), o)
			if err == nil && b.OK {
				t.Fatal("accepted", tc)
			}
			if _, err = os.Stat(f.token); !os.IsNotExist(err) {
				t.Fatal("preflight failure changed PF token directory")
			}
		})
	}
}

func TestNativeProxyReadiness(t *testing.T) {
	f := newNativeFixture(t)
	e := newSeatEngine(&f.safety, os.Geteuid(), nil, 0, nil)
	rt := SeatRuntimeConfig{ProxyReadyFile: f.ready, ProxyPort: f.port}
	run := func() ProxyCheckResult { return e.proxy(context.Background(), f.seat, rt, uint32(f.uid), nil) }
	if r := run(); !r.Healthy || f.healthCalls.Load() != 1 {
		t.Fatal(r)
	}
	f.unhealthy.Store(true)
	if r := run(); r.Healthy {
		t.Fatal(r)
	}
	f.unhealthy.Store(false)
	for _, addr := range []string{"127.0.0.2:1", "example.invalid:1", "127.0.0.1:0", "127.0.0.1:65536", "::1", "127.0.0.1:1"} {
		nativeJSON(t, f.ready, map[string]string{"listen_addr": addr})
		if r := run(); r.Healthy {
			t.Fatal(addr, r)
		}
	}
	// Mismatched seat_id in proxy-ready.json must fail closed even on valid port.
	nativeJSON(t, f.ready, map[string]string{"seat_id": "other-seat", "listen_addr": fmt.Sprintf("127.0.0.1:%d", f.port)})
	if r := run(); r.Healthy || !strings.Contains(r.Detail, "seat_id") {
		t.Fatalf("expected seat_id mismatch refusal, got %+v", r)
	}
	if f.healthCalls.Load() != 2 {
		t.Fatal("contacted unapproved endpoint")
	}
	if _, p, err := readyAddress([]byte(`{"seat_id":"fixture","listen_addr":"[::1]:1234"}`), "fixture"); err != nil || p != 1234 {
		t.Fatal(p, err)
	}
	// Root-owned setgid 2770 shared run root (matching haligward-seat create) is accepted
	// while non-seat parent dir & file remain strictly non-group/world-writable.
	nativeJSON(t, f.ready, map[string]string{"seat_id": f.seat, "listen_addr": fmt.Sprintf("127.0.0.1:%d", f.port)})
	runRoot := filepath.Dir(filepath.Dir(f.ready))
	// On macOS, /tmp inherits group wheel; set group to caller's egid so chmod preserves S_ISGID.
	if err := os.Chown(runRoot, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runRoot, os.ModeSetgid|0770); err != nil {
		t.Fatal(err)
	}
	prevOwner := effectiveOwnerUID
	t.Cleanup(func() { effectiveOwnerUID = prevOwner })
	normRunRoot := normalizeTestPath(runRoot)
	effectiveOwnerUID = func(p string, st syscall.Stat_t) uint32 {
		if normalizeTestPath(p) == normRunRoot {
			return 0
		}
		return st.Uid
	}
	if r := run(); !r.Healthy {
		t.Fatalf("expected root-owned 2770 shared run root to succeed, got %+v", r)
	}
	// World-writable run root MUST still be refused even with setgid.
	if err := os.Chmod(runRoot, os.ModeSetgid|0777); err != nil {
		t.Fatal(err)
	}
	if r := run(); r.Healthy || !strings.Contains(r.Detail, "untrusted ancestor") {
		t.Fatalf("expected world-writable run root refusal, got %+v", r)
	}
	if err := os.Chmod(runRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.ready, 0666); err != nil {
		t.Fatal(err)
	}
	if r := run(); !strings.Contains(r.Detail, "unsafe") {
		t.Fatal(r)
	}
}

func TestNativeCredentialRefusals(t *testing.T) {
	f := newNativeFixture(t)
	cfg := f.register()
	for _, tc := range []string{"missing", "root", "system", "operator", "sudo", "manifest", "gid", "groups"} {
		t.Run(tc, func(t *testing.T) {
			acct := UserAccount{Exists: true, UID: 64001, GID: 64002}
			m := registeredManifest{cfg: cfg}
			safety := SafetyContext{LookupUser: func(string) UserAccount { return acct }}
			e := newSeatEngine(&safety, 0, nil, 0, func(string) ([]uint32, error) { return []uint32{64002}, nil })
			switch tc {
			case "missing":
				acct.Exists = false
			case "root":
				acct.UID = 0
			case "system":
				acct.UID = MinSeatUID - 1
			case "operator":
				e.operator = acct.UID
			case "sudo":
				e.sudo = acct.UID
			case "manifest":
				m.owner = uint32(acct.UID)
			case "gid":
				acct.GID = 0
			case "groups":
				e.groups = func(string) ([]uint32, error) { return []uint32{0}, nil }
			}
			if _, err := e.credential(m, true); err == nil {
				t.Fatal("unsafe identity accepted")
			}
		})
	}
}

func TestNativeStaleCleanupRejectsSubstitution(t *testing.T) {
	f := newNativeFixture(t)
	rt := *f.register().Runtime
	rt.Socket = f.socket
	nativeSocket(t, f.socket)
	lock := filepath.Join(f.session, "host.lock")
	if err := os.Symlink(filepath.Join(f.session, "state.json"), lock); err != nil {
		t.Fatal(err)
	}
	before := f.persistentFiles()
	if err := cleanupStale(rt, uint32(os.Geteuid())); err == nil {
		t.Fatal("accepted symlink lock")
	}
	if fi, err := os.Lstat(f.socket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatal("partially cleaned session")
	}
	if !reflect.DeepEqual(before, f.persistentFiles()) {
		t.Fatal("changed session")
	}
}

func TestNativeInvalidTokenStopsBeforeMutation(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	nativeDir(t, f.token)
	name := filepath.Join(f.token, f.seat+".token")
	nativeLink(t, name)
	b, err := SeatUp(context.Background(), o)
	if err == nil && b.OK {
		t.Fatal("accepted token symlink")
	}
	if err = os.Remove(name); err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, name, []byte("123\n456"), 0600)
	d := SeatDownOptions{Seat: o.Seat, RegistryDir: o.RegistryDir, PFTokenDir: o.PFTokenDir, Runner: o.Runner, Safety: o.Safety, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups}
	db, err := SeatDown(context.Background(), d)
	if err == nil && db.OK {
		t.Fatal("accepted malformed token")
	}
}

func TestNativeFailedProbePreservesSession(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	nativeSocket(t, f.socket)
	lock := filepath.Join(f.session, "host.lock")
	nativeWrite(t, lock, []byte("existing"), 0600)
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		if s.Binary == "/sbin/pfctl" {
			switch s.Args[0] {
			case "-n", "-a":
				return ExecResult{}
			case "-E":
				return ExecResult{Stdout: "Token : 100"}
			}
		}
		if s.Args[0] == "status" {
			return ExecResult{ExitCode: -1, Err: os.ErrPermission}
		}
		t.Fatal("unexpected command", s)
		return ExecResult{}
	})
	b, err := SeatUp(context.Background(), o)
	if err != nil || b.OK {
		t.Fatal(b, err)
	}
	if _, err = os.Lstat(f.socket); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(lock)
	if err != nil || string(raw) != "existing" {
		t.Fatal(string(raw), err)
	}
}

func TestNativeRegisterSudoOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("setting the operator as manifest owner requires root")
	}
	f := newNativeFixture(t)
	const operator = 64005
	t.Setenv("SUDO_UID", strconv.Itoa(operator))
	o := f.registerOptions()
	for _, rootOnly := range []bool{false, true} {
		o.RootOnly = rootOnly
		o.RegistryDir = filepath.Join(f.root, fmt.Sprintf("registry-%t", rootOnly))
		b, err := RegisterSeats(o)
		if err != nil || !b.OK {
			t.Fatal(b, err)
		}
		want := uint32(operator)
		if rootOnly {
			want = 0
		}
		for _, p := range []string{b.RegistryDir, b.Seats[0].ManifestPath} {
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Sys().(*syscall.Stat_t).Uid != want {
				t.Fatal("incorrect registry ownership", p)
			}
		}
	}
}

func TestNativeRenderers(t *testing.T) {
	step := LifecycleStep{Name: "sanctuary_start", Status: "planned", Command: []string{"start", "--detach"}}
	for _, tc := range []struct {
		text string
		want []string
	}{
		{RenderSeatUpBatch(SeatUpBatchResult{Seats: []SeatUpResult{{Seat: "fixture", OK: true, Steps: []LifecycleStep{step}}}}), []string{"fixture", "planned", "start --detach"}},
		{RenderSeatDownBatch(SeatDownBatchResult{Seats: []SeatDownResult{{Seat: "fixture", Error: "still running"}}}), []string{"fixture", "failed", "still running"}},
		{RenderSeatStatusBatch(SeatStatusBatchResult{Seats: []SeatStatusResult{{Seat: "fixture", PF: PFCheckResult{Status: "skipped", Detail: "requires root"}}}}), []string{"fixture", "skipped", "requires root"}},
		{RenderRegisterBatch(RegisterBatchResult{Seats: []RegisterResult{{Seat: "fixture", Status: "updated", ManifestPath: "fixture.json"}}}), []string{"fixture", "updated", "fixture.json"}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.text, want) {
				t.Errorf("render missing %q: %q", want, tc.text)
			}
		}
	}
}

func TestNativePFStaleTokenRebootRecovery(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	ctx := context.Background()
	nativeDir(t, f.token)
	tokenFile := filepath.Join(f.token, f.seat+".token")
	// Simulate stale persistent token surviving a reboot while PF is Disabled.
	nativeWrite(t, tokenFile, []byte("111111\n"), 0600)
	anchor := "com.apple/works.relux.haligward-seat-" + f.seat
	var rules string
	pfOn := false
	liveToken := ""
	alive := false
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		args := strings.Join(s.Args, " ")
		if s.Binary == "/sbin/pfctl" {
			switch args {
			case "-s info":
				if pfOn {
					return ExecResult{Stdout: "Status: Enabled for 0 days 00:00:05\n"}
				}
				return ExecResult{Stdout: "Status: Disabled\n"}
			case "-s References":
				if liveToken != "" {
					return ExecResult{Stdout: "Token : " + liveToken + "\n"}
				}
				return ExecResult{Stdout: ""}
			case "-sr":
				return ExecResult{Stdout: "anchor \"com.apple/*\" all\n"}
			case "-n -a " + anchor + " -f -":
				rules = s.Stdin
				return ExecResult{}
			case "-a " + anchor + " -f -":
				return ExecResult{}
			case "-E":
				pfOn = true
				liveToken = "999888"
				return ExecResult{Stderr: "pf enabled\nToken : 999888\n"}
			case "-a " + anchor + " -sr":
				if rules == "" {
					return ExecResult{Stdout: ""}
				}
				// Emit exact macOS BSD pfctl -sr canonicalized readback format.
				return ExecResult{Stdout: fmt.Sprintf(
					"pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = %d user = %d flags S/SA keep state\n"+
						"block return out quick proto tcp all user = %d\n"+
						"block return out quick proto udp all user = %d\n",
					f.port, f.uid, f.uid, f.uid,
				)}
			case "-a " + anchor + " -F all":
				rules = ""
				return ExecResult{}
			case "-X 999888":
				if liveToken == "999888" {
					liveToken = ""
					return ExecResult{}
				}
				return ExecResult{ExitCode: 1, Stderr: "pfctl: No such reference"}
			default:
				t.Fatalf("unexpected pfctl %q", args)
			}
		}
		switch s.Args[0] {
		case "start":
			nativeSocket(t, f.socket)
			alive = true
			return ExecResult{Stdout: `{"host_pid":41}`}
		case "status":
			if !alive {
				return ExecResult{ExitCode: 1, Stderr: "not running"}
			}
			return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":42,"input_state":"idle","stop_requested":false}}`}
		case "stop":
			alive = false
			return ExecResult{}
		}
		return ExecResult{}
	})

	// 1. Up must detect stale token 111111, re-acquire 999888 via pfctl -E, and pass verify.
	b, err := SeatUp(ctx, o)
	if err != nil || !b.OK || b.Seats[0].Verify == nil || !b.Seats[0].Verify.Passed {
		t.Fatalf("reboot recovery up failed: %+v %v", b, err)
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil || strings.TrimSpace(string(raw)) != "999888" {
		t.Fatalf("expected refreshed token 999888, got %q (%v)", string(raw), err)
	}

	// 2. If PF is disabled externally, SeatStatus MUST report disabled and !OK.
	pfOn = false
	liveToken = ""
	sb, err := SeatStatus(ctx, SeatStatusOptions{Seat: f.seat, RegistryDir: f.registry, Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups})
	if err != nil || sb.OK || sb.Seats[0].PF.Status != "disabled" {
		t.Fatalf("expected disabled PF failure, got %+v %v", sb, err)
	}

	// 3. SeatDown must self-heal when pfctl -X fails for a stale/gone token by unlinking it.
	db, err := SeatDown(ctx, SeatDownOptions{Seat: f.seat, RegistryDir: f.registry, PFTokenDir: f.token, Safety: o.Safety, Runner: o.Runner, GetEUID: o.GetEUID, LookupGroups: o.LookupGroups})
	if err != nil || !db.OK {
		t.Fatalf("down should self-heal stale token: %+v %v", db, err)
	}
	if _, err := os.Lstat(tokenFile); !os.IsNotExist(err) {
		t.Fatalf("stale token file survived down: %v", err)
	}
}

func TestNativeCleanupRefusesActiveHostLock(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	_ = o
	rt := *f.register().Runtime
	rt.Socket = f.socket
	nativeSocket(t, f.socket)
	lockPath := filepath.Join(f.session, "host.lock")
	nativeWrite(t, lockPath, []byte("held"), 0600)
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := cleanupStale(rt, uint32(f.uid)); err == nil || !strings.Contains(err.Error(), "host.lock") {
		t.Fatalf("expected held flock refusal, got %v", err)
	}
	if _, err := os.Lstat(f.socket); err != nil {
		t.Fatal("active host.lock cleanup still unlinked host.sock")
	}
}

func TestNativeHardlinkAndSpoofedSocketRefusals(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	ctx := context.Background()
	// 1. Hard-linked proxy-ready.json must be refused (Nlink != 1).
	alias := filepath.Join(filepath.Dir(f.ready), "alias.json")
	if err := os.Link(f.ready, alias); err != nil {
		t.Fatal(err)
	}
	e := newSeatEngine(o.Safety, 0, o.Runner, 0, o.LookupGroups)
	if r := e.proxy(ctx, f.seat, SeatRuntimeConfig{ProxyReadyFile: f.ready, ProxyPort: f.port}, uint32(f.uid), nil); r.Healthy {
		t.Fatal("accepted hard-linked proxy-ready.json")
	}
	_ = os.Remove(alias)

	// 2. Hard-linked --config manifest must be refused (Nlink != 1).
	manifest := filepath.Join(f.registry, f.seat+".json")
	mAlias := filepath.Join(f.registry, "alias.json")
	if err := os.Link(manifest, mAlias); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTargetManifests("", false, manifest, f.registry, "", e.manifestAccess); err == nil {
		t.Fatal("accepted hard-linked --config manifest")
	}
	_ = os.Remove(mAlias)

	// 3. Spoofed host.sock owned by another UID must be refused.
	nativeSocket(t, f.socket)
	f.setOwner(f.socket, uint32(f.uid+1))
	if _, err := socketState(SeatRuntimeConfig{Execution: "existing", Socket: f.socket}, uint32(f.uid)); err == nil {
		t.Fatal("accepted host.sock owned by foreign UID")
	}

	// 4. Non-ok Sanctuary status code must be rejected.
	f.setOwner(f.socket, uint32(f.uid))
	e.runner = nativeRunner(func(_ context.Context, _ ExecSpec) ExecResult {
		return ExecResult{Stdout: `{"code":"permission_denied","state":{"runner_pid":1}}`}
	})
	cfg := SeatConfig{Seat: f.seat, User: f.user, Home: f.home, Runtime: &SeatRuntimeConfig{
		Execution: "existing", Socket: f.socket, SharedBinDir: f.bin, Workspace: f.workspace,
		AxiloomHome: filepath.Join(f.session, "axiloom"), AxiloomHost: f.seat,
	}}
	if r, err := e.probe(ctx, cfg, nil, uint32(f.uid)); err == nil || r.Alive {
		t.Fatalf("accepted non-ok Sanctuary status code: %+v %v", r, err)
	}
}
