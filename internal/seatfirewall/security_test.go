package seatfirewall

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMacOSSeatbeltMechanicalSBPLRefusals(t *testing.T) {
	fw := NewMacOSSeatbeltBackend()
	base := "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" +
		`(deny file-write* (subpath "/opt/haligward/run"))` + "\n" +
		`(deny file-read-data (subpath "/opt/haligward/run"))` + "\n" +
		`(deny file-write* (subpath "/opt/haligward/voxloom"))` + "\n" +
		`(deny file-read-data (subpath "/opt/haligward/voxloom"))` + "\n" +
		`(deny file-write* (subpath "/opt/haligward/seats"))` + "\n" +
		`(deny file-read-data (subpath "/opt/haligward/seats"))` + "\n"
	badProfiles := []struct {
		name      string
		uid       uint32
		proxyPort uint16
		allowV6   bool
		profile   string
	}{
		{"empty", 503, 41235, false, ""},
		{"wrong_version", 503, 41235, false, "(version 2)\n(deny network*)\n"},
		{"low_uid", 200, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"allow_default_after_deny_network", 503, 41235, false, "(version 1)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n(allow default)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_network", 503, 41235, false, "(version 1)\n(allow default)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_sys_socket", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_job_creation", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"missing_deny_mach_lookup", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"unapproved_mach_service", 503, 41235, false, base + `(allow mach-lookup (global-name "com.apple.nsurlsessiond"))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"wildcard_mach_lookup", 503, 41235, false, base + `(allow mach-lookup)` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"wildcard_network_outbound", 503, 41235, false, base + "(allow network-outbound)\n"},
		{"wildcard_tcp_host", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "*:41235"))` + "\n"},
		{"wildcard_tcp_port", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:*"))` + "\n"},
		{"udp_allowed", 503, 41235, false, base + `(allow network-outbound (remote udp "localhost:41235"))` + "\n"},
		{"external_ip", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "1.1.1.1:443"))` + "\n"},
		{"wrong_port", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:41236"))` + "\n"},
		{"tcp_in_unix_only", 503, 0, false, base + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"import_smuggling", 503, 41235, false, base + `(import "bsd.sb")` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"wildcard_unix_socket", 503, 41235, false, base + `(allow network-outbound (remote unix-socket))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"broad_var_run_unix", 503, 41235, false, base + `(allow network-outbound (remote unix-socket (subpath "/private/var/run")))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"apfs_case_var_run_unix", 503, 41235, false, base + `(allow network-outbound (remote unix-socket (subpath "/Private/Var/Run")))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"nul_in_comment", 503, 41235, false, base + "; comment\x00smuggle\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"cr_in_comment", 503, 41235, false, base + "; comment\r(allow network*)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"deep_nesting", 503, 41235, false, base + "((((((((((((((((((a))))))))))))))))))" + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"unbalanced_paren", 503, 41235, false, base + `(allow network-outbound (remote tcp4 "localhost:41235")` + "\n"},
		{"pf_user_rule_rejected", 503, 41235, false, "block return out quick proto { tcp udp } all user 503\n"},
		{"missing_cross_seat_file_deny", 503, 41235, false, "(version 1)\n(allow default)\n(deny network*)\n(deny system-socket (require-not (socket-domain AF_UNIX)))\n(deny job-creation)\n(deny mach-register)\n(deny appleevent-send)\n(deny mach-lookup)\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
		{"unbacked_cross_seat_file_write", 503, 41235, false, base + `(allow file-write* (subpath "/opt/haligward/run/other-seat"))` + "\n" + `(allow network-outbound (remote tcp4 "localhost:41235"))` + "\n"},
	}
	for _, tc := range badProfiles {
		t.Run(tc.name, func(t *testing.T) {
			if err := fw.ValidateProfile(tc.uid, tc.proxyPort, tc.allowV6, tc.profile); err == nil {
				t.Fatalf("ValidateProfile accepted unsafe profile %q", tc.name)
			}
		})
	}
}

// Live macOS kernel Seatbelt enforcement test (non-root, zero PF rules!):
// proves compiled SBPL allows exact loopback proxy TCP and allowlisted AF_UNIX
// while kernel MACF hard-denies sibling loopback ports, external TCP, UDP, DNS
// (/var/run/mDNSResponder), and symlink escape inside an allowlisted socket dir.
func TestMacOSSeatbeltLiveKernelEnforcement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt live kernel test runs on darwin only")
	}
	if _, err := os.Stat(SandboxExecBinary); err != nil {
		t.Skipf("sandbox-exec unavailable: %v", err)
	}
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer okSrv.Close()
	denySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "nope") }))
	defer denySrv.Close()
	okPort := uint16(okSrv.Listener.Addr().(*net.TCPAddr).Port)
	denyPort := uint16(denySrv.Listener.Addr().(*net.TCPAddr).Port)

	rawDir, err := os.MkdirTemp("/tmp", "hwsb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rawDir) })
	dir, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	sockDir := filepath.Join(dir, "seat-sock")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/private/var/run/mDNSResponder", filepath.Join(sockDir, "escape.sock")); err != nil {
		t.Fatal(err)
	}
	plan, err := NewMacOSSeatbeltBackend().Plan(Policy{
		SeatName:       "livetest",
		SeatUID:        64001,
		OperatorUID:    uint32(os.Getuid()),
		ProxyPort:      okPort,
		UnixSocketDirs: []string{sockDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "livetest.sb")
	if err := os.WriteFile(profilePath, []byte(plan.Rules), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Exact proxy loopback port allowed.
	out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/curl", "-fsS", "--noproxy", "*", "--max-time", "2", fmt.Sprintf("http://127.0.0.1:%d/", okPort)).CombinedOutput()
	if err != nil || string(out) != "ok" {
		t.Fatalf("allowed loopback proxy port blocked: err=%v out=%q", err, out)
	}
	// 2. Sibling loopback port hard-denied.
	if out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/curl", "-fsS", "--noproxy", "*", "--max-time", "2", fmt.Sprintf("http://127.0.0.1:%d/", denyPort)).CombinedOutput(); err == nil {
		t.Fatalf("sibling loopback port %d unexpectedly allowed: %q", denyPort, out)
	}
	// 3. External TCP hard-denied.
	if out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/curl", "-fsS", "--noproxy", "*", "--max-time", "2", "https://1.1.1.1/").CombinedOutput(); err == nil {
		t.Fatalf("external TCP 1.1.1.1 unexpectedly allowed: %q", out)
	}
	// 4. AF_UNIX inside sockDir allowed; reachable sibling unix socket, mDNSResponder,
	// symlink escape, UDP, ICMP raw socket, and launchctl/DNS hard-denied with EPERM.
	siblingDir := filepath.Join(dir, "seat-sock-evil")
	if err := os.MkdirAll(siblingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Listen on a real reachable Unix socket in siblingDir OUTSIDE Seatbelt so
	// negative connect check proves EPERM (not ENOENT/ECONNREFUSED).
	siblingSock := filepath.Join(siblingDir, "live.sock")
	sibLn, err := net.Listen("unix", siblingSock)
	if err != nil {
		t.Fatal(err)
	}
	defer sibLn.Close()
	// Listen on a real reachable loopback UDP socket OUTSIDE Seatbelt so
	// negative UDP check proves EPERM.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	py := `import errno, os, socket, sys
sock_dir, sibling_dir, sibling_sock, udp_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
sp = os.path.join(sock_dir, "ok.sock")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sp); s.listen(1)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(sp); c.close(); s.close()
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a.send(b"ok")
assert b.recv(2) == b"ok"
a.close(); b.close()
eb = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    eb.bind(os.path.join(sibling_dir, "nope.sock"))
    raise SystemExit("unexpected sibling prefix unix bind allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on sibling bind, got {e}"
finally:
    eb.close()
for target in [sibling_sock, "/private/var/run/mDNSResponder", os.path.join(sock_dir, "escape.sock")]:
    b = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        b.connect(target)
        raise SystemExit("unexpected unix allow: " + target)
    except OSError as e:
        assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on {target}, got {e}"
    finally:
        b.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    u.sendto(b"x", ("127.0.0.1", udp_port))
    raise SystemExit("unexpected udp allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on udp, got {e}"
finally:
    u.close()
ic = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
try:
    ic.sendto(b"\x08\x00\xf7\xff\x00\x00\x00\x00", ("127.0.0.1", 0))
    raise SystemExit("unexpected ICMP sendto allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on ICMP sendto, got {e}"
finally:
    ic.close()
try:
    sy = socket.socket(32, socket.SOCK_DGRAM, 2)  # AF_SYSTEM / SYSPROTO_CONTROL
    sy.close()
    raise SystemExit("unexpected AF_SYSTEM socket allow")
except OSError as e:
    assert e.errno in (errno.EPERM, errno.EACCES), f"expected EPERM/EACCES on AF_SYSTEM, got {e}"
`
	if out, err := exec.Command(SandboxExecBinary, "-f", profilePath, "/usr/bin/python3", "-c", py, sockDir, siblingDir, siblingSock, fmt.Sprintf("%d", udpPort)).CombinedOutput(); err != nil {
		t.Fatalf("Seatbelt unix/udp/icmp/symlink/prefix enforcement check failed: err=%v out=%s", err, out)
	}
}
