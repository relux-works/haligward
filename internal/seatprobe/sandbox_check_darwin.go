//go:build darwin && cgo

package seatprobe

/*
#include <errno.h>
#include <libproc.h>
#include <stdlib.h>

extern int sandbox_check(int pid, const char *operation, int type, ...);

static int hw_sandbox_check(int pid, const char *operation, int type) {
	return sandbox_check(pid, operation, type);
}

static int hw_proc_bsdinfo(int pid, struct proc_bsdinfo *info) {
	errno = 0;
	return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info, (int)sizeof(*info));
}

static int hw_proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer, int buffersize) {
	errno = 0;
	return proc_listpids(type, typeinfo, buffer, buffersize);
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sandboxCheckNoReport suppresses XNU Sandbox.kext violation logging during
// read-only policy inspection (SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT).
const sandboxCheckNoReport = 0x40000000

func sandboxVerifierAvailable() error { return nil }

// checkProcessSandboxed queries XNU MACF sandbox_check(2) directly in the
// kernel for `pid`:
//   - sandboxed: true when sandbox_check(pid, NULL, 0) == 1
//   - netRestricted: true when sandbox_check(pid, "network-outbound", SANDBOX_CHECK_NO_REPORT) == 1
//
// Returns os.ErrPermission when a non-root caller queries another UID's PID,
// and os.ErrNotExist when `pid` is no longer running.
func checkProcessSandboxed(pid int) (sandboxed bool, netRestricted bool, err error) {
	if pid <= 0 {
		return false, false, fmt.Errorf("invalid pid %d", pid)
	}
	rc, errno := C.hw_sandbox_check(C.int(pid), nil, 0)
	if rc < 0 {
		if errno == syscall.EPERM || errno == syscall.EACCES {
			return false, false, os.ErrPermission
		}
		if errno == syscall.ESRCH {
			return false, false, os.ErrNotExist
		}
		return false, false, fmt.Errorf("sandbox_check(pid=%d): %w", pid, errno)
	}
	if rc == 0 {
		return false, false, nil
	}
	op := C.CString("network-outbound")
	defer C.free(unsafe.Pointer(op))
	nrc, nerrno := C.hw_sandbox_check(C.int(pid), op, C.int(sandboxCheckNoReport))
	if nrc < 0 {
		if nerrno == syscall.EPERM || nerrno == syscall.EACCES {
			return true, false, os.ErrPermission
		}
		if nerrno == syscall.ESRCH {
			return false, false, os.ErrNotExist
		}
		return true, false, fmt.Errorf("sandbox_check(pid=%d, network-outbound): %w", pid, nerrno)
	}
	return true, nrc == 1, nil
}

// queryProcessIdentity reads kernel proc_bsdinfo for pid so callers can verify
// effective/real/saved UID ownership, parent PID lineage, and start time
// (defeating PID reuse). On Darwin, proc_pidinfo returns 0 on error (setting
// errno) or a short byte count; EPERM/EACCES is checked before ESRCH.
func queryProcessIdentity(pid int) (ProcessIdentity, error) {
	if pid <= 0 {
		return ProcessIdentity{}, fmt.Errorf("invalid pid %d", pid)
	}
	var info C.struct_proc_bsdinfo
	want := int(unsafe.Sizeof(info))
	n, errno := C.hw_proc_bsdinfo(C.int(pid), &info)
	if int(n) < want {
		if errno == syscall.EPERM || errno == syscall.EACCES {
			return ProcessIdentity{}, os.ErrPermission
		}
		if errno == syscall.ESRCH {
			return ProcessIdentity{}, os.ErrNotExist
		}
		if n <= 0 && errno != nil {
			return ProcessIdentity{}, fmt.Errorf("proc_pidinfo(pid=%d): %w", pid, errno)
		}
		return ProcessIdentity{}, fmt.Errorf("proc_pidinfo(pid=%d): short read %d < %d", pid, int(n), want)
	}
	return ProcessIdentity{
		PID:       pid,
		PPID:      int(info.pbi_ppid),
		UID:       uint32(info.pbi_uid),
		RUID:      uint32(info.pbi_ruid),
		SVUID:     uint32(info.pbi_svuid),
		StartSec:  uint64(info.pbi_start_tvsec),
		StartUsec: uint64(info.pbi_start_tvusec),
	}, nil
}

func listPIDsByType(kind C.uint32_t, uid uint32) ([]int, error) {
	pidSize := int(unsafe.Sizeof(C.int(0)))
	bytesNeeded, errno := C.hw_proc_listpids(kind, C.uint32_t(uid), nil, 0)
	if bytesNeeded < 0 || (bytesNeeded == 0 && errno != nil && errno != syscall.Errno(0)) {
		return nil, fmt.Errorf("seatprobe: proc_listpids(type=%d, uid=%d) size query failed: %v", kind, uid, errno)
	}
	if bytesNeeded == 0 {
		return nil, nil
	}
	capPIDs := int(bytesNeeded)/pidSize + 256
	var buf []C.int
	var count int
	for attempt := 0; attempt < 5; attempt++ {
		buf = make([]C.int, capPIDs)
		nBytes, lerrno := C.hw_proc_listpids(kind, C.uint32_t(uid), unsafe.Pointer(&buf[0]), C.int(len(buf)*pidSize))
		if nBytes < 0 || (nBytes == 0 && lerrno != nil && lerrno != syscall.Errno(0)) {
			return nil, fmt.Errorf("seatprobe: proc_listpids(type=%d, uid=%d) failed: %v", kind, uid, lerrno)
		}
		if int(nBytes)%pidSize != 0 {
			return nil, fmt.Errorf("seatprobe: proc_listpids(type=%d, uid=%d) returned unaligned byte count %d", kind, uid, int(nBytes))
		}
		count = int(nBytes) / pidSize
		if count < len(buf) {
			break
		}
		if attempt == 4 {
			return nil, fmt.Errorf("seatprobe: proc_listpids(type=%d, uid=%d) buffer remained saturated after retries", kind, uid)
		}
		capPIDs *= 2
	}
	out := make([]int, 0, count)
	for _, cpid := range buf[:count] {
		if cpid > 0 {
			out = append(out, int(cpid))
		}
	}
	return out, nil
}

// listProcessesByUID enumerates all live kernel PIDs matching uid across both
// effective UID (PROC_UID_ONLY) and real UID (PROC_RUID_ONLY) via XNU libproc.
// Using kernel-filtered UID queries avoids EPERM on SIP-protected root daemons
// while retrying saturated buffers and failing closed on non-ESRCH errors.
func listProcessesByUID(uid uint32) ([]int, error) {
	if uid == 0 {
		return nil, errors.New("seatprobe: refusing to enumerate root uid 0")
	}
	ePIDs, err := listPIDsByType(C.PROC_UID_ONLY, uid)
	if err != nil {
		return nil, err
	}
	rPIDs, err := listPIDsByType(C.PROC_RUID_ONLY, uid)
	if err != nil {
		return nil, err
	}
	all := append(ePIDs, rPIDs...)
	slices.Sort(all)
	return slices.Compact(all), nil
}

// socketPeerIdentity connects to a listening AF_UNIX stream socket and
// authenticates XNU kernel LOCAL_PEERCRED and LOCAL_PEERPID fail-closed.
func socketPeerIdentity(ctx context.Context, path string, expectedUID uint32) (int, error) {
	conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "unix", path)
	if err != nil {
		return 0, fmt.Errorf("authenticating host socket %s peer: %w", path, err)
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("host socket %s is not a UnixConn", path)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("acquiring raw fd for host socket %s: %w", path, err)
	}
	var (
		peerPID  int
		queryErr error
	)
	if ctrlErr := rc.Control(func(fd uintptr) {
		cred, cerr := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if cerr != nil {
			queryErr = fmt.Errorf("host socket %s LOCAL_PEERCRED failed: %w", path, cerr)
			return
		}
		if expectedUID > 0 && cred.Uid != expectedUID {
			queryErr = fmt.Errorf("host socket %s peer uid %d differs from seat uid %d", path, cred.Uid, expectedUID)
			return
		}
		pid, perr := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if perr != nil || pid <= 0 {
			queryErr = fmt.Errorf("host socket %s LOCAL_PEERPID failed: %v", path, perr)
			return
		}
		peerPID = pid
	}); ctrlErr != nil {
		return 0, fmt.Errorf("host socket %s control query failed: %w", path, ctrlErr)
	}
	if queryErr != nil {
		return 0, queryErr
	}
	return peerPID, nil
}
