//go:build darwin

package seatproxy

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// peerUID reads the kernel-authenticated UID from a connected Unix socket via
// Darwin SOL_LOCAL / LOCAL_PEERCRED (struct xucred).
func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred struct {
		Version uint32
		UID     uint32
		GroupsN int16
		Groups  [16]uint32
	}
	size := uint32(unsafe.Sizeof(cred))
	var sockErr syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, sockErr = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1,
			uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&size)), 0)
	})
	if err != nil {
		return 0, err
	}
	if sockErr != 0 {
		return 0, sockErr
	}
	if size != uint32(unsafe.Sizeof(cred)) || cred.Version != 0 || cred.GroupsN < 0 || cred.GroupsN > 16 {
		return 0, fmt.Errorf("seatproxy: invalid darwin peer credentials")
	}
	return cred.UID, nil
}
