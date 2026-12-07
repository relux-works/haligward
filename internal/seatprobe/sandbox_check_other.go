//go:build !darwin || !cgo

package seatprobe

import (
	"context"
	"errors"
)

var errSandboxVerifierUnavailable = errors.New("seatprobe: kernel Seatbelt verification requires a darwin build with CGO_ENABLED=1")

func sandboxVerifierAvailable() error {
	return errSandboxVerifierUnavailable
}

func checkProcessSandboxed(_ int) (bool, bool, error) {
	return false, false, errSandboxVerifierUnavailable
}

func queryProcessIdentity(_ int) (ProcessIdentity, error) {
	return ProcessIdentity{}, errSandboxVerifierUnavailable
}

func listProcessesByUID(_ uint32) ([]int, error) {
	return nil, errSandboxVerifierUnavailable
}

func socketPeerIdentity(_ context.Context, _ string, _ uint32) (int, error) {
	return 0, errSandboxVerifierUnavailable
}
