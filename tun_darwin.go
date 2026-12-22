// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/surfshark/dausos-core/utils"
	"golang.org/x/sys/unix"
)

const (
	utunHeaderLen = 4
	bufferLen     = 2
	ipV6          = 6
)

type tunnel struct {
	f         *os.File
	sc        syscall.RawConn
	rawFD     int
	ifName    string
	closeOnce sync.Once
	closed    atomic.Bool

	utunV4Hdr [utunHeaderLen]byte
	utunV6Hdr [utunHeaderLen]byte
}

func newNativeTunnel(h *tunHandle, _ string, _ int) (*tunnel, error) {
	dupFD, err := utils.SetupTUN(h.FD)
	if err != nil {
		return nil, err
	}

	f := os.NewFile(uintptr(dupFD), h.IfName)

	sc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()

		return nil, fmt.Errorf("syscall conn: %w", err)
	}

	t := &tunnel{
		f:      f,
		sc:     sc,
		rawFD:  dupFD,
		ifName: h.IfName,
	}

	binary.BigEndian.PutUint32(t.utunV4Hdr[:], uint32(unix.AF_INET))
	binary.BigEndian.PutUint32(t.utunV6Hdr[:], uint32(unix.AF_INET6))

	return t, nil
}

func (t *tunnel) Read(b []byte) (int, error) {
	var hdr [utunHeaderLen]byte
	iovs := [bufferLen][]byte{hdr[:], b}

	return t.work(iovs[:], t.sc.Read, unix.Readv)
}

func (t *tunnel) Write(b []byte) (int, error) {
	hdr := t.utunV4Hdr[:]
	if len(b) > 0 && b[0]>>utunHeaderLen == ipV6 {
		hdr = t.utunV6Hdr[:]
	}

	iovs := [bufferLen][]byte{hdr, b}

	return t.work(iovs[:], t.sc.Write, unix.Writev)
}

func (t *tunnel) Close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		_ = t.f.Close()
	})

	return nil
}

func (t *tunnel) StopReading(_ error) bool {
	return t.closed.Load() || !t.fdAlive()
}

func (t *tunnel) work(
	iovs [][]byte,
	ctrl func(func(fd uintptr) bool) error,
	op func(fd int, iovs [][]byte) (int, error),
) (int, error) {
	var n int
	var operr error

	if err := ctrl(func(fd uintptr) bool {
		n, operr = op(int(fd), iovs)
		return !errors.Is(operr, unix.EAGAIN)
	}); err != nil {
		return 0, err
	}

	if operr != nil {
		return 0, operr
	}

	if n < utunHeaderLen {
		return 0, unix.EINVAL
	}

	return n - utunHeaderLen, nil
}

// fdAlive probes the kernel directly, bypassing Go's poll.FD state,
// which can get stuck reporting "use of closed file" after macOS sleep/wake
// even though the underlying fd and interface are perfectly healthy.
func (t *tunnel) fdAlive() bool {
	if _, err := unix.FcntlInt(uintptr(t.rawFD), unix.F_GETFL, 0); err != nil {
		return false
	}

	if _, err := net.InterfaceByName(t.ifName); err != nil {
		return false
	}

	return true
}
