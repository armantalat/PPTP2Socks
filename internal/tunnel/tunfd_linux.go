//go:build linux

package tunnel

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"
)

// ReceiveTunFD listens on a Unix domain socket at sockPath and receives
// a single TUN file descriptor passed via SCM_RIGHTS from Android VpnService.
func ReceiveTunFD(ctx context.Context, sockPath string) (*os.File, error) {
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen control sock %s: %w", sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	// Allow the non-root Android app process to connect to this root-owned socket.
	if err := os.Chmod(sockPath, 0666); err != nil {
		return nil, fmt.Errorf("chmod control sock: %w", err)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()

	conn, err := ln.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("accept control sock: %w", err)
	}
	defer conn.Close()

	var buf [16]byte
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf[:], oob)
	if err != nil {
		return nil, fmt.Errorf("read SCM_RIGHTS: %w", err)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse control message: %w", err)
	}
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		if len(fds) > 0 {
			fd := fds[0]
			if err := syscall.SetNonblock(fd, true); err != nil {
				_ = syscall.Close(fd)
				return nil, fmt.Errorf("setnonblock tun fd: %w", err)
			}
			f := os.NewFile(uintptr(fd), "android-tun")
			if f == nil {
				_ = syscall.Close(fd)
				return nil, fmt.Errorf("os.NewFile returned nil for tun fd")
			}
			return f, nil
		}
	}
	return nil, fmt.Errorf("no file descriptor received over control sock")
}
