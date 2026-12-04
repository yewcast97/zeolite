//go:build linux

package main

import (
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// watchInputHangup calls onHangup when a pipe or socket input's peer
// closes its write end, even while unread bytes sit in the stream
// behind a blocked write to the agent. It exits when stop is closed.
func watchInputHangup(in io.Reader, stop <-chan struct{}, onHangup func()) {
	f, ok := in.(*os.File)
	if !ok {
		return
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return
	}
	var dupFd int
	var dupErr error
	if err := raw.Control(func(fd uintptr) {
		dupFd, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); err != nil || dupErr != nil {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(dupFd, &st); err != nil {
		unix.Close(dupFd)
		return
	}
	kind := st.Mode & unix.S_IFMT
	if kind != unix.S_IFIFO && kind != unix.S_IFSOCK {
		unix.Close(dupFd)
		return
	}
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		unix.Close(dupFd)
		return
	}
	go func() {
		<-stop
		wakeW.Close()
	}()
	go func() {
		defer unix.Close(dupFd)
		defer wakeR.Close()
		fds := []unix.PollFd{
			{Fd: int32(dupFd), Events: unix.POLLRDHUP},
			{Fd: int32(wakeR.Fd()), Events: unix.POLLIN},
		}
		for {
			_, err := unix.Poll(fds, -1)
			if err == syscall.EINTR {
				continue
			}
			if err != nil || fds[1].Revents != 0 {
				return
			}
			if fds[0].Revents&(unix.POLLHUP|unix.POLLRDHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				onHangup()
				return
			}
		}
	}()
}
