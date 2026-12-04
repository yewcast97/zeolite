package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"

	"zeolite/internal/sandbox"
)

// rtentry is the kernel's struct rtentry, as SIOCADDRT takes it.
type rtentry struct {
	_       uint64
	dst     [16]byte
	gateway [16]byte
	genmask [16]byte
	flags   uint16
	_       int16
	_       uint64
	_       uintptr
	metric  int16
	dev     *byte
	mtu     uint64
	window  uint64
	irtt    uint16
}

// openDevice makes the sandbox's TUN device in this namespace, gives it
// the sandbox's address, brings it up, and sends everything the
// namespace sends to it. It uses the kernel's own calls and no other
// program.
func openDevice() (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening /dev/net/tun: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			unix.Close(fd)
		}
	}()

	create, err := unix.NewIfreq(sandbox.TUNDevice)
	if err != nil {
		return nil, fmt.Errorf("naming the device: %w", err)
	}
	create.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, create); err != nil {
		return nil, fmt.Errorf("making the device: %w", err)
	}

	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("a socket to configure the device with: %w", err)
	}
	defer unix.Close(sock)

	address, err := unix.NewIfreq(sandbox.TUNDevice)
	if err != nil {
		return nil, err
	}
	addr := sandbox.SandboxAddress.As4()
	if err := address.SetInet4Addr(addr[:]); err != nil {
		return nil, fmt.Errorf("giving the device its address: %w", err)
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFADDR, address); err != nil {
		return nil, fmt.Errorf("giving the device its address: %w", err)
	}

	mask, err := unix.NewIfreq(sandbox.TUNDevice)
	if err != nil {
		return nil, err
	}
	if err := mask.SetInet4Addr([]byte{255, 255, 255, 255}); err != nil {
		return nil, fmt.Errorf("giving the device its mask: %w", err)
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFNETMASK, mask); err != nil {
		return nil, fmt.Errorf("giving the device its mask: %w", err)
	}

	mtu, err := unix.NewIfreq(sandbox.TUNDevice)
	if err != nil {
		return nil, err
	}
	mtu.SetUint32(sandbox.PacketMTU)
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFMTU, mtu); err != nil {
		return nil, fmt.Errorf("setting the device's MTU: %w", err)
	}

	flags, err := unix.NewIfreq(sandbox.TUNDevice)
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, flags); err != nil {
		return nil, fmt.Errorf("reading the device's flags: %w", err)
	}
	flags.SetUint16(flags.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, flags); err != nil {
		return nil, fmt.Errorf("bringing the device up: %w", err)
	}

	var devName [unix.IFNAMSIZ]byte
	copy(devName[:], sandbox.TUNDevice)
	route := rtentry{flags: unix.RTF_UP, dev: &devName[0]}
	binary.NativeEndian.PutUint16(route.dst[:2], unix.AF_INET)
	binary.NativeEndian.PutUint16(route.genmask[:2], unix.AF_INET)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(sock), uintptr(unix.SIOCADDRT), uintptr(unsafe.Pointer(&route))); errno != 0 {
		return nil, fmt.Errorf("routing the namespace to the device: %w", errno)
	}
	runtime.KeepAlive(&devName)
	runtime.KeepAlive(&route)

	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	ok = true
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}
