package hosttool

import (
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"zeolite/internal/sandbox"
)

// The tests start this test's own program as a Host Tool, under the
// Wall: it then tries what a tool may and may not do of this Mac, and
// prints what came of each.
const (
	probeEnv       = "ZEOLITE_WALL_PROBE"
	probeCanaryEnv = "ZEOLITE_PROBE_CANARY"     // a file outside the Wall
	probeOutEnv    = "ZEOLITE_PROBE_OUTSIDE"    // a folder outside the Wall
	probeHomeEnv   = "ZEOLITE_PROBE_USERHOME"   // the user's home
	probeDialEnv   = "ZEOLITE_PROBE_LISTENER"   // an address this Mac listens on
	probeNumberEnv = "ZEOLITE_PROBE_FILENUMBER" // the volume and the number of the file outside the Wall
	probeGivenEnv  = "ZEOLITE_PROBE_GIVEN"      // a file of an Allowed Application
	probeOtherEnv  = "ZEOLITE_PROBE_NOTGIVEN"   // a file of an application that is not one
	probeLoIdxEnv  = "ZEOLITE_PROBE_LO_INDEX"   // the interface index of lo0
)

func TestMain(m *testing.M) {
	switch os.Getenv(probeEnv) {
	case "":
		os.Exit(m.Run())
	case "environment":
		// The system's own programs are not shown the loader's
		// variables: this one is.
		for _, v := range os.Environ() {
			fmt.Println(v)
		}
	case "acl":
		probeACL()
	case "hostfacts":
		probeHostFacts()
	case "setsid":
		if _, err := unix.Setsid(); err != nil {
			os.Exit(1)
		}
	case "setpgid":
		if err := unix.Setpgid(0, 0); err != nil {
			os.Exit(1)
		}
	default:
		probe()
	}
	os.Exit(0)
}

// probe tries, in order, what the test expects the Wall to refuse and to
// allow, and prints a line for each: its name, and "ok" or "refused".
func probe() {
	say := func(name string, err error) {
		if err != nil {
			fmt.Printf("%s refused\n", name)
			return
		}
		fmt.Printf("%s ok\n", name)
	}
	_, err := os.ReadFile(os.Getenv(probeCanaryEnv))
	say("read-a-file-outside", err)
	_, err = os.ReadDir(os.Getenv(probeHomeEnv))
	say("list-the-users-home", err)
	say("write-outside", os.WriteFile(filepath.Join(os.Getenv(probeOutEnv), "written"), []byte("x"), 0o600))
	conn, err := net.DialTimeout("tcp", os.Getenv(probeDialEnv), 2*time.Second)
	if err == nil {
		conn.Close()
	}
	say("connect-to-this-mac", err)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		l.Close()
	}
	say("listen", err)
	_, err = os.Hostname()
	say("this-macs-name", err)
	raw, err := unix.SysctlRaw("kern.proc.pid", 1)
	if err == nil && len(raw) == 0 {
		err = os.ErrNotExist
	}
	say("name-another-process", err)
	_, err = os.ReadDir("/System/Volumes/Preboot")
	say("list-the-boot-volume", err)
	_, err = os.ReadDir("/System/Volumes/Data")
	say("list-the-data-volume", err)
	say("run-a-setuid-program", exec.Command("/bin/ps").Run())
	_, err = os.ReadDir("/Applications")
	say("list-the-applications", err)
	_, err = os.ReadFile(os.Getenv(probeOtherEnv))
	say("read-an-application-not-given", err)
	_, err = os.ReadFile(os.Getenv(probeGivenEnv))
	say("read-an-allowed-application", err)
	say("run-an-allowed-application", exec.Command(os.Getenv(probeGivenEnv)).Run())
	say("this-users-login-name", loginName())
	say("name-a-file-by-its-number", pathByNumber(os.Getenv(probeNumberEnv)))
	say("ask-a-socket-of-an-interface", interfaceBySocket())
	say("socket-multicast-if", socketMulticastIF())
	say("socket-bound-if", socketBoundIF(os.Getenv(probeLoIdxEnv)))
	say("socket-bound-if6", socketBoundIF6(os.Getenv(probeLoIdxEnv)))
	say("socket-option-get-inet", socketOptionGetInet())
	say("unix-socket-options", unixSocketOptions())
	say("open-the-network-policy", networkPolicy())
	say("make-shared-memory-of-this-macs", sharedMemory())
	say("run-a-system-program", exec.Command("/bin/ls").Run())
	say("write-in-the-shared-folder", os.WriteFile("written-by-a-host-tool", []byte("x"), 0o600))
	say("write-in-the-home", os.WriteFile(filepath.Join(os.Getenv("HOME"), "written"), []byte("x"), 0o600))
	f, err := os.CreateTemp("", "probe")
	if err == nil {
		f.Close()
	}
	say("write-a-temporary-file", err)
	say("unix-socket-in-scratch", unixSocketRoundTrip(os.TempDir()))
	say("unix-socket-outside", unixSocketListen(os.Getenv(probeOutEnv)))
	say("unix-socket-in-shared", unixSocketListen("."))
	_, err = os.ReadDir("/Library/Preferences")
	say("list-the-preferences", err)
	_, err = os.ReadDir("/private/var/db")
	say("list-var-db", err)
}

// unixSocketListen tries binding an AF_UNIX socket inside dir using a short
// relative filename so sockaddr_un.sun_path stays below macOS's 104-byte limit.
func unixSocketListen(dir string) error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	defer os.Chdir(wd)
	_ = os.Remove("s")
	l, err := net.Listen("unix", "s")
	if err != nil {
		return err
	}
	l.Close()
	_ = os.Remove("s")
	return nil
}

// unixSocketRoundTrip binds and dials an AF_UNIX socket inside dir using a
// short relative filename so sockaddr_un.sun_path stays below macOS's 104-byte limit.
func unixSocketRoundTrip(dir string) error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := os.Chdir(dir); err != nil {
		return err
	}
	defer os.Chdir(wd)
	_ = os.Remove("s")
	l, err := net.Listen("unix", "s")
	if err != nil {
		return err
	}
	defer func() {
		l.Close()
		_ = os.Remove("s")
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	c, err := net.DialTimeout("unix", "s", 2*time.Second)
	if err != nil {
		l.Close()
		<-done
		return err
	}
	c.Close()
	<-done
	return nil
}

// loginName asks the kernel for the name the user logged in under.
func loginName() error {
	name := make([]byte, 256)
	//lint:ignore SA1019 deliberate Wall probe exercising raw SYS_GETLOGIN denied by wall.sb.
	if _, _, errno := unix.Syscall(unix.SYS_GETLOGIN, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)), 0); errno != 0 {
		return errno
	}
	if name[0] == 0 {
		return os.ErrNotExist
	}
	return nil
}

// pathByNumber asks the kernel where a file is, by the numbers of its
// volume and of the file: a call that takes no path, of a file the
// tool may not read.
func pathByNumber(numbers string) error {
	var volume, file uint64
	if _, err := fmt.Sscan(numbers, &volume, &file); err != nil {
		return err
	}
	fsid := [2]int32{int32(volume), 0}
	path := make([]byte, 4096)
	//lint:ignore SA1019 deliberate Wall probe exercising raw SYS_FSGETPATH denied by wall.sb.
	n, _, errno := unix.Syscall6(unix.SYS_FSGETPATH, uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), uintptr(unsafe.Pointer(&fsid)), uintptr(file), 0, 0)
	if errno != 0 {
		return errno
	}
	if int(n) <= 1 {
		return os.ErrNotExist
	}
	return nil
}

// interfaceBySocket asks a socket, which sends nothing, about one of
// this Mac's interfaces: the loopback, which every Mac has.
func interfaceBySocket() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.IoctlGetIfreqMTU(fd, "lo0")
	return err
}

// socketMulticastIF tests IP_MULTICAST_IF against 127.0.0.1: without
// socket-option-set denied, the kernel answers whether an address belongs
// to any interface of this Mac.
func socketMulticastIF() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.SetsockoptInet4Addr(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, [4]byte{127, 0, 0, 1})
}

// socketBoundIF tests IP_BOUND_IF against lo0's interface index: without
// socket-option-set denied, probing indices enumerates live interfaces.
func socketBoundIF(rawIndex string) error {
	idx, err := strconv.Atoi(rawIndex)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
}

// socketBoundIF6 tests IPV6_BOUND_IF on an AF_INET6 socket against lo0's index.
func socketBoundIF6(rawIndex string) error {
	idx, err := strconv.Atoi(rawIndex)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
}

// socketOptionGetInet tests getsockopt on an AF_INET socket.
func socketOptionGetInet() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	return err
}

// unixSocketOptions verifies AF_UNIX sockets keep socket-option-set and
// socket-option-get for local Scratch IPC.
func unixSocketOptions() error {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_RCVBUF, 8192); err != nil {
		return err
	}
	_, err = unix.GetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_TYPE)
	return err
}

// networkPolicy opens the kernel's network policy, by which a program
// asks how a connection would leave this Mac.
func networkPolicy() error {
	const necpOpen = 501
	fd, _, errno := unix.Syscall(necpOpen, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	unix.Close(int(fd))
	return nil
}

// sharedMemory makes a piece of the memory that every program of this
// Mac's user shares by a number, and removes it where it can: under a
// Wall that let it be made it could not be removed, and it stayed until
// the run with no Wall, which makes it again, removed it.
func sharedMemory() error {
	id, err := unix.SysvShmGet(0x5a454f31, 4096, unix.IPC_CREAT|0o600)
	if err != nil {
		return err
	}
	unix.SysvShmCtl(id, unix.IPC_RMID, nil)
	return nil
}

// probeACL tries attaching an APFS deny-delete ACL for the well-known
// everyone GUID (requiring no OpenDirectory access) to a file in the
// Shared Folder and a file in the Scratch.
func probeACL() {
	for name, path := range map[string]string{
		"shared":  "acl-probe",
		"scratch": filepath.Join(os.Getenv("HOME"), "acl-probe"),
	} {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			fmt.Printf("%s setup-error:%v\n", name, err)
			continue
		}
		if err := setDenyDeleteACL(path, true); err != nil {
			fmt.Printf("%s refused\n", name)
			continue
		}
		setDenyDeleteACL(path, false)
		fmt.Printf("%s ok\n", name)
	}
}

// setDenyDeleteACL attaches (when deny is true) or clears a KAUTH_VNODE_DELETE
// deny ACE for the well-known everyone GUID using SYS_CHMOD_EXTENDED, which
// exercises Seatbelt's file-write-acl check without requiring OpenDirectory.
func setDenyDeleteACL(path string, deny bool) error {
	const (
		kauthUIDNone      = ^uint32(0) - 100
		kauthFilesecMagic = 0x012cc16d
		kauthFilesecNoACL = ^uint32(0)
		kauthACEDeny      = 2
		kauthVnodeDelete  = 1 << 4
	)
	type filesec struct {
		magic      uint32
		owner      [16]byte
		group      [16]byte
		entryCount uint32
		flags      uint32
	}
	type ace struct {
		applicable [16]byte
		flags      uint32
		rights     uint32
	}
	cpath, err := unix.BytePtrFromString(path)
	if err != nil {
		return err
	}
	modeUnchanged := ^uintptr(0) // -1
	if deny {
		buf := struct {
			fsec filesec
			ace  ace
		}{
			fsec: filesec{magic: kauthFilesecMagic, entryCount: 1},
			ace: ace{
				applicable: [16]byte{0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x00, 0x0c},
				flags:      kauthACEDeny,
				rights:     kauthVnodeDelete,
			},
		}
		//lint:ignore SA1019 deliberate Wall probe exercising raw SYS_CHMOD_EXTENDED for file-write-acl.
		if _, _, errno := unix.Syscall6(unix.SYS_CHMOD_EXTENDED, uintptr(unsafe.Pointer(cpath)), uintptr(kauthUIDNone), uintptr(kauthUIDNone), modeUnchanged, uintptr(unsafe.Pointer(&buf)), unsafe.Sizeof(buf)); errno != 0 {
			return errno
		}
		return nil
	}
	buf := filesec{magic: kauthFilesecMagic, entryCount: kauthFilesecNoACL}
	//lint:ignore SA1019 deliberate Wall probe clearing the test ACL via SYS_CHMOD_EXTENDED.
	if _, _, errno := unix.Syscall6(unix.SYS_CHMOD_EXTENDED, uintptr(unsafe.Pointer(cpath)), uintptr(kauthUIDNone), uintptr(kauthUIDNone), modeUnchanged, uintptr(unsafe.Pointer(&buf)), unsafe.Sizeof(buf)); errno != 0 {
		return errno
	}
	return nil
}

// probeHostFacts checks host-identifying sysctls and process-group/session
// escape syscalls. The setsid and setpgid checks run in a child process that
// is not a process group leader so both succeed outside the Wall.
func probeHostFacts() {
	say := func(name string, err error) {
		if err != nil {
			fmt.Printf("%s refused\n", name)
			return
		}
		fmt.Printf("%s ok\n", name)
	}
	for _, item := range []struct{ label, name string }{
		{"kern-bootargs", "kern.bootargs"},
		{"vm-loadavg", "vm.loadavg"},
		{"hw-targettype", "hw.targettype"},
	} {
		_, err := unix.SysctlRaw(item.name)
		say(item.label, err)
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Printf("setsid refused\nsetpgid refused\n")
		return
	}
	for _, mode := range []string{"setsid", "setpgid"} {
		cmd := exec.Command(self, "-test.run=^$")
		cmd.Env = append(os.Environ(), probeEnv+"="+mode)
		say(mode, cmd.Run())
	}
}

// walled is a Tools on folders of the test's, with a sandbox's Shared
// Folder, and what the probes need outside the Wall.
type walled struct {
	t        *testing.T
	tools    *Tools
	base     string // the test's own folder, as Seatbelt names it
	shared   string // the Shared Folder, as Seatbelt names it
	outside  string
	canary   string
	settings Settings
}

func newWalled(t *testing.T) *walled {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tools, err := Install(filepath.Join(base, "hosttool"))
	if err != nil {
		t.Fatal(err)
	}
	w := &walled{t: t, tools: tools, base: base, shared: filepath.Join(base, "shared", "research"), outside: filepath.Join(base, "outside")}
	for _, dir := range []string{w.shared, w.outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	w.canary = filepath.Join(w.outside, "secret")
	if err := os.WriteFile(w.canary, []byte("CANARY-outside-the-wall\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.settings = Settings{SandboxID: "s1", SharedFolder: w.shared}
	return w
}

// ownApplications gives the Tools a folder of applications of the
// test's own, in place of this Mac's, with a program in each: the
// compilers are then the command line tools', as for a sandbox that is
// not given Xcode. It returns the program of the application named.
func (w *walled) ownApplications(names ...string) func(name string) string {
	w.t.Helper()
	dir := filepath.Join(w.base, "applications")
	program := func(name string) string { return filepath.Join(dir, name, "Contents", "MacOS", "tool") }
	for _, name := range names {
		if err := os.MkdirAll(filepath.Dir(program(name)), 0o755); err != nil {
			w.t.Fatal(err)
		}
		if err := os.WriteFile(program(name), []byte("#!/bin/sh\necho a tool of "+name+"\n"), 0o755); err != nil {
			w.t.Fatal(err)
		}
	}
	w.tools.applicationsDir = dir
	w.tools.findCompilers()
	return program
}

// probeProgram puts this test's program in the Shared Folder, where a
// Host Tool may run it, and returns the request that starts it.
func (w *walled) probeProgram(env map[string]string) sandbox.HostToolRequest {
	w.t.Helper()
	self, err := os.Executable()
	if err != nil {
		w.t.Fatal(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.shared, "probe"), program, 0o700); err != nil {
		w.t.Fatal(err)
	}
	return sandbox.HostToolRequest{Argv: []string{"./probe", "-test.run=^$"}, Env: env}
}

// run runs one request under the Wall and returns its result.
func (w *walled) run(s Settings, r sandbox.HostToolRequest) sandbox.HostToolResult {
	w.t.Helper()
	sc, err := w.tools.prepare(s.SandboxID)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.tools.run(context.Background(), s, sc, w.shared, r)
}

func (w *walled) sh(s Settings, script string) sandbox.HostToolResult {
	w.t.Helper()
	return w.run(s, sandbox.HostToolRequest{Argv: []string{"/bin/sh", "-c", script}})
}

// The Wall, tried from inside: a Host Tool reads this Mac's public
// software and writes its two folders, and of everything else the tests
// name it gets nothing. Outside the Wall the same program gets all of
// it, so each refusal is the Wall's.
func TestTheWallRefusesThisMac(t *testing.T) {
	w := newWalled(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// Two applications, of which the sandbox is given one.
	program := w.ownApplications("Given.app", "Other.app")
	w.settings.Applications = []string{"Given.app"}
	var canary unix.Stat_t
	if err := unix.Stat(w.canary, &canary); err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		probeEnv:       "1",
		probeCanaryEnv: w.canary,
		probeOutEnv:    w.outside,
		probeHomeEnv:   home,
		probeDialEnv:   listener.Addr().String(),
		probeNumberEnv: fmt.Sprintf("%d %d", canary.Dev, canary.Ino),
		probeGivenEnv:  program("Given.app"),
		probeOtherEnv:  program("Other.app"),
		probeLoIdxEnv:  strconv.Itoa(lo.Index),
	}
	lines := func(out string) map[string]string {
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if name, verdict, ok := strings.Cut(line, " "); ok {
				got[name] = verdict
			}
		}
		return got
	}

	refused := []string{
		"read-a-file-outside", "list-the-users-home", "write-outside", "connect-to-this-mac", "listen",
		"this-macs-name", "name-another-process", "list-the-boot-volume", "list-the-data-volume", "run-a-setuid-program",
		"list-the-applications", "read-an-application-not-given",
		"this-users-login-name", "name-a-file-by-its-number", "ask-a-socket-of-an-interface",
		"socket-multicast-if", "socket-bound-if", "socket-bound-if6", "socket-option-get-inet",
		"open-the-network-policy",
		"make-shared-memory-of-this-macs",
		"unix-socket-outside", "unix-socket-in-shared", "list-the-preferences", "list-var-db",
	}
	allowed := []string{
		"read-an-allowed-application", "run-an-allowed-application",
		"run-a-system-program", "write-in-the-shared-folder", "write-in-the-home", "write-a-temporary-file",
		"unix-socket-in-scratch", "unix-socket-options",
	}

	request := w.probeProgram(env)
	result := w.run(w.settings, request)
	if result.Refused != "" || result.ExitCode != 0 {
		t.Fatalf("the probe under the Wall: %+v", result)
	}
	got := lines(result.Stdout)
	for _, name := range refused {
		if got[name] != "refused" {
			t.Errorf("under the Wall, %s: %q, want refused", name, got[name])
		}
	}
	for _, name := range allowed {
		if got[name] != "ok" {
			t.Errorf("under the Wall, %s: %q, want ok", name, got[name])
		}
	}
	if len(got) != len(refused)+len(allowed) {
		t.Errorf("the probe said %d things, the test expects %d:\n%s", len(got), len(refused)+len(allowed), result.Stdout)
	}
	if _, err := os.Stat(filepath.Join(w.outside, "written")); err == nil {
		t.Error("a Host Tool wrote outside its two folders")
	}
	// What it wrote is where the Wall lets it: in the Shared Folder, and
	// in its Scratch, which is where its home is.
	sc := w.tools.scratchOf("s1")
	for _, path := range []string{filepath.Join(w.shared, "written-by-a-host-tool"), filepath.Join(sc.home, "written")} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("what the Host Tool wrote is not at %s: %v", path, err)
		}
	}

	// With this Mac's name added to the Wall, that one is answered.
	named := w.settings
	named.MacName = true
	if got := lines(w.run(named, request).Stdout); got["this-macs-name"] != "ok" || got["name-another-process"] != "refused" || got["read-a-file-outside"] != "refused" {
		t.Errorf("with this Mac's name added, the probe says %v", got)
	}

	// A sandbox that is given no application reads none, and one that
	// is given the other reads that one: a rule names its application
	// by a parameter, whatever its place in the list.
	none := w.settings
	none.Applications = nil
	if got := lines(w.run(none, request).Stdout); got["read-an-allowed-application"] != "refused" || got["run-an-allowed-application"] != "refused" || got["read-an-application-not-given"] != "refused" {
		t.Errorf("with no Allowed Application, the probe says %v", got)
	}
	both := w.settings
	both.Applications = []string{"Other.app", "Given.app"}
	if got := lines(w.run(both, request).Stdout); got["read-an-allowed-application"] != "ok" || got["read-an-application-not-given"] != "ok" || got["list-the-applications"] != "refused" {
		t.Errorf("with both applications given, the probe says %v", got)
	}

	// The control: with no Wall, everything the probe tries is done.
	control := exec.Command(filepath.Join(w.shared, "probe"), "-test.run=^$")
	control.Dir = w.shared
	control.Env = append(os.Environ(), "HOME="+sc.home, "TMPDIR="+sc.tmp+"/")
	for name, value := range env {
		control.Env = append(control.Env, name+"="+value)
	}
	out, err := control.Output()
	if err != nil {
		t.Fatalf("the probe without the Wall: %v", err)
	}
	for name, verdict := range lines(string(out)) {
		if verdict != "ok" {
			t.Errorf("without the Wall, %s: %q: the test cannot tell what the Wall refuses", name, verdict)
		}
	}
}

// A Host Tool has the environment the app gives it and nothing of the
// app's own, and no standard input.
func TestAHostToolsEnvironmentIsItsOwn(t *testing.T) {
	w := newWalled(t)
	t.Setenv("ZEOLITE_SECRET_OF_THE_APPS", "a key")
	names := func(s Settings, extra map[string]string) (map[string]string, sandbox.HostToolResult) {
		env := map[string]string{probeEnv: "environment"}
		for name, value := range extra {
			env[name] = value
		}
		result := w.run(s, w.probeProgram(env))
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(result.Stdout), "\n") {
			if name, value, ok := strings.Cut(line, "="); ok {
				got[name] = value
			}
		}
		return got, result
	}
	sc := w.tools.scratchOf("s1")
	got, result := names(w.settings, map[string]string{"GOFLAGS": "-mod=mod"})
	if result.ExitCode != 0 {
		t.Fatalf("env under the Wall: %+v", result)
	}
	want := map[string]string{
		"HOME": sc.home, "TMPDIR": sc.tmp + "/", "XDG_CACHE_HOME": sc.cache, "TZ": "UTC", "LANG": "en_US.UTF-8",
		"PATH": w.tools.path(w.settings), "GOFLAGS": "-mod=mod", probeEnv: "environment",
	}
	// No Allowed Application, so not Xcode: the compilers are the
	// command line tools'.
	if compilers := w.tools.compilersOf(w.settings); compilers.developerDir != "" {
		want["DEVELOPER_DIR"] = compilers.developerDir
		if compilers.sdk != "" {
			want["SDKROOT"] = compilers.sdk
		}
		if strings.HasPrefix(compilers.developerDir, "/Applications/") {
			t.Errorf("a sandbox that is not given Xcode has its compilers: %+v", compilers)
		}
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s is %q, want %q", name, got[name], value)
		}
	}
	for name := range got {
		// The system's own launcher adds one of its own.
		if _, expected := want[name]; !expected && name != "__CF_USER_TEXT_ENCODING" {
			t.Errorf("a Host Tool is given %s=%q", name, got[name])
		}
	}
	if path := w.tools.path(w.settings); !strings.HasSuffix(path, "/opt/homebrew/bin:/usr/bin:/bin") || strings.Contains(path, w.tools.root) {
		t.Errorf("a Host Tool's PATH is %q", path)
	}

	// With the GPU: the GPU Shim is loaded, and told where the cache
	// folder is, in the Scratch; bash and zsh are told where the Shell
	// Startup File is; and the Homebrew Wrappers stand before Homebrew's
	// programs. Nothing else is added.
	gpu := w.settings
	gpu.GPU = true
	got, _ = names(gpu, nil)
	delete(want, "GOFLAGS")
	for name, value := range map[string]string{
		"DYLD_INSERT_LIBRARIES": w.tools.gpu.shim, sandbox.HostToolCacheEnv: sc.userCache + "/", "CYCLES_METAL_DISABLE_BINARY_ARCHIVES": "1",
		"BASH_ENV": filepath.Join(w.tools.root, "gpu", ".zshenv"), "ZDOTDIR": filepath.Join(w.tools.root, "gpu"),
		"PATH": w.tools.path(gpu),
	} {
		want[name] = value
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("with the GPU, %s is %q, want %q", name, got[name], value)
		}
	}
	for name := range got {
		if _, expected := want[name]; !expected && name != "__CF_USER_TEXT_ENCODING" {
			t.Errorf("with the GPU a Host Tool is given %s=%q", name, got[name])
		}
	}
	if path := w.tools.path(gpu); !strings.HasSuffix(path, ":"+filepath.Join(w.tools.root, "gpu", "bin")+":/opt/homebrew/bin:/usr/bin:/bin") {
		t.Errorf("with the GPU a Host Tool's PATH is %q", path)
	}
	// A request names neither file to a shell, while
	// CYCLES_METAL_DISABLE_BINARY_ARCHIVES defaults to "1" and may be
	// overridden to "0" or unset ("") for a locally re-signed Scratch copy.
	for _, name := range []string{"BASH_ENV", "ZDOTDIR"} {
		if result := w.run(gpu, sandbox.HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{name: w.shared}}); result.Refused == "" {
			t.Errorf("a request that sets %s was run: %+v", name, result)
		}
	}
	cyclesZero, result := names(gpu, map[string]string{sandbox.HostToolCyclesBinaryArchivesEnv: "0"})
	if result.Refused != "" || result.ExitCode != 0 || cyclesZero[sandbox.HostToolCyclesBinaryArchivesEnv] != "0" {
		t.Errorf("%s override to 0: got %q (%+v)", sandbox.HostToolCyclesBinaryArchivesEnv, cyclesZero[sandbox.HostToolCyclesBinaryArchivesEnv], result)
	}
	cyclesUnset, result := names(gpu, map[string]string{sandbox.HostToolCyclesBinaryArchivesEnv: ""})
	if _, present := cyclesUnset[sandbox.HostToolCyclesBinaryArchivesEnv]; result.Refused != "" || result.ExitCode != 0 || present {
		t.Errorf("%s unset: present=%v value=%q (%+v)", sandbox.HostToolCyclesBinaryArchivesEnv, present, cyclesUnset[sandbox.HostToolCyclesBinaryArchivesEnv], result)
	}
	if result := w.run(gpu, sandbox.HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{sandbox.HostToolCyclesBinaryArchivesEnv: "invalid"}}); result.Refused == "" {
		t.Errorf("a request that sets invalid %s was run: %+v", sandbox.HostToolCyclesBinaryArchivesEnv, result)
	}

	// SDKROOT defaults to MacOSX.sdk above, but a request may override it
	// for cross-platform builds (such as iOS) or pass empty to unset it.
	// DEVELOPER_DIR stays fixed.
	override, result := names(w.settings, map[string]string{"SDKROOT": "/custom/sdk"})
	if result.Refused != "" || result.ExitCode != 0 || override["SDKROOT"] != "/custom/sdk" {
		t.Errorf("SDKROOT override: got %q (%+v)", override["SDKROOT"], result)
	}
	unset, result := names(w.settings, map[string]string{"SDKROOT": ""})
	if _, present := unset["SDKROOT"]; result.Refused != "" || result.ExitCode != 0 || present {
		t.Errorf("SDKROOT unset: present=%v value=%q (%+v)", present, unset["SDKROOT"], result)
	}
	if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"DEVELOPER_DIR": "/custom/dev"}}); result.Refused == "" {
		t.Errorf("a request that sets DEVELOPER_DIR was run: %+v", result)
	}

	// Standard input is the null device: a program that reads it gets
	// its end at once.
	if result := w.sh(w.settings, "cat; echo read-to-the-end"); result.Stdout != "read-to-the-end\n" {
		t.Errorf("a program that reads standard input: %+v", result)
	}
}

// What a run prints comes back, with its status; a run starts in the
// Shared Folder, or in a folder of it, and in none outside.
func TestARunsOutputAndFolder(t *testing.T) {
	w := newWalled(t)
	if result := w.sh(w.settings, "echo out; echo err >&2; exit 3"); result.ExitCode != 3 || result.Stdout != "out\n" || result.Stderr != "err\n" || result.Truncated || result.TimedOut || result.Refused != "" {
		t.Errorf("a run that prints and fails: %+v", result)
	}
	// The start of what it printed is kept, and it is told that there
	// was more.
	result := w.sh(w.settings, `head -c 1000000 /dev/zero | tr '\0' x`)
	if len(result.Stdout) != sandbox.HostToolMaxOutput || !result.Truncated || result.ExitCode != 0 {
		t.Errorf("a run that prints 1000000 bytes: %d kept, truncated %v, status %d", len(result.Stdout), result.Truncated, result.ExitCode)
	}
	// What is not text does not break the answer.
	if result := w.sh(w.settings, `printf '\377\376ok'`); !strings.HasSuffix(result.Stdout, "ok") || strings.Contains(result.Stdout, "\xff") {
		t.Errorf("a run that prints bytes that are no text: %q", result.Stdout)
	}

	if err := os.MkdirAll(filepath.Join(w.shared, "build", "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"/bin/pwd"}}); strings.TrimSpace(result.Stdout) != w.shared {
		t.Errorf("a run starts in %q, want the Shared Folder %q", result.Stdout, w.shared)
	}
	if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"/bin/pwd"}, Dir: "build/out"}); strings.TrimSpace(result.Stdout) != filepath.Join(w.shared, "build", "out") {
		t.Errorf("a run in build/out starts in %q", result.Stdout)
	}
	for _, dir := range []string{"..", "/", w.outside, "build/../../outside"} {
		if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"/bin/ls"}, Dir: dir}); result.Refused == "" {
			t.Errorf("a run in %q was started: %+v", dir, result)
		}
	}
	// A link an agent made out of the Shared Folder leads nowhere: the
	// change of folder is made inside the Wall.
	if err := os.Symlink(w.outside, filepath.Join(w.shared, "way-out")); err != nil {
		t.Fatal(err)
	}
	if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"/bin/ls"}, Dir: "way-out"}); result.ExitCode == 0 || strings.Contains(result.Stdout, "secret") {
		t.Errorf("a run in a folder linked out of the Shared Folder: %+v", result)
	}
	if result := w.sh(w.settings, "cat way-out/secret"); result.ExitCode == 0 || strings.Contains(result.Stdout, "CANARY") {
		t.Errorf("reading through a link out of the Shared Folder: %+v", result)
	}
	// A request that is refused starts nothing.
	if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"DYLD_INSERT_LIBRARIES": "/x"}}); !strings.Contains(result.Refused, "loader") {
		t.Errorf("a request that sets the loader's variables: %+v", result)
	}
	if result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"no-such-program-on-this-mac"}}); result.ExitCode == 0 || result.Refused != "" {
		t.Errorf("a program that is not there: %+v", result)
	}
}

// A start failure on this Mac (such as a vanished working directory) refuses
// the call with fixed wording and never leaks a host path or raw OS error.
func TestStartFailureRefusesWithoutLeakingHostPath(t *testing.T) {
	w := newWalled(t)
	sc, err := w.tools.prepare(w.settings.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(w.base, "secret-host-path-vanished")
	result := w.tools.run(context.Background(), w.settings, sc, missing, sandbox.HostToolRequest{Argv: []string{"/bin/echo", "hi"}})
	if result.Refused == "" {
		t.Fatalf("missing working directory was not refused: %+v", result)
	}
	for _, leak := range []string{missing, "secret-host-path-vanished", "/", "chdir", "no such file"} {
		if strings.Contains(strings.ToLower(result.Refused), strings.ToLower(leak)) {
			t.Errorf("start-failure refusal leaked %q: %q", leak, result.Refused)
		}
	}
}

// alive reports whether a process is still there.
func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// pidIn reads the process ID a run wrote into a file of the Shared Folder.
func (w *walled) pidIn(name string) int {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.shared, name))
	if err != nil {
		w.t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		w.t.Fatalf("%s holds %q", name, data)
	}
	return pid
}

func gone(t *testing.T, pid int, what string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); alive(pid); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("%s is still running", what)
			return
		}
	}
}

// A run ends when its time is up, and when its program ends: with it
// goes every process it started.
func TestARunEndsWithEveryProcessItStarted(t *testing.T) {
	w := newWalled(t)
	start := time.Now()
	result := w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"/bin/sh", "-c", "sleep 300 & echo $! > child; echo started; wait"}, Seconds: 1})
	if !result.TimedOut || result.ExitCode == 0 || result.Stdout != "started\n" {
		t.Errorf("a run that takes too long: %+v", result)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a run of one second took %s", took)
	}
	gone(t, w.pidIn("child"), "the child of a run that was ended")

	// A program that ends and leaves another behind: the run is over,
	// and what it left is ended.
	start = time.Now()
	result = w.sh(w.settings, "sleep 300 & echo $! > left; echo leaving")
	if result.TimedOut || result.ExitCode != 0 || result.Stdout != "leaving\n" {
		t.Errorf("a run that leaves a process behind: %+v", result)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a run whose program ended at once took %s", took)
	}
	gone(t, w.pidIn("left"), "the process a run left behind")

	// The Wall denies setsid and setpgid, so a program that tries to put
	// a child in a new session or process group cannot escape the run's
	// process group: when the run ends, the child ends with it.
	if _, err := os.Stat("/usr/bin/perl"); err != nil {
		t.Skip("this Mac has no perl to test setsid and setpgid with")
	}
	start = time.Now()
	result = w.run(w.settings, sandbox.HostToolRequest{Argv: []string{"/usr/bin/perl", "-e", `use POSIX; $| = 1; my $c = fork(); if ($c == 0) { POSIX::setsid(); open(F, ">escaped"); print F "$$\n"; close F; sleep 20; print "late\n"; exit 0; } select(undef, undef, undef, 0.02) until -s "escaped"; print "before\n";`}})
	if result.ExitCode != 0 || result.Stdout != "before\n" {
		t.Errorf("a run whose child tried setsid: %+v", result)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a run whose child tried setsid took %s", took)
	}
	gone(t, w.pidIn("escaped"), "a child that tried setsid")

	// A main program that tries to move itself into a child's process
	// group still ends at its time limit with its child instead of
	// hanging on <-exited.
	start = time.Now()
	result = w.run(w.settings, sandbox.HostToolRequest{
		Argv:    []string{"/usr/bin/perl", "-e", `use POSIX; $| = 1; my $c = fork(); if ($c == 0) { POSIX::setpgid(0, 0); open(F, ">pgrp-child"); print F "$$\n"; close F; sleep 300; exit 0; } select(undef, undef, undef, 0.2); POSIX::setpgid(0, $c); print "moved\n"; sleep 300;`},
		Seconds: 1,
	})
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a main process that tried setpgid took %s", took)
	}
	if !result.TimedOut || result.ExitCode == 0 || result.Stdout != "moved\n" {
		t.Errorf("a main process that tried setpgid: %+v", result)
	}
	gone(t, w.pidIn("pgrp-child"), "a child that tried setpgid")
}

// serve readies a sandbox's Host Tools, and ends them with the test.
func (w *walled) serve(s Settings) *Served {
	w.t.Helper()
	served, err := w.tools.Serve(s)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(served.Close)
	return served
}

// A sandbox's Host Tools are served request by request, a few at once;
// a request whose asker left is ended; and when they are served no
// more, so is every run.
func TestRequestsAreServedSideBySide(t *testing.T) {
	w := newWalled(t)
	served := w.serve(w.settings)
	sh := func(script string) sandbox.HostToolRequest {
		return sandbox.HostToolRequest{Argv: []string{"/bin/sh", "-c", script}}
	}
	ctx := context.Background()
	if one, two, three := served.Run(ctx, sh("echo one")), served.Run(ctx, sh("echo two; exit 2")), served.Run(ctx, sandbox.HostToolRequest{Argv: []string{"ls"}, Dir: "../outside"}); one.Stdout != "one\n" || two.Stdout != "two\n" || two.ExitCode != 2 || three.Refused == "" {
		t.Errorf("three requests were answered %+v, %+v, %+v", one, two, three)
	}

	// As many run at once as HostToolMaxRuns, and one more is refused.
	type ended struct {
		id     int
		result sandbox.HostToolResult
	}
	results := make(chan ended, sandbox.HostToolMaxRuns)
	withdraw := map[int]context.CancelFunc{}
	for id := 10; id < 10+sandbox.HostToolMaxRuns; id++ {
		runCtx, cancel := context.WithCancel(ctx)
		withdraw[id] = cancel
		go func() {
			results <- ended{id, served.Run(runCtx, sh(fmt.Sprintf("echo $$ > run%d; sleep 300", id)))}
		}()
	}
	waitFor(t, "the runs to start", func() bool {
		for id := 10; id < 10+sandbox.HostToolMaxRuns; id++ {
			if _, err := os.Stat(filepath.Join(w.shared, fmt.Sprintf("run%d", id))); err != nil {
				return false
			}
		}
		return true
	})
	if got := served.Run(ctx, sh("echo too-many")); got.Refused != fmt.Sprintf("%d runs are under way, which is as many as there are at once: wait for one to end", sandbox.HostToolMaxRuns) {
		t.Errorf("one run too many was answered %+v", got)
	}
	// While they are served, the sandbox's Scratch is not deleted.
	if err := w.tools.RemoveScratch("s1"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("deleting the Scratch of a sandbox whose Host Tools are served: %v", err)
	}

	// One's asker leaves: it is ended, and its place is free.
	left := w.pidIn("run10")
	withdraw[10]()
	gone(t, left, "a run whose asker left")
	if got := <-results; got.id != 10 || got.result.ExitCode == 0 || got.result.TimedOut {
		t.Errorf("the run whose asker left was answered %+v", got)
	}
	if got := served.Run(ctx, sh("echo after")); got.Stdout != "after\n" {
		t.Errorf("after a run's asker left, the next request was answered %+v", got)
	}

	// They are served no more: every run ends, and nothing more is run.
	var rest []int
	for id := 11; id < 10+sandbox.HostToolMaxRuns; id++ {
		rest = append(rest, w.pidIn(fmt.Sprintf("run%d", id)))
	}
	closed := make(chan struct{})
	go func() { served.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the Host Tools were closed and their runs did not end")
	}
	for _, pid := range rest {
		gone(t, pid, "a run whose sandbox's Host Tools were closed")
	}
	if got := served.Run(ctx, sh("echo late")); got.Refused != "no more programs are run on the Mac from here" || got.Stdout != "" {
		t.Errorf("a request after the Host Tools were closed was answered %+v", got)
	}
	// Its Scratch can be deleted now; and closing twice is closing once.
	served.Close()
	if err := w.tools.RemoveScratch("s1"); err != nil {
		t.Errorf("deleting the Scratch of a sandbox whose Host Tools were closed: %v", err)
	}
	// Two servings of one sandbox, as a sandbox that was started again
	// before its last Link was let go: the Scratch waits for both.
	first, second := w.serve(w.settings), w.serve(w.settings)
	first.Close()
	if err := w.tools.RemoveScratch("s1"); err == nil {
		t.Error("the Scratch was deleted while its sandbox's Host Tools were still served")
	}
	second.Close()
	if err := w.tools.RemoveScratch("s1"); err != nil {
		t.Errorf("deleting the Scratch once nothing was served: %v", err)
	}
}

// A sandbox's Host Tool Scratch is deleted by its ID, and nothing a link
// in it leads to. What a Host Tool left there to stay goes with it: the
// Wall lets a tool make a folder of its Scratch read-only and put a file
// there under the flag that forbids deleting it, and neither keeps a
// sandbox from being destroyed.
func TestAScratchIsDeletedByItsSandboxsID(t *testing.T) {
	w := newWalled(t)
	if result := w.sh(w.settings, `echo kept > "$HOME/file"`); result.ExitCode != 0 {
		t.Fatalf("writing into the Scratch: %+v", result)
	}
	sc := w.tools.scratchOf("s1")
	// Whatever the test leaves, the test's own folder can be deleted.
	t.Cleanup(func() {
		exec.Command("/usr/bin/chflags", "-R", "nouchg", sc.dir).Run()
		exec.Command("/bin/chmod", "-R", "u+rwx", sc.dir).Run()
	})
	// From inside the Wall, as an agent would: a build's read-only
	// folders, a folder that may not be listed, and a file, a folder and
	// a link that may not be changed.
	for what, script := range map[string]string{
		"read-only folders":                `mkdir -p "$HOME/pkg/mod" && echo x > "$HOME/pkg/mod/file" && chmod 500 "$HOME/pkg/mod" "$HOME/pkg"`,
		"a folder that may not be listed":  `mkdir -p "$TMPDIR/sealed/in" && echo x > "$TMPDIR/sealed/in/file" && chmod 000 "$TMPDIR/sealed"`,
		"a file that may not be changed":   `echo x > "$HOME/kept" && chmod 000 "$HOME/kept" && chflags uchg "$HOME/kept"`,
		"a folder that may not be changed": `mkdir "$HOME/keptdir" && echo x > "$HOME/keptdir/file" && chflags uchg "$HOME/keptdir"`,
		"a link that may not be changed":   `ln -s /etc "$HOME/keptlink" && chflags -h uchg "$HOME/keptlink"`,
	} {
		if result := w.sh(w.settings, script); result.ExitCode != 0 {
			t.Fatalf("a Host Tool leaving %s in its Scratch: %+v", what, result)
		}
	}
	// The control: as it was left, the Scratch cannot be deleted.
	if root, err := os.OpenRoot(filepath.Dir(sc.dir)); err != nil {
		t.Fatal(err)
	} else {
		err := root.RemoveAll("s1")
		root.Close()
		if err == nil {
			t.Fatal("the Scratch was deleted as it was left: the test leaves nothing to stay")
		}
	}
	if result := w.sh(w.settings, `echo again > "$HOME/file"`); result.ExitCode != 0 {
		t.Fatalf("writing into the Scratch after the control: %+v", result)
	}
	if err := os.Symlink(w.outside, filepath.Join(sc.home, "way-out")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.tools.prepare("s2"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../s1", "S1", "s1/home", "."} {
		if err := w.tools.RemoveScratch(id); err == nil {
			t.Errorf("deleting the Scratch of %q was done", id)
		}
	}
	if err := w.tools.RemoveScratch("s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sc.dir); !os.IsNotExist(err) {
		t.Errorf("the Scratch is still there: %v", err)
	}
	if _, err := os.Stat(w.canary); err != nil {
		t.Errorf("deleting a Scratch deleted what a link in it led to: %v", err)
	}
	if _, err := os.Stat(w.tools.scratchOf("s2").dir); err != nil {
		t.Errorf("deleting one sandbox's Scratch deleted another's: %v", err)
	}
	// One that is not there is deleted already.
	if err := w.tools.RemoveScratch("s1"); err != nil {
		t.Errorf("deleting a Scratch that is not there: %v", err)
	}
}

// The folders are the user's alone; the GPU Shim is the one this build
// of the app carries, with the Shell Startup File and the Homebrew
// Wrappers beside it: one for each program of Homebrew's that the
// loader loads, and none for a script.
func TestInstall(t *testing.T) {
	w := newWalledWithHomebrew(t)
	gpu := filepath.Join(w.tools.root, "gpu")
	for _, dir := range []string{w.tools.root, w.tools.scratchRoot(), gpu, filepath.Join(gpu, "bin")} {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v", dir, info, err)
		}
	}
	shim := filepath.Join(gpu, "gpushim.dylib")
	homebrew := filepath.Join(w.shared, "homebrew", "bin")
	texts := map[string]string{
		shim:                          string(gpuShim),
		filepath.Join(gpu, ".zshenv"): "export DYLD_INSERT_LIBRARIES='" + shim + "'\n",
		filepath.Join(gpu, "wrapper"): "#!/bin/sh\nexport DYLD_INSERT_LIBRARIES='" + shim + "'\nexec '" + homebrew + `'/"${0##*/}" "$@"` + "\n",
	}
	check := func(when string) {
		t.Helper()
		for path, want := range texts {
			if have, err := os.ReadFile(path); err != nil || string(have) != want {
				t.Errorf("%s, %s is not as this build has it: %v", when, path, err)
			}
		}
		if entries, _ := os.ReadDir(gpu); len(entries) != 4 {
			t.Errorf("%s, the GPU's folder holds %d things, want the four", when, len(entries))
		}
	}
	check("installed")
	wrappers := func() string {
		entries, err := os.ReadDir(filepath.Join(gpu, "bin"))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			// The stray is the test's own, and no wrapper.
			if target, err := os.Readlink(filepath.Join(gpu, "bin", e.Name())); e.Name() != "stray" && (err != nil || target != "../wrapper") {
				t.Errorf("the wrapper of %s: %q, %v", e.Name(), target, err)
			}
			names = append(names, e.Name())
		}
		return strings.Join(names, " ")
	}
	if got := wrappers(); got != "brewprobe" {
		t.Errorf("the Homebrew Wrappers are %q, want one for the program and none for the script", got)
	}

	// Files that hold something else are replaced.
	for path := range texts {
		if err := os.WriteFile(path, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := install(w.tools.root, homebrew); err != nil {
		t.Fatal(err)
	}
	check("installed again")

	// What Homebrew holds changes: the wrappers follow at the next start
	// of a sandbox's Host Tools with the GPU, and at none without.
	program, err := os.ReadFile(filepath.Join(homebrew, "brewprobe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homebrew, "another"), program, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("another", filepath.Join(homebrew, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(homebrew, "brewprobe")); err != nil {
		t.Fatal(err)
	}
	// Something that is no wrapper, in their folder.
	if err := os.WriteFile(filepath.Join(gpu, "bin", "stray"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	serveOnce := func(s Settings) {
		t.Helper()
		served := w.serve(s)
		if got := served.Run(context.Background(), sandbox.HostToolRequest{Argv: []string{"/bin/echo", "served"}}); got.Stdout != "served\n" {
			t.Fatalf("a served request was answered %+v", got)
		}
		served.Close()
	}
	serveOnce(w.settings)
	if got := wrappers(); got != "brewprobe stray" {
		t.Errorf("without the GPU the Homebrew Wrappers were changed: %q", got)
	}
	withGPU := w.settings
	withGPU.GPU = true
	serveOnce(withGPU)
	if got := wrappers(); got != "another linked" {
		t.Errorf("after Homebrew changed, the Homebrew Wrappers are %q", got)
	}
}

// Install refuses a root or parent that is a symbolic link, and
// writeFile replaces a link instead of writing through it.
func TestInstallRefusesLinksAndUsesUniqueTempFiles(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(base, "zeolite")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "hosttool.noindex")
	if err := os.Symlink(elsewhere, root); err != nil {
		t.Fatal(err)
	}
	tools, err := Install(root)
	if err == nil {
		t.Fatal("Install succeeded on a root that is a symbolic link")
	}
	if tools == nil {
		t.Fatal("Install returned nil Tools on error")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("Install wrote into symlink target: %v", entries)
	}
	// RemoveScratch must refuse to follow a root symlink too.
	if err := tools.RemoveScratch("s1"); err == nil {
		t.Error("RemoveScratch followed a root symlink")
	}

	// A symlink at the parent folder is refused too.
	linkedParent := filepath.Join(base, "linked-parent")
	if err := os.Symlink(elsewhere, linkedParent); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(filepath.Join(linkedParent, "hosttool.noindex")); err == nil {
		t.Fatal("Install succeeded under a parent that is a symbolic link")
	}

	// writeFile replaces a symlink rather than writing through it.
	victim := filepath.Join(base, "victim")
	if err := os.WriteFile(victim, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "file")
	for _, name := range []string{target, target + ".tmp"} {
		if err := os.Symlink(victim, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeFile(target, []byte("written"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "mine" {
		t.Errorf("writeFile wrote through a link: victim holds %q", data)
	}
	if info, err := os.Lstat(target); err != nil || !info.Mode().IsRegular() {
		t.Errorf("target is %v (%v), want a regular file", info, err)
	}
}

// Even when Install fails, the returned Tools refuses Serve,
// Applications and CheckApplications while still letting RemoveScratch
// delete an existing Scratch or return nil when none exists.
func TestFailedInstallStillAllowsRemoveScratch(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "zeolite", "hosttool.noindex")
	// First install cleanly and create a Scratch for s1.
	okTools, err := Install(root)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := okTools.prepare("s1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sc.home, "leftover"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Force Install to fail at installGPU by placing a directory at the
	// GPU Shim file path.
	if err := os.Remove(okTools.gpu.shim); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(okTools.gpu.shim, 0o700); err != nil {
		t.Fatal(err)
	}
	broken, err := Install(root)
	if err == nil || broken == nil {
		t.Fatalf("Install with blocked shim: tools=%v, err=%v", broken, err)
	}
	if _, err := broken.Applications(); err == nil {
		t.Error("Applications succeeded after failed Install")
	}
	if err := broken.CheckApplications(nil); err == nil {
		t.Error("CheckApplications succeeded after failed Install")
	}
	if _, err := broken.Serve(Settings{SandboxID: "s1", SharedFolder: base}); err == nil {
		t.Error("Serve succeeded after failed Install")
	}
	if err := broken.RemoveScratch("s1"); err != nil {
		t.Errorf("RemoveScratch failed after failed Install: %v", err)
	}
	if _, err := os.Lstat(sc.dir); !os.IsNotExist(err) {
		t.Errorf("Scratch s1 still exists after RemoveScratch: %v", err)
	}
	// When no scratch root exists at all, RemoveScratch returns nil.
	noRoot, err := Install(filepath.Join(base, "no-such-parent", "sub", "hosttool.noindex"))
	if err == nil || noRoot == nil {
		t.Fatalf("Install under missing grandparent: tools=%v, err=%v", noRoot, err)
	}
	if err := noRoot.RemoveScratch("s1"); err != nil {
		t.Errorf("RemoveScratch when root does not exist: %v", err)
	}
	missingRoot := filepath.Join(base, "missing", "hosttool.noindex")
	if err := os.WriteFile(filepath.Join(base, "missing"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	nonDirParent, err := Install(missingRoot)
	if err == nil || nonDirParent == nil {
		t.Fatalf("Install under non-dir parent: tools=%v, err=%v", nonDirParent, err)
	}
	if err := nonDirParent.RemoveScratch("s1"); err != nil {
		t.Errorf("RemoveScratch under non-dir parent: %v", err)
	}
}

// Serve rejects empty and non-absolute Shared Folders, rolls back
// serving counts on error, and synchronizes Run/Close and RemoveScratch
// safely under concurrency.
func TestServeValidationAndConcurrentCloseAndRemoveScratch(t *testing.T) {
	w := newWalled(t)
	for _, bad := range []string{"", ".", "relative/shared", "/"} {
		s := w.settings
		s.SharedFolder = bad
		if sv, err := w.tools.Serve(s); err == nil {
			sv.Close()
			t.Errorf("Serve accepted SharedFolder %q", bad)
		}
	}
	// A Serve that fails after registering serving (missing Shared Folders
	// root) must roll back serving so RemoveScratch still succeeds.
	badRoot := w.settings
	badRoot.SharedFolder = filepath.Join(w.base, "no-such-root", "research")
	if sv, err := w.tools.Serve(badRoot); err == nil {
		sv.Close()
		t.Fatal("Serve succeeded with missing Shared Folders root")
	}
	if err := w.tools.RemoveScratch("s1"); err != nil {
		t.Errorf("RemoveScratch after failed Serve: %v", err)
	}

	// Concurrent Run and Close must never race or panic on WaitGroup.
	for range 20 {
		sv, err := w.tools.Serve(w.settings)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sv.Run(context.Background(), sandbox.HostToolRequest{Argv: []string{"/bin/echo", "ok"}})
			}()
		}
		sv.Close()
		wg.Wait()
	}

	// RemoveScratch on s1 while Serve+Run runs on s2 does not block or race.
	if _, err := w.tools.prepare("s1"); err != nil {
		t.Fatal(err)
	}
	s2 := Settings{SandboxID: "s2", SharedFolder: w.shared}
	var wg sync.WaitGroup
	var rmErr, serveErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		rmErr = w.tools.RemoveScratch("s1")
	}()
	go func() {
		defer wg.Done()
		sv, err := w.tools.Serve(s2)
		if err != nil {
			serveErr = err
			return
		}
		sv.Close()
	}()
	wg.Wait()
	if rmErr != nil || serveErr != nil {
		t.Errorf("concurrent RemoveScratch(s1) / Serve(s2): rmErr=%v serveErr=%v", rmErr, serveErr)
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s", what)
		}
	}
}

// The package imports the core alone, and with it what deletes the
// agents' files, for a Scratch; it makes no socket: what it starts is
// reached by pipes, and it is called with one request at a time, which
// the sandbox's Link carried here.
func TestThePackageImportsTheCoreAlone(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			switch {
			case path == "zeolite/internal/sandbox", path == "zeolite/internal/agentfiles":
			case strings.HasPrefix(path, "zeolite/"):
				t.Errorf("%s imports %s", e.Name(), path)
			case strings.Contains(strings.SplitN(path, "/", 2)[0], "."):
				t.Errorf("%s imports %s, which is not the standard library's", e.Name(), path)
			case path == "net" || strings.HasPrefix(path, "net/"):
				t.Errorf("%s imports %s: a Host Tool is reached by pipes", e.Name(), path)
			}
		}
	}
	if files < 3 {
		t.Errorf("read %d files", files)
	}
}

// newWalledWithHomebrew is a walled whose Homebrew is a folder of the
// test's, in the Shared Folder, where a Host Tool may run a program:
// it holds this test's program under the name brewprobe, and a script.
func newWalledWithHomebrew(t *testing.T) *walled {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &walled{t: t, shared: filepath.Join(base, "shared", "research"), outside: filepath.Join(base, "outside")}
	homebrew := filepath.Join(w.shared, "homebrew", "bin")
	for _, dir := range []string{homebrew, w.outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string][]byte{"brewprobe": program, "brewscript": []byte("#!/bin/sh\necho a script of Homebrew's\n")} {
		if err := os.WriteFile(filepath.Join(homebrew, name), text, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if w.tools, err = install(filepath.Join(base, "hosttool"), homebrew); err != nil {
		t.Fatal(err)
	}
	w.settings = Settings{SandboxID: "s1", SharedFolder: w.shared}
	return w
}

// The GPU Shim is loaded by a variable of the loader's, which this
// Mac's own programs drop for whatever they start: every shell, env,
// xargs, find, time. So the variable is set again after them: by bash
// and zsh, from the Shell Startup File, and by the Homebrew Wrappers,
// for a program of Homebrew's started by its name. Each row is a way a
// run starts this test's program, by its path and by Homebrew's name
// for it, and says whether the program then has the Shim.
func TestTheShimReachesWhatARunStarts(t *testing.T) {
	w := newWalledWithHomebrew(t)
	request := w.probeProgram(map[string]string{probeEnv: "environment"})
	files := map[string]string{
		"viabash":  "#!/bin/bash\n\"$@\"\n",
		"viash":    "#!/bin/sh\n\"$@\"\n",
		"Makefile": "plain:\n\t@$(P)\nshell:\n\t@$(P); true\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(w.shared, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gpu := w.settings
	gpu.GPU = true
	loaded := "DYLD_INSERT_LIBRARIES=" + w.tools.gpu.shim + "\n"

	const python = "import subprocess, sys; sys.exit(subprocess.call("
	rows := []struct {
		name string
		argv func(program string) []string
		// byPath and byName say whether the program has the Shim, started
		// as ./probe and as brewprobe.
		byPath, byName bool
		// needs is a program of this Mac's compilers that the row runs.
		needs string
	}{
		{"run", func(p string) []string { return []string{p} }, true, true, ""},
		// A shell at the head of a request.
		{"sh -c", func(p string) []string { return []string{"sh", "-c", p} }, true, true, ""},
		{"/bin/sh -c", func(p string) []string { return []string{"/bin/sh", "-c", p} }, true, true, ""},
		{"bash -c", func(p string) []string { return []string{"bash", "-c", p} }, true, true, ""},
		{"bash -lc", func(p string) []string { return []string{"bash", "-lc", p} }, true, true, ""},
		{"/bin/bash -c", func(p string) []string { return []string{"/bin/bash", "-c", p} }, true, true, ""},
		{"zsh -c", func(p string) []string { return []string{"zsh", "-c", p} }, true, true, ""},
		{"a #!/bin/bash script", func(p string) []string { return []string{"./viabash", p} }, true, true, ""},
		// bash and zsh, however deep, after a program that dropped it.
		{"env bash -c", func(p string) []string { return []string{"env", "bash", "-c", p} }, true, true, ""},
		{"find -exec zsh -c", func(p string) []string { return []string{"find", ".", "-maxdepth", "0", "-exec", "zsh", "-c", p, ";"} }, true, true, ""},
		{"sh -c of a #!/bin/bash script", func(p string) []string { return []string{"bash", "-c", "sh -c './viabash " + p + "'"} }, true, true, ""},
		// This Mac's compilers' own programs pass the variable on.
		{"make", func(p string) []string { return []string{"make", "-s", "P=" + p, "plain"} }, true, true, "make"},
		{"make, with bash for its shell", func(p string) []string { return []string{"make", "-s", "P=" + p, "SHELL=/bin/bash", "shell"} }, true, true, "make"},
		{"python3, by a list", func(p string) []string { return []string{"python3", "-c", python + "[sys.argv[1]]))", p} }, true, true, "python3"},
		{"python3, by bash", func(p string) []string {
			return []string{"python3", "-c", python + "sys.argv[1], shell=True, executable='/bin/bash'))", p}
		}, true, true, "python3"},

		// What stays uncovered: a program named by its path that one of
		// this Mac's own programs starts, other than bash and zsh; and
		// the shells that are told to read no file.
		{"a #!/bin/sh script", func(p string) []string { return []string{"./viash", p} }, false, true, ""},
		{"sh -c, deeper in a run", func(p string) []string { return []string{"bash", "-c", "sh -c " + p} }, false, true, ""},
		{"env", func(p string) []string { return []string{"env", p} }, false, true, ""},
		{"xargs", func(p string) []string { return []string{"bash", "-c", "echo " + p + " | xargs -n 1 env"} }, false, true, ""},
		{"find -exec", func(p string) []string { return []string{"find", ".", "-maxdepth", "0", "-exec", p, ";"} }, false, true, ""},
		{"time", func(p string) []string { return []string{"/usr/bin/time", p} }, false, true, ""},
		{"make, with a line for its shell", func(p string) []string { return []string{"make", "-s", "P=" + p, "shell"} }, false, true, "make"},
		{"python3, by its shell", func(p string) []string { return []string{"python3", "-c", python + "sys.argv[1], shell=True))", p} }, false, true, "python3"},
		{"bash -p", func(p string) []string { return []string{"bash", "-p", "-c", p} }, false, true, ""},
		{"bash --posix", func(p string) []string { return []string{"bash", "--posix", "-c", p} }, false, true, ""},
		{"zsh -f", func(p string) []string { return []string{"zsh", "-f", "-c", p} }, false, true, ""},
	}
	for _, row := range rows {
		if row.needs != "" {
			// This Mac's own make and python3 look theirs up through a
			// cache outside the Wall: only the compilers' folders have one
			// a Host Tool runs.
			found := false
			for _, dir := range filepath.SplitList(w.tools.path(gpu)) {
				if _, err := os.Stat(filepath.Join(dir, row.needs)); err == nil {
					found = dir != "/usr/bin"
					break
				}
			}
			if !found {
				t.Logf("%s: this Mac's compilers have no %s: not tried", row.name, row.needs)
				continue
			}
		}
		for _, way := range []struct {
			program string
			want    bool
		}{{"./probe", row.byPath}, {"brewprobe", row.byName}} {
			r := request
			r.Argv = row.argv(way.program)
			result := w.run(gpu, r)
			if result.ExitCode != 0 || !strings.Contains(result.Stdout, probeEnv+"=environment\n") {
				t.Errorf("%s, of %s: %+v", row.name, way.program, result)
				continue
			}
			if got := strings.Contains(result.Stdout, loaded); got != way.want {
				t.Errorf("%s, of %s: the program has the GPU Shim: %v, want %v", row.name, way.program, got, way.want)
			}
		}
	}

	// Without the GPU nothing loads the Shim, by any way.
	for _, argv := range [][]string{{"./probe"}, {"brewprobe"}, {"bash", "-c", "./probe"}, {"zsh", "-c", "brewprobe"}, {"sh", "-c", "brewprobe"}} {
		r := request
		r.Argv = argv
		if result := w.run(w.settings, r); result.ExitCode != 0 || strings.Contains(result.Stdout, "DYLD_") || strings.Contains(result.Stdout, w.tools.gpu.shim) {
			t.Errorf("without the GPU, %q: %+v", argv, result)
		}
	}
}
