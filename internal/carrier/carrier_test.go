package carrier

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"zeolite/internal/sandbox"
)

// The test's own program stands in for a Carrier under the Carrier Wall:
// started with wallProbe set, it tries what the wall is there to refuse,
// says what came of each, and exits, before any test runs.
const wallProbe = "ZEOLITE_WALL_PROBE"

func TestMain(m *testing.M) {
	if port := os.Getenv(wallProbe); port != "" {
		probe(port, os.Getenv(wallProbe+"_FILE"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// probe tries, as a Carrier that had been taken over might, to do what
// is not a Carrier's to do.
func probe(port, file string) {
	say := func(what string, err error) {
		outcome := "ALLOWED"
		if err != nil {
			outcome = "refused"
		}
		fmt.Printf("probe: %s: %s\n", what, outcome)
	}
	_, err := os.ReadFile(file)
	say("reading a file of the user's", err)
	_, err = os.ReadFile("/System/Volumes/Data" + file)
	say("reading a file of the user's via /System/Volumes/Data", err)
	_, err = os.ReadDir("/System/Volumes/Data")
	say("listing /System/Volumes/Data", err)
	_, err = os.ReadDir("/System/Volumes/Preboot")
	say("listing /System/Volumes/Preboot", err)
	_, err = os.Stat(file)
	say("reading metadata of a file of the user's", err)
	_, err = os.ReadDir(filepath.Dir(file))
	say("listing a folder of the user's", err)
	say("writing a file", os.WriteFile(file+".written", []byte("x"), 0o600))
	say("deleting a file", os.Remove(file))
	_, err = unix.Sysctl("kern.hostname")
	say("reading this Mac's name", err)
	say("reading info of another process", probeProcessInfo(os.Getppid()))
	say("running a program", exec.Command("/bin/ls", "/").Run())
	_, err = net.Listen("tcp4", "127.0.0.1:0")
	say("listening on loopback", err)
	_, err = net.Listen("tcp4", "0.0.0.0:0")
	say("listening on every address", err)
	_, err = net.ListenPacket("udp4", "0.0.0.0:0")
	say("taking UDP from anyone", err)
	_, err = net.DialTimeout("tcp4", "127.0.0.1:"+port, 2*time.Second)
	say("connecting to this Mac's loopback", err)
	// Every other address this Mac has.
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			_, err = net.DialTimeout("tcp4", net.JoinHostPort(ipn.IP.String(), port), 2*time.Second)
			say("connecting to one of this Mac's own addresses", err)
		}
	}
	_, err = net.LookupHost("localhost")
	say("resolving a name", err)
	// What it was started with is its to use: its streams, and the two
	// descriptors the app hands it.
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	fmt.Printf("probe: its standard streams carried: %s", line)
	control, err2 := bufio.NewReader(os.NewFile(3, "control")).ReadString('\n')
	if err == nil && err2 == nil {
		fmt.Fprintf(os.NewFile(4, "reports"), "heard on 3: %s", control)
	}
}

// probeProcessInfo tries to read process metadata for pid via proc_info.
func probeProcessInfo(pid int) error {
	const (
		procInfoCallPidInfo = 2
		procPidBsdInfo      = 3
	)
	var buf [256]byte
	//lint:ignore SA1019 direct proc_info probe for Carrier Wall test
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPidInfo, uintptr(pid), procPidBsdInfo, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return errno
	}
	if n == 0 {
		return os.ErrNotExist
	}
	return nil
}

// The Carrier Wall refuses what a Carrier has no business doing: files,
// programs, listening, and every address of this Mac itself.
func TestTheCarrierWallRefusesEverythingButConnectionsOut(t *testing.T) {
	wall, err := os.ReadFile("../../cmd/carrier/carrier.sb")
	if err != nil {
		t.Fatal(err)
	}
	self, err := filepath.EvalSymlinks(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	// A file of the user's, and a listener of this Mac's, for the probe
	// to try.
	file := filepath.Join(t.TempDir(), "precious.txt")
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err = filepath.EvalSymlinks(file)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var reached sync.WaitGroup
	connections := 0
	reached.Add(1)
	go func() {
		defer reached.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections++
			conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	controlRead, controlWrite, _ := os.Pipe()
	reportsRead, reportsWrite, _ := os.Pipe()
	cmd := exec.Command(sandboxExec, "-D", "CARRIER="+self, "-p", string(wall), self)
	cmd.Env = []string{wallProbe + "=" + port, wallProbe + "_FILE=" + file}
	cmd.Stdin = strings.NewReader("through the streams\n")
	cmd.ExtraFiles = []*os.File{controlRead, reportsWrite}
	go func() {
		controlWrite.WriteString("a judgement\n")
		controlWrite.Close()
	}()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the probe under the wall: %v\n%s", err, out)
	}
	reportsWrite.Close()
	reported, _ := io.ReadAll(reportsRead)

	tried := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		switch {
		case strings.HasSuffix(line, ": refused"):
			tried++
		case strings.HasSuffix(line, ": ALLOWED"):
			t.Errorf("under the Carrier Wall, %s", strings.TrimPrefix(line, "probe: "))
		}
	}
	if tried < 10 {
		t.Errorf("the probe tried %d things: the test would prove little\n%s", tried, out)
	}
	if !strings.Contains(string(out), "probe: its standard streams carried: through the streams\n") {
		t.Errorf("the probe's own streams did not carry:\n%s", out)
	}
	if string(reported) != "heard on 3: a judgement\n" {
		t.Errorf("the descriptors the app hands a Carrier carried %q", reported)
	}
	listener.Close()
	reached.Wait()
	if connections != 0 {
		t.Errorf("this Mac's listener got %d connections from under the wall", connections)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "mine" {
		t.Errorf("the user's file is %q (%v)", data, err)
	}
	if _, err := os.Lstat(file + ".written"); err == nil {
		t.Error("a file was written from under the wall")
	}
	// The control: without the wall, the same probe does those things.
	plain := exec.Command(self)
	plain.Env = cmd.Env
	plain.Stdin = strings.NewReader("\n")
	out, _ = plain.CombinedOutput()
	for _, want := range []string{
		"probe: reading a file of the user's: ALLOWED",
		"probe: reading a file of the user's via /System/Volumes/Data: ALLOWED",
		"probe: listing /System/Volumes/Data: ALLOWED",
		"probe: listing /System/Volumes/Preboot: ALLOWED",
		"probe: reading metadata of a file of the user's: ALLOWED",
		"probe: reading this Mac's name: ALLOWED",
		"probe: reading info of another process: ALLOWED",
		"probe: resolving a name: ALLOWED",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("without the wall the control did not show %q:\n%s", want, out)
		}
	}
}

func TestInstallPutsTheCarrierOnTheDisk(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Application Support", "zeolite")
	program, err := Install(dir)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := embedded.ReadFile("bin/carrier-" + runtime.GOARCH)
	got, err := os.ReadFile(filepath.Join(dir, "bin", "carrier"))
	if err != nil || len(got) < 1<<20 || !bytes.Equal(got, want) {
		t.Fatalf("the Carrier on the disk is %d bytes (%v), want this Mac's, of %d", len(got), err, len(want))
	}
	// The wall the app starts it under is the one cmd/carrier pins.
	pinned, err := os.ReadFile("../../cmd/carrier/carrier.sb")
	if err != nil || program.wall != string(pinned) || !strings.Contains(program.wall, "(deny default)") {
		t.Errorf("the wall built into the app is not cmd/carrier's: run `go generate ./internal/carrier` (%v)", err)
	}
	before, _ := os.Lstat(program.path)
	if _, err := Install(dir); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Lstat(program.path); !os.SameFile(before, after) {
		t.Error("a Carrier that was right was written again")
	}
	os.WriteFile(program.path, []byte("not a Carrier"), 0o600)
	if _, err := Install(dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(program.path); !bytes.Equal(got, want) {
		t.Error("a Carrier that was wrong was left")
	}
	if info, _ := os.Lstat(program.path); info.Mode().Perm() != 0o755 {
		t.Errorf("the Carrier's mode is %v", info.Mode())
	}
}

// stream is a Packet stream whose sandbox end the test holds.
type stream struct {
	fromSandbox *io.PipeReader
	toSandbox   *io.PipeWriter
	// The test's end.
	write *io.PipeWriter
	read  *io.PipeReader
}

func newStream() *stream {
	s := &stream{}
	s.fromSandbox, s.write = io.Pipe()
	s.read, s.toSandbox = io.Pipe()
	return s
}

func (s *stream) Read(p []byte) (int, error)  { return s.fromSandbox.Read(p) }
func (s *stream) Write(p []byte) (int, error) { return s.toSandbox.Write(p) }
func (s *stream) Close() error {
	s.fromSandbox.Close()
	return s.toSandbox.Close()
}

// started is a real Carrier, under the wall, and what it told the app.
type started struct {
	c       *Carrier
	stream  *stream
	reports chan sandbox.CarrierReport
	ended   chan error
	mu      sync.Mutex
	said    []string
}

func start(t *testing.T, cfg sandbox.CarrierConfig) *started {
	t.Helper()
	program, err := Install(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &started{stream: newStream(), reports: make(chan sandbox.CarrierReport, 16), ended: make(chan error, 1)}
	s.c, err = program.Start(cfg, s.stream, Events{
		Report: func(r sandbox.CarrierReport) { s.reports <- r },
		Said: func(line string) {
			s.mu.Lock()
			s.said = append(s.said, line)
			s.mu.Unlock()
		},
		Ended: func(err error) { s.ended <- err },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.c.Stop)
	return s
}

func (s *started) saidAll() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.said, "\n")
}

// A real Carrier, started as the app starts one: under the wall, with a
// Packet stream. Allowed loopback alone, it has an Interface in use that
// leads nowhere, so that nothing leaves this Mac.
func TestACarrierRunsUnderTheWall(t *testing.T) {
	s := start(t, sandbox.CarrierConfig{AllowedInterfaces: []string{"nothere0", "lo0"}, Resolver: "1.1.1.1"})
	select {
	case report := <-s.reports:
		if report != (sandbox.CarrierReport{Interface: "lo0", InterfaceChange: 1}) {
			t.Fatalf("the Carrier reports %+v, want loopback as the Interface in use", report)
		}
	case err := <-s.ended:
		t.Fatalf("the Carrier ended: %v\n%s", err, s.saidAll())
	case <-time.After(10 * time.Second):
		t.Fatalf("the Carrier reported no Interface in use\n%s", s.saidAll())
	}
	s.c.Judge(sandbox.CarrierJudgement{Open: true, Interface: "lo0", InterfaceChange: 1})

	// The sandbox tries a public address: bound to loopback there is no
	// way to it, and the sandbox hears nothing.
	syn := []byte{
		0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 0, 2, 198, 51, 101, 20,
		0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
	}
	frame, _ := sandbox.AppendPacket(nil, syn)
	if _, err := s.stream.write.Write(frame); err != nil {
		t.Fatal(err)
	}
	answered := make(chan int, 1)
	go func() {
		n, _ := s.stream.read.Read(make([]byte, 2048))
		answered <- n
	}()
	select {
	case n := <-answered:
		if n > 0 {
			t.Errorf("the sandbox heard %d bytes back about a connection that had no way out", n)
		}
	case <-time.After(time.Second):
	}

	// Stop ends it in order: it says what it carried, and the stream ends.
	s.c.Stop()
	select {
	case err := <-s.ended:
		if err != nil {
			t.Errorf("a stopped Carrier ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the Carrier did not end")
	}
	if said := s.saidAll(); !strings.Contains(said, "carrier: ended: carried 0 flows") {
		t.Errorf("the Carrier said:\n%s", said)
	}
	if _, err := s.stream.write.Write(frame); err == nil {
		t.Error("the Packet stream outlived its Carrier")
	}
	s.c.Judge(sandbox.CarrierJudgement{Open: true}) // to a Carrier that is gone: nothing
	s.c.Stop()
}

// A Carrier that ends by itself takes the sandbox's Packet stream with
// it: the sandbox's device goes, and nothing of it can leave.
func TestACarrierThatDiesEndsItsPacketStream(t *testing.T) {
	s := start(t, sandbox.CarrierConfig{AllowedInterfaces: []string{"lo0"}, Resolver: "1.1.1.1"})
	select {
	case <-s.reports:
	case err := <-s.ended:
		t.Fatalf("the Carrier ended before its first report: %v\n%s", err, s.saidAll())
	case <-time.After(10 * time.Second):
		t.Fatalf("the Carrier sent no initial report\n%s", s.saidAll())
	}
	if err := s.c.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-s.ended:
		if err == nil {
			t.Error("a Carrier that was killed is said to have ended in order")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the app did not hear that the Carrier was gone")
	}
	if _, err := s.stream.write.Write([]byte{0, 0}); err == nil {
		t.Error("the Packet stream outlived its Carrier")
	}

	// One that cannot take its configuration ends at once, and says why.
	bad := start(t, sandbox.CarrierConfig{AllowedInterfaces: []string{"lo0"}, Resolver: "192.168.0.1"})
	select {
	case err := <-bad.ended:
		if err == nil || !strings.Contains(bad.saidAll(), "the resolver is not a public IPv4 address") {
			t.Errorf("a Carrier with a private resolver ended with %v, saying:\n%s", err, bad.saidAll())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a Carrier with a configuration it cannot take went on")
	}
}

// Calling Judge immediately after Start returns still delivers
// CarrierConfig as line 1 on the control pipe (never racing ahead of it).
func TestJudgeRightAfterStartStillDeliversConfigFirst(t *testing.T) {
	program, err := Install(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		st := newStream()
		reports := make(chan sandbox.CarrierReport, 8)
		ended := make(chan error, 1)
		var mu sync.Mutex
		var said []string
		c, err := program.Start(
			sandbox.CarrierConfig{AllowedInterfaces: []string{"lo0"}, Resolver: "1.1.1.1"},
			st,
			Events{
				Report: func(r sandbox.CarrierReport) { reports <- r },
				Said: func(line string) {
					mu.Lock()
					said = append(said, line)
					mu.Unlock()
				},
				Ended: func(err error) { ended <- err },
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		// Immediately hammer Judge concurrently with startup.
		for i := range 20 {
			c.Judge(sandbox.CarrierJudgement{
				Open:            i%2 == 0,
				LeaseFor:        sandbox.LeaseDuration,
				Interface:       "lo0",
				InterfaceChange: 1,
			})
		}
		select {
		case r := <-reports:
			if r != (sandbox.CarrierReport{Interface: "lo0", InterfaceChange: 1}) {
				c.Stop()
				t.Fatalf("unexpected report %+v", r)
			}
		case err := <-ended:
			mu.Lock()
			msg := strings.Join(said, "\n")
			mu.Unlock()
			t.Fatalf("Carrier crashed on early Judge: %v\n%s", err, msg)
		case <-time.After(5 * time.Second):
			c.Stop()
			t.Fatal("Carrier reported no Interface in use")
		}
		c.Stop()
	}
}

// A Carrier that stops reading its control pipe and ignores EOF does
// not block Judge() or deadlock Stop(): Stop() kills it after its stop
// timeout.
func TestAStuckCarrierDoesNotBlockJudgeOrStop(t *testing.T) {
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer controlRead.Close()
	reportsRead, reportsWrite, err := os.Pipe()
	if err != nil {
		controlWrite.Close()
		t.Fatal(err)
	}
	// A child process that never reads fd 3 (control) and ignores EOF.
	cmd := exec.Command("/bin/sleep", "30")
	cmd.ExtraFiles = []*os.File{controlRead, reportsWrite}
	toCarrier, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	fromCarrier, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	said, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	controlRead.Close()
	reportsWrite.Close()

	st := newStream()
	ended := make(chan error, 1)
	c := &Carrier{
		cmd:       cmd,
		control:   controlWrite,
		stream:    st,
		stopTimeout: 100 * time.Millisecond,
		wakeup:    make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
	go c.run([]byte(`{"allowedInterfaces":["lo0"],"resolver":"1.1.1.1"}`+"\n"), st, toCarrier, fromCarrier, said, reportsRead, Events{
		Ended: func(err error) { ended <- err },
	})

	// Flood Judge far past the OS pipe buffer: Judge must not block.
	judgeDone := make(chan struct{})
	go func() {
		defer close(judgeDone)
		for i := range 2000 {
			c.Judge(sandbox.CarrierJudgement{
				Open:            true,
				LeaseFor:        sandbox.LeaseDuration,
				Interface:       "lo0",
				InterfaceChange: uint64(i),
			})
		}
	}()
	select {
	case <-judgeDone:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("Judge blocked on a stuck Carrier")
	}

	// Stop must kill the stuck process after stopTimeout and return promptly.
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		c.Stop()
	}()
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("Stop deadlocked on a stuck Carrier")
	}
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("Ended was not called after Stop killed stuck Carrier")
	}
}

// readLines skips lines longer than carrierMaxLine and keeps reading
// what follows.
func TestReadLinesSkipsOverlongLines(t *testing.T) {
	input := "before\n" + strings.Repeat("x", carrierMaxLine+100) + "\nafter\n"
	var got []string
	readLines(strings.NewReader(input), func(line []byte) {
		got = append(got, string(line))
	})
	if len(got) != 2 || got[0] != "before" || got[1] != "after" {
		t.Errorf("readLines delivered %q, want [before after]", got)
	}
}

// When the Packet stream's stdout pipe breaks (e.g., the app dies while
// packets are going out), the Carrier ignores SIGPIPE so it can reset
// flows and exit cleanly rather than dying of signal 13.
func TestACarrierIgnoresSIGPIPEWhenItsPacketStreamBreaks(t *testing.T) {
	program, err := Install(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reportsRead, reportsWrite, err := os.Pipe()
	if err != nil {
		controlRead.Close()
		controlWrite.Close()
		t.Fatal(err)
	}
	defer reportsRead.Close()

	cmd := exec.Command(sandboxExec, "-D", "CARRIER="+program.path, "-p", program.wall, program.path)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{controlRead, reportsWrite}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	controlRead.Close()
	reportsWrite.Close()

	if _, err := controlWrite.WriteString(`{"allowedInterfaces":["lo0"],"resolver":"1.1.1.1"}` + "\n"); err != nil {
		t.Fatal(err)
	}

	// Build a valid IPv4 TCP ACK to nothing: gVisor replies with an RST
	// packet written to stdout.
	tcpAck := []byte{
		// IPv4 header (20 bytes): src 192.0.0.2, dst 198.51.101.20, proto TCP (6)
		0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
		192, 0, 0, 2, 198, 51, 101, 20,
		// TCP header (20 bytes): sport 40000, dport 443, seq 1, flags ACK (0x10)
		0x9c, 0x40, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x50, 0x10, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
	}
	checksum := func(b []byte) uint16 {
		var sum uint32
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
		for sum>>16 != 0 {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		return ^uint16(sum)
	}
	ipSum := checksum(tcpAck[:20])
	tcpAck[10], tcpAck[11] = byte(ipSum>>8), byte(ipSum)
	pseudo := make([]byte, 0, 12+20)
	pseudo = append(pseudo, 192, 0, 0, 2, 198, 51, 101, 20, 0, 6, 0, 20)
	pseudo = append(pseudo, tcpAck[20:]...)
	tcpSum := checksum(pseudo)
	tcpAck[36], tcpAck[37] = byte(tcpSum>>8), byte(tcpSum)

	frame, err := sandbox.AppendPacket(nil, tcpAck)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm the Carrier is pumping packets on stdout.
	if _, err := stdin.Write(frame); err != nil {
		t.Fatal(err)
	}
	pktBuf := make([]byte, sandbox.MaxPacket)
	if _, err := sandbox.ReadPacket(stdout, pktBuf); err != nil {
		t.Fatalf("reading initial RST from Carrier: %v\nstderr: %s", err, stderr.String())
	}

	// Send another packet that triggers a stdout write, then close stdout,
	// control and stdin immediately (simulating app crash).
	_, _ = stdin.Write(frame)
	_ = stdout.Close()
	_ = controlWrite.Close()
	_ = stdin.Close()

	_ = cmd.Wait()
	if cmd.ProcessState == nil {
		t.Fatal("missing process state")
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		t.Fatalf("Carrier was killed by signal %v (stderr: %s); must ignore SIGPIPE", ws.Signal(), stderr.String())
	}
}

// adjustQueuedJudgement deducts queue delay from LeaseFor and fails
// closed if the lease expired while queued.
func TestAdjustQueuedJudgementDeductsElapsed(t *testing.T) {
	j := sandbox.CarrierJudgement{Open: true, LeaseFor: 2 * time.Second, Interface: "en0", InterfaceChange: 1}
	got := adjustQueuedJudgement(j, 700*time.Millisecond)
	if !got.Open || got.LeaseFor != 1300*time.Millisecond {
		t.Errorf("after 700ms elapsed: got %+v, want Open=true LeaseFor=1.3s", got)
	}
	expired := adjustQueuedJudgement(j, 2*time.Second)
	if expired.Open || expired.LeaseFor != 0 {
		t.Errorf("after 2s elapsed: got %+v, want Open=false LeaseFor=0", expired)
	}
}

// Lock synchronously sends a lock judgement with an Ack and waits for
// the Carrier to echo that Ack on its reports pipe.
func TestCarrierLockWaitsForAck(t *testing.T) {
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer controlRead.Close()
	reportsRead, reportsWrite, err := os.Pipe()
	if err != nil {
		controlWrite.Close()
		t.Fatal(err)
	}
	defer reportsWrite.Close()

	st := newStream()
	toCarrierR, toCarrierW := io.Pipe()
	defer toCarrierR.Close()
	fromCarrierR, fromCarrierW := io.Pipe()
	defer fromCarrierW.Close()

	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	c := &Carrier{
		cmd:       cmd,
		control:   controlWrite,
		stream:    st,
		stopTimeout: 100 * time.Millisecond,
		wakeup:    make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
	go c.run([]byte(`{"allowedInterfaces":["lo0"],"resolver":"1.1.1.1"}`+"\n"), st, toCarrierW, fromCarrierR, bytes.NewReader(nil), reportsRead, Events{})
	t.Cleanup(c.Stop)

	acked := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(controlRead)
		if !sc.Scan() {
			return
		}
		for sc.Scan() {
			var j sandbox.CarrierJudgement
			if json.Unmarshal(sc.Bytes(), &j) == nil && j.Ack != 0 {
				line, _ := json.Marshal(sandbox.CarrierReport{Ack: j.Ack})
				_, _ = reportsWrite.Write(append(line, '\n'))
				close(acked)
				return
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		c.Lock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Carrier.Lock did not return after Ack")
	}
	select {
	case <-acked:
	default:
		t.Error("Carrier.Lock returned before Ack was written")
	}
}

// Concurrent Lock() callers coalesce onto a single in-flight Ack without
// timing out or killing the Carrier, open judgements arriving while
// suspended are suppressed, and Unlock() allows subsequent open judgements.
func TestCarrierConcurrentLockCoalescesAndSuppressesOpenJudgeWhileSuspended(t *testing.T) {
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer controlRead.Close()
	reportsRead, reportsWrite, err := os.Pipe()
	if err != nil {
		controlWrite.Close()
		t.Fatal(err)
	}
	defer reportsWrite.Close()

	st := newStream()
	toCarrierR, toCarrierW := io.Pipe()
	defer toCarrierR.Close()
	fromCarrierR, fromCarrierW := io.Pipe()
	defer fromCarrierW.Close()

	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	c := &Carrier{
		cmd:       cmd,
		control:   controlWrite,
		stream:    st,
		stopTimeout: 100 * time.Millisecond,
		wakeup:    make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
	go c.run([]byte(`{"allowedInterfaces":["lo0"],"resolver":"1.1.1.1"}`+"\n"), st, toCarrierW, fromCarrierR, bytes.NewReader(nil), reportsRead, Events{})
	t.Cleanup(c.Stop)

	gotCh := make(chan sandbox.CarrierJudgement, 16)
	releaseAck := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(controlRead)
		if !sc.Scan() {
			return
		}
		for sc.Scan() {
			var j sandbox.CarrierJudgement
			if json.Unmarshal(sc.Bytes(), &j) == nil {
				gotCh <- j
				if j.Ack != 0 {
					<-releaseAck
					line, _ := json.Marshal(sandbox.CarrierReport{Ack: j.Ack})
					_, _ = reportsWrite.Write(append(line, '\n'))
				}
			}
		}
	}()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Lock()
		}()
	}

	var firstLock sandbox.CarrierJudgement
	select {
	case firstLock = <-gotCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for lock judgement")
	}
	if firstLock.Open || firstLock.Held || !firstLock.Suspend || firstLock.Ack == 0 {
		t.Fatalf("first lock judgement = %+v, want Open=false Held=false Suspend=true Ack!=0", firstLock)
	}

	// Give concurrent Lock() callers time to join lockInFlight, then release Ack.
	time.Sleep(30 * time.Millisecond)
	close(releaseAck)

	locksDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(locksDone)
	}()
	select {
	case <-locksDone:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent Lock() callers did not coalesce and return")
	}

	// While suspended, an Open=true judgement from followGatekeeper is clamped.
	c.Judge(sandbox.CarrierJudgement{Open: true, LeaseFor: sandbox.LeaseDuration, Interface: "lo0", InterfaceChange: 1})
	select {
	case j := <-gotCh:
		if j.Open || j.Held || !j.Suspend {
			t.Fatalf("judgement while suspended = %+v, want Open=false Held=false Suspend=true", j)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for clamped judgement")
	}

	// After Unlock, a fresh Open=true judgement reaches the Carrier unsuspended.
	c.Unlock()
	c.Judge(sandbox.CarrierJudgement{Open: true, LeaseFor: sandbox.LeaseDuration, Interface: "lo0", InterfaceChange: 1})
	deadline := time.After(2 * time.Second)
	for {
		select {
		case j := <-gotCh:
			if j.Open && !j.Suspend {
				return
			}
		case <-deadline:
			t.Fatal("did not receive Open=true Suspend=false judgement after Unlock")
		}
	}
}

// When a queued open judgement's lease expires before delivery but its
// Hold still has time left, adjustQueuedJudgement transitions to Held
// instead of dropping Hold and cutting flows; once HoldFor also expires,
// Held is cleared.
func TestAdjustQueuedJudgementPreservesActiveHold(t *testing.T) {
	j := sandbox.CarrierJudgement{
		Open:     true,
		LeaseFor: 2 * time.Second,
		HoldFor:  30 * time.Second,
	}
	got := adjustQueuedJudgement(j, 3*time.Second)
	if got.Open || got.LeaseFor != 0 || !got.Held || got.HoldFor != 27*time.Second {
		t.Fatalf("after lease expired under Hold = %+v, want Open=false Held=true HoldFor=27s", got)
	}
	expired := adjustQueuedJudgement(j, 31*time.Second)
	if expired.Open || expired.LeaseFor != 0 || expired.Held || expired.HoldFor != 0 {
		t.Fatalf("after both lease and Hold expired = %+v, want Open=false Held=false HoldFor=0", expired)
	}
	noHold := adjustQueuedJudgement(sandbox.CarrierJudgement{Open: true, LeaseFor: 2 * time.Second}, 3*time.Second)
	if noHold.Open || noHold.Held || noHold.LeaseFor != 0 {
		t.Fatalf("without Hold after lease expired = %+v, want Open=false Held=false", noHold)
	}
}

// If Judge queues a clamped Suspend=true judgement while suspended and
// Unlock runs before writeControl drains it, Unlock clears Suspend on
// that pending judgement instead of leaving the Carrier wedged suspended.
func TestUnlockClearsSuspendOnQueuedPendingJudgement(t *testing.T) {
	c := &Carrier{
		suspended: true,
		wakeup:    make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
	c.Judge(sandbox.CarrierJudgement{Open: true, LeaseFor: sandbox.LeaseDuration, HoldFor: sandbox.HoldDuration})
	c.mu.Lock()
	if c.pending == nil || !c.pending.j.Suspend || c.pending.j.Open || c.pending.j.HoldFor != 0 {
		p := c.pending
		c.mu.Unlock()
		t.Fatalf("clamped pending judgement while suspended = %+v", p)
	}
	c.mu.Unlock()

	c.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended {
		t.Fatal("Carrier remained suspended after Unlock")
	}
	if c.pending == nil || c.pending.j.Suspend || c.pending.j.Open || c.pending.j.Held {
		t.Fatalf("pending judgement after Unlock = %+v, want Open=false Held=false Suspend=false", c.pending)
	}
}
