// Package carrier is the app's side of a sandbox's Carrier. It holds
// the Carrier's program, starts one for a sandbox under the Carrier
// Wall, hands it the sandbox's Packet stream as opaque bytes, passes on
// what the gatekeeper says of the gate, and hears which Interface is in
// use.
//
// The app itself reads no packet and makes no connection for a sandbox:
// the Carrier does, in a process of its own that can do nothing else of
// this Mac. If that process ends, the sandbox's packets go nowhere.
//
// The Carrier and its wall are built from cmd/carrier by `go generate`
// and embedded here, so the app carries them.
package carrier

//go:generate env GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/carrier-arm64 ../../cmd/carrier
//go:generate env GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/carrier-amd64 ../../cmd/carrier
//go:generate cp ../../cmd/carrier/carrier.sb bin/carrier.sb

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"zeolite/internal/sandbox"
)

//go:embed bin/*
var embedded embed.FS

const (
	// sandboxExec is the system's program that starts another under a
	// Seatbelt profile.
	sandboxExec = "/usr/bin/sandbox-exec"
	// carrierMaxLine bounds one line read from the Carrier's stderr or
	// report stream; longer lines are skipped so draining never stalls.
	carrierMaxLine = 64 << 10
	// defaultStopTimeout is how long Stop waits for a Carrier to exit
	// after its control pipe and Packet stream close before killing it.
	defaultStopTimeout = 2 * time.Second
	// lockAckTimeout is how long Lock waits for the Carrier to confirm
	// it has ended every flow before killing the process.
	lockAckTimeout = 500 * time.Millisecond
)

// Program is the Carrier's program on this Mac's disk, with its wall.
type Program struct {
	path string
	wall string
}

// Install writes the Carrier's program under the app's data directory,
// or finds it there as this build of the app has it.
func Install(dataDir string) (*Program, error) {
	binary, err := embedded.ReadFile("bin/carrier-" + runtime.GOARCH)
	if err != nil {
		return nil, errors.New("no Carrier built for this Mac: run `go generate ./internal/carrier`")
	}
	wall, err := embedded.ReadFile("bin/carrier.sb")
	if err != nil {
		return nil, errors.New("the Carrier Wall is not built in: run `go generate ./internal/carrier`")
	}
	if _, err := os.Stat(sandboxExec); err != nil {
		return nil, fmt.Errorf("this Mac has no %s: a Carrier is never run without the Carrier Wall", sandboxExec)
	}
	dir := filepath.Join(dataDir, "bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "carrier")
	// Seatbelt names the program by the path it resolves to.
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		path = filepath.Join(resolved, "carrier")
	}
	if have, err := os.ReadFile(path); err != nil || !bytes.Equal(have, binary) {
		tmp := path + ".tmp"
		os.Remove(tmp)
		if err := os.WriteFile(tmp, binary, 0o755); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, path); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(path, 0o755); err != nil {
		return nil, err
	}
	return &Program{path: path, wall: string(wall)}, nil
}

type pendingJudgement struct {
	j        sandbox.CarrierJudgement
	queuedAt time.Time
}

// Carrier is one sandbox's Carrier, running.
type Carrier struct {
	cmd       *exec.Cmd
	control   *os.File
	stream    io.Closer
	stopTimeout time.Duration

	closeControlOnce sync.Once
	mu               sync.Mutex
	stopped          bool
	suspended        bool
	pending          *pendingJudgement
	lockPending      *sandbox.CarrierJudgement
	lockInFlight     chan struct{}
	lockAckID        uint64
	ackSeq           atomic.Uint64
	wakeup           chan struct{}
	done             chan struct{}
}

// Events are what a Carrier tells the app. Each is called from a
// goroutine of the Carrier's.
type Events struct {
	// Report is called when the Interface in use changes.
	Report func(sandbox.CarrierReport)
	// Said is called with each line the Carrier writes for the log.
	Said func(line string)
	// Ended is called once, when the Carrier's process is gone: by Stop,
	// or by itself, which is the end of the sandbox's way out.
	Ended func(err error)
}

// Start runs a Carrier for one sandbox, under the Carrier Wall, and
// gives it the sandbox's Packet stream. The stream's bytes pass through
// the app unread, both ways.
func (p *Program) Start(cfg sandbox.CarrierConfig, stream io.ReadWriteCloser, events Events) (*Carrier, error) {
	first, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	reportsRead, reportsWrite, err := os.Pipe()
	if err != nil {
		controlRead.Close()
		controlWrite.Close()
		return nil, err
	}
	cmd := exec.Command(sandboxExec, "-D", "CARRIER="+p.path, "-p", p.wall, p.path)
	// The Carrier is told nothing of the app's own environment.
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{controlRead, reportsWrite} // descriptors 3 and 4
	toCarrier, err := cmd.StdinPipe()
	if err == nil {
		var fromCarrier io.ReadCloser
		if fromCarrier, err = cmd.StdoutPipe(); err == nil {
			var said io.ReadCloser
			if said, err = cmd.StderrPipe(); err == nil {
				if err = cmd.Start(); err == nil {
					c := &Carrier{
						cmd:       cmd,
						control:   controlWrite,
						stream:    stream,
						stopTimeout: defaultStopTimeout,
						wakeup:    make(chan struct{}, 1),
						done:      make(chan struct{}),
					}
					controlRead.Close()
					reportsWrite.Close()
					go c.run(append(first, '\n'), stream, toCarrier, fromCarrier, said, reportsRead, events)
					return c, nil
				}
			}
		}
	}
	for _, f := range []*os.File{controlRead, controlWrite, reportsRead, reportsWrite} {
		f.Close()
	}
	return nil, fmt.Errorf("starting the Carrier: %w", err)
}

func (c *Carrier) closeControl() {
	c.closeControlOnce.Do(func() {
		_ = c.control.Close()
	})
}

func (c *Carrier) signalWakeup() {
	select {
	case c.wakeup <- struct{}{}:
	default:
	}
}

// writeControl serializes all writes to the Carrier's control pipe off
// the caller's lock: first (CarrierConfig) is always written as line 1
// before any judgement from Judge() or Lock() can reach the pipe.
// Any elapsed queue delay is subtracted from LeaseFor before writing so
// a stalled pipe cannot extend a lease past its remaining duration.
func (c *Carrier) writeControl(first []byte, done chan<- struct{}) {
	defer close(done)
	if _, err := c.control.Write(first); err != nil {
		return
	}
	for {
		c.mu.Lock()
		lockJ := c.lockPending
		c.lockPending = nil
		var pending *pendingJudgement
		if lockJ == nil {
			pending = c.pending
			c.pending = nil
		}
		stopped := c.stopped
		c.mu.Unlock()
		if stopped {
			c.closeControl()
			return
		}
		var j sandbox.CarrierJudgement
		has := false
		switch {
		case lockJ != nil:
			j = *lockJ
			has = true
		case pending != nil:
			j = adjustQueuedJudgement(pending.j, time.Since(pending.queuedAt))
			has = true
		}
		if has {
			line, err := json.Marshal(j)
			if err != nil {
				continue
			}
			line = append(line, '\n')
			if _, err := c.control.Write(line); err != nil {
				return
			}
			continue
		}
		<-c.wakeup
	}
}

func adjustQueuedJudgement(j sandbox.CarrierJudgement, elapsed time.Duration) sandbox.CarrierJudgement {
	if elapsed <= 0 {
		return j
	}
	if j.HoldFor > 0 {
		if elapsed >= j.HoldFor {
			j.HoldFor = 0
			j.Held = false
		} else {
			j.HoldFor -= elapsed
		}
	}
	if !j.Open || j.LeaseFor <= 0 {
		return j
	}
	if elapsed >= j.LeaseFor {
		j.Open = false
		j.LeaseFor = 0
		if j.HoldFor > 0 {
			j.Held = true
		}
		return j
	}
	j.LeaseFor -= elapsed
	return j
}

func (c *Carrier) completeAck(id uint64) {
	c.mu.Lock()
	var ch chan struct{}
	if c.lockInFlight != nil && c.lockAckID == id {
		ch = c.lockInFlight
		c.lockInFlight = nil
		c.lockAckID = 0
	}
	c.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// readLines reads bounded lines from r using sandbox.ReadLine, skipping
// overlong lines via sandbox.SkipLine so draining never stalls.
func readLines(r io.Reader, handle func([]byte)) {
	br := bufio.NewReader(r)
	for {
		line, err := sandbox.ReadLine(br, carrierMaxLine)
		if errors.Is(err, sandbox.ErrLineTooLong) {
			if sandbox.SkipLine(br) != nil {
				return
			}
			continue
		}
		if err != nil {
			return
		}
		handle(line)
	}
}

// run moves the Packet stream between the sandbox and the Carrier, and
// hears the Carrier, until its process is gone.
func (c *Carrier) run(first []byte, stream io.ReadWriteCloser, toCarrier io.WriteCloser, fromCarrier, said io.Reader, reports *os.File, events Events) {
	writerDone := make(chan struct{})
	go c.writeControl(first, writerDone)

	var copies sync.WaitGroup
	copies.Add(4)
	go func() {
		defer copies.Done()
		io.Copy(toCarrier, stream)
		// The sandbox's end of the stream is gone: so is what it carried.
		toCarrier.Close()
	}()
	go func() {
		defer copies.Done()
		io.Copy(stream, fromCarrier)
		// The Carrier's end is gone: the sandbox's device goes with it.
		stream.Close()
	}()
	go func() {
		defer copies.Done()
		readLines(said, func(line []byte) {
			if events.Said != nil {
				events.Said(string(line))
			}
		})
	}()
	go func() {
		defer copies.Done()
		defer reports.Close()
		readLines(reports, func(line []byte) {
			var r sandbox.CarrierReport
			if json.Unmarshal(line, &r) == nil {
				if r.Ack != 0 {
					c.completeAck(r.Ack)
					return
				}
				if events.Report != nil {
					events.Report(r)
				}
			}
		})
	}()
	copies.Wait()
	err := c.cmd.Wait()
	c.mu.Lock()
	wasStopped := c.stopped
	c.stopped = true
	c.mu.Unlock()
	c.signalWakeup()
	c.closeControl()
	<-writerDone
	if wasStopped {
		err = nil
	}
	close(c.done)
	if events.Ended != nil {
		events.Ended(err)
	}
}

// Judge passes on what the gatekeeper last said of the gate without
// blocking on the Carrier's control pipe.
func (c *Carrier) Judge(j sandbox.CarrierJudgement) {
	now := time.Now()
	c.mu.Lock()
	if !c.stopped {
		if c.suspended {
			j.Open = false
			j.LeaseFor = 0
			j.Held = false
			j.HoldFor = 0
			j.Suspend = true
		}
		c.pending = &pendingJudgement{j: j, queuedAt: now}
	}
	c.mu.Unlock()
	c.signalWakeup()
}

// Lock synchronously locks the Carrier (ending every flow) and waits
// briefly for the Carrier to confirm before returning. Concurrent callers
// share the in-flight lock Ack. If the Carrier does not confirm in time,
// it is killed so no flow survives sleep.
func (c *Carrier) Lock() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	c.suspended = true
	c.pending = nil
	var (
		ch   chan struct{}
		id   uint64
		wake bool
	)
	if c.lockInFlight != nil {
		ch = c.lockInFlight
		id = c.lockAckID
	} else {
		id = c.ackSeq.Add(1)
		ch = make(chan struct{})
		c.lockInFlight = ch
		c.lockAckID = id
		c.lockPending = &sandbox.CarrierJudgement{Open: false, Held: false, Suspend: true, Ack: id}
		wake = true
	}
	c.mu.Unlock()
	if wake {
		c.signalWakeup()
	}

	select {
	case <-ch:
		return
	case <-c.done:
		return
	case <-time.After(lockAckTimeout):
		c.mu.Lock()
		if c.lockAckID == id && c.lockInFlight == ch {
			c.lockInFlight = nil
			c.lockAckID = 0
		}
		c.mu.Unlock()
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
	}
}

// Unlock lifts the suspend latch set by Lock so subsequent judgements
// from the gatekeeper may open or hold the Carrier again.
func (c *Carrier) Unlock() {
	c.mu.Lock()
	if !c.stopped && c.suspended {
		c.suspended = false
		if c.pending == nil {
			c.pending = &pendingJudgement{
				j:        sandbox.CarrierJudgement{Open: false, Held: false, Suspend: false},
				queuedAt: time.Now(),
			}
		} else {
			c.pending.j.Suspend = false
		}
	}
	c.mu.Unlock()
	c.signalWakeup()
}

// Stop ends the Carrier: it resets every connection it holds and exits,
// killing the process if it does not exit within its stop timeout. The
// sandbox's Packet stream is closed.
func (c *Carrier) Stop() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		<-c.done
		return
	}
	c.stopped = true
	timeout := c.stopTimeout
	c.mu.Unlock()
	// The end of what the app tells it is how the Carrier is told to end.
	c.signalWakeup()
	c.closeControl()
	c.stream.Close()
	select {
	case <-c.done:
		return
	case <-time.After(timeout):
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		<-c.done
	}
}
