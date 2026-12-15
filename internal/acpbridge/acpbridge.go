// Package acpbridge is what a sandbox's ACP Bridge passes: it reads the
// messages of the Agent Client Protocol that an ACP client on this Mac
// and an agent in the sandbox's workstation send each other, judges
// each, and writes what crosses anew.
//
// A workstation is not trusted, and the protocol lets an agent ask its
// client to read and write files and to run commands where the client
// runs. So nothing is passed on as it was written, either way. A
// message is read with each member under its exact name, rebuilt from
// the members this package knows, and written again: what it does not
// know by name does not cross, and `_meta` crosses nowhere. The shapes
// are those of the protocol's first version, as its schema 1.35.0 of
// 23 November 2026 has them.
//
// The agent is told that its client offers nothing: no files, no
// terminal, no login in a terminal, no forms and none of the kinds of
// update a client has to ask for. What an agent asks of its client all
// the same, this package answers itself, with an error; the client
// never sees it. The agent works in the sandbox's Shared Folder: a path
// in it is written as each side has it, a session whose folder is
// outside it is refused, and no other path of this Mac reaches the
// workstation, nor any other path of the workstation the client, as a
// path. Paths are mapped by their text alone: the package reads no file
// and follows no link, starts nothing and opens nothing.
package acpbridge

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"zeolite/internal/sandbox"
)

// maxAgentRequests is how many of the agent's requests may wait for the
// client's answer at once: more than an agent asks its user at a time,
// and few enough that a workstation cannot make this Mac hold any
// number of them.
const maxAgentRequests = 64

// maxAgentQueue and maxAgentQueueBytes bound the messages waiting to be
// written to the workstation, so reading from the client or agent is
// decoupled from a blocked write without unbounded memory.
const (
	maxAgentQueue      = 64
	maxAgentQueueBytes = 2 * sandbox.ACPMaxLine
)

// errAgentWrite marks that writing to the workstation ended, so Serve
// defers to readAgent to report why the workstation's stream ended.
var errAgentWrite = errors.New("writing to the workstation ended")

// agentQueueStall bounds how long enqueue waits on a full queue whose
// drain goroutine makes no progress before treating the agent as wedged.
var agentQueueStall = 30 * time.Second

// The protocol's methods that cross, by who asks.
const (
	methodInitialize      = "initialize"
	methodAuthenticate    = "authenticate"
	methodLogout          = "logout"
	methodNewSession      = "session/new"
	methodLoadSession     = "session/load"
	methodResumeSession   = "session/resume"
	methodListSessions    = "session/list"
	methodDeleteSession   = "session/delete"
	methodCloseSession    = "session/close"
	methodSetMode         = "session/set_mode"
	methodSetConfigOption = "session/set_config_option"
	methodPrompt          = "session/prompt"
	methodCancel          = "session/cancel"

	methodUpdate            = "session/update"
	methodRequestPermission = "session/request_permission"

	methodCancelRequest = "$/cancel_request"
)

// JSON-RPC's error codes, as the bridge answers with them.
const (
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// refusal is why the bridge answers a request itself, with an error.
type refusal struct {
	code    int
	message string
	// data is what an agent's own error says besides, where it is one
	// that is passed on.
	data any
}

// bridge is one ACP Bridge at work: the folder both sides have, the two
// ways out, and the requests of each side that the other has not
// answered yet, each under its id with its method.
type bridge struct {
	folder   folder
	toClient *lineWriter
	toAgent  *agentWriter

	mu          sync.Mutex
	clientAsked map[string]string
	agentAsked  map[string]string
}

func newBridge(clientOut, workstation io.Writer, sharedFolder string) (*bridge, error) {
	f, err := newFolder(sharedFolder)
	if err != nil {
		return nil, err
	}
	return &bridge{
		folder:      f,
		toClient:    &lineWriter{w: clientOut},
		toAgent:     &agentWriter{direct: &lineWriter{w: workstation}},
		clientAsked: map[string]string{},
		agentAsked:  map[string]string{},
	}, nil
}

// Serve passes the protocol's messages between an ACP client, read
// from client and written to clientOut, and the agent whose standard
// streams workstation is, until either stream ends: then it closes
// workstation, which ends the agent, and returns why it ended, or nil
// where a stream simply ended. sharedFolder is the sandbox's Shared
// Folder as its path on this Mac, which the agent has at
// sandbox.SharedFolderPath.
//
// What the client still sends after the agent's stream ended is not
// read to its end: the caller's process ends then.
func Serve(client io.Reader, clientOut io.Writer, workstation io.ReadWriteCloser, sharedFolder string) error {
	b, err := newBridge(clientOut, workstation, sharedFolder)
	if err != nil {
		workstation.Close()
		return err
	}
	queue := newAgentQueue()
	b.toAgent = &agentWriter{queue: queue}

	closeWorkstation := sync.OnceFunc(func() { workstation.Close() })
	clientEnded := make(chan error, 1)
	agentEnded := make(chan error, 1)
	writeEnded := make(chan error, 1)
	go func() { clientEnded <- b.readClient(client) }()
	go func() { agentEnded <- b.readAgent(workstation) }()
	go func() { writeEnded <- queue.drain(workstation) }()

	select {
	case err = <-agentEnded:
	case err = <-clientEnded:
		if errors.Is(err, errAgentWrite) {
			closeWorkstation()
			err = <-agentEnded
		}
	case werr := <-writeEnded:
		if werr == nil {
			err = <-clientEnded
			break
		}
		// Writing to the workstation failed (for example, the agent
		// exited 127 because it is not installed). Defer to readAgent
		// so a clean EOF lets the caller inspect the exit status rather
		// than masking it behind a broken-pipe write error.
		closeWorkstation()
		err = <-agentEnded
	}
	queue.close(errAgentWrite)
	closeWorkstation()
	return err
}

// readClient takes the client's messages until its stream ends. A line
// too long is dropped: the client is this Mac's user's own program, and
// its next message is taken. Reading runs in a 1-ahead goroutine so a
// client disconnect wakes a blocked agent-queue enqueue immediately.
func (b *bridge) readClient(r io.Reader) error {
	type readItem struct {
		line []byte
		err  error
	}
	items := make(chan readItem)
	stop := make(chan struct{})
	defer close(stop)

	var (
		endMu     sync.Mutex
		clientEnd bool
		clientErr error
	)
	go func() {
		defer close(items)
		in := bufio.NewReaderSize(r, 64<<10)
		for {
			line, err := sandbox.ReadLine(in, sandbox.ACPMaxLine)
			if errors.Is(err, sandbox.ErrLineTooLong) {
				if err = sandbox.SkipLine(in); err == nil {
					continue
				}
			}
			if err != nil {
				endMu.Lock()
				clientEnd = true
				clientErr = streamEnd(err)
				endMu.Unlock()
				if b.toAgent != nil && b.toAgent.queue != nil {
					b.toAgent.queue.close(errAgentWrite)
				}
				select {
				case items <- readItem{err: err}:
				case <-stop:
				}
				return
			}
			cloned := bytes.Clone(line)
			select {
			case items <- readItem{line: cloned}:
			case <-stop:
				return
			}
		}
	}()

	for item := range items {
		if item.err != nil {
			return streamEnd(item.err)
		}
		if err := b.clientLine(item.line); err != nil {
			endMu.Lock()
			ended, endErr := clientEnd, clientErr
			endMu.Unlock()
			if ended && errors.Is(err, errAgentWrite) {
				return endErr
			}
			return err
		}
	}
	return nil
}

// readAgent takes the agent's messages until its stream ends. A line
// too long ends the bridge: a workstation that sends one is given no
// more of this Mac's time to read it.
func (b *bridge) readAgent(r io.Reader) error {
	in := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := sandbox.ReadLine(in, sandbox.ACPMaxLine)
		if errors.Is(err, sandbox.ErrLineTooLong) {
			return fmt.Errorf("the agent sent %w", err)
		}
		if err != nil {
			return streamEnd(err)
		}
		if err := b.agentLine(line); err != nil {
			return err
		}
	}
}

// streamEnd is why a stream's reading ended, nil where the stream
// simply ended or was closed.
func streamEnd(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}

// clientLine judges one line the client sent, and writes what follows
// from it: the message to the agent, or the bridge's own answer to the
// client. What is no message of the protocol is dropped. It returns an
// error only where nothing can be written any more.
func (b *bridge) clientLine(line []byte) error {
	m, ok := read(line)
	if !ok {
		return nil
	}
	switch m.kind {
	case isRequest:
		// A second request under an id that is still being answered is
		// refused, and not answered: an answer would be taken for the
		// first one's.
		if b.asked(b.clientAsked, m.key) {
			return nil
		}
		params, refused := b.requestToAgent(m.method, m.params)
		if refused != nil {
			return b.toClient.send(failure(m.id, *refused))
		}
		b.ask(b.clientAsked, m.key, m.method)
		return b.toAgent.send(request(m.id, m.method, params))
	case isNotification:
		// That a session's turn is cancelled, and that a request the
		// client made is withdrawn.
		var params object
		switch m.method {
		case methodCancel:
			params = object{}
			ok = needText(params, m.params, "sessionId")
		case methodCancelRequest:
			params, ok = b.withdrawal(m.params, b.clientAsked)
		default:
			ok = false
		}
		if ok {
			return b.toAgent.send(notification(m.method, params))
		}
	case isResult, isFailure:
		// The client answers what the agent asked it: a permission.
		if _, asked := b.answered(b.agentAsked, m.key); !asked {
			return nil
		}
		if m.kind == isFailure {
			return b.toAgent.send(failure(m.id, errorOf(m.failure)))
		}
		outcome, ok := permissionOutcome(m.result)
		if !ok {
			return b.toAgent.send(failure(m.id, refusal{code: codeInternalError, message: "the client's answer was not one the protocol has: ask again"}))
		}
		return b.toAgent.send(result(m.id, outcome))
	}
	return nil
}

// agentLine judges one line the agent sent, and writes what follows
// from it: the message to the client, or the bridge's own answer to the
// agent. What is no message of the protocol is dropped. It returns an
// error where nothing can be written any more, and where the agent
// keeps more requests waiting than it may.
func (b *bridge) agentLine(line []byte) error {
	m, ok := read(line)
	if !ok {
		return nil
	}
	switch m.kind {
	case isRequest:
		if b.asked(b.agentAsked, m.key) {
			return nil
		}
		// What an agent asks of its client is a permission, or is
		// answered here: the client never sees it. Refusals are sent
		// without blocking on a non-reading agent.
		if m.method != methodRequestPermission {
			return b.toAgent.trySend(failure(m.id, notOffered(m.method)))
		}
		params, ok := b.permissionRequest(m.params)
		if !ok {
			return b.toAgent.trySend(failure(m.id, refusal{code: codeInvalidParams, message: "the request is not as version 1 of the protocol has it"}))
		}
		if b.waiting(b.agentAsked) >= maxAgentRequests {
			return fmt.Errorf("the agent keeps more than %d requests waiting for an answer", maxAgentRequests)
		}
		b.ask(b.agentAsked, m.key, m.method)
		return b.toClient.send(request(m.id, m.method, params))
	case isNotification:
		// What a session did, and that a request the agent made is
		// withdrawn.
		var params object
		switch m.method {
		case methodUpdate:
			params, ok = b.sessionUpdate(m.params)
		case methodCancelRequest:
			params, ok = b.withdrawal(m.params, b.agentAsked)
		default:
			ok = false
		}
		if ok {
			return b.toClient.send(notification(m.method, params))
		}
	case isResult, isFailure:
		method, asked := b.answered(b.clientAsked, m.key)
		if !asked {
			return nil
		}
		if m.kind == isFailure {
			return b.toClient.send(failure(m.id, errorToClient(m.failure)))
		}
		rebuilt, ok := b.resultToClient(method, m.result)
		if !ok {
			return b.toClient.send(failure(m.id, refusal{code: codeInternalError, message: fmt.Sprintf("zeolite's ACP Bridge: the agent answered %s with what version 1 of the Agent Client Protocol does not have", method)}))
		}
		return b.toClient.send(result(m.id, rebuilt))
	}
	return nil
}

// withdrawal rebuilds the notification that a request is withdrawn: it
// crosses while that request, of the side that sends it, waits for its
// answer.
func (b *bridge) withdrawal(params object, asked map[string]string) (object, bool) {
	id, key, ok := requestID(params["requestId"])
	if !ok || !b.asked(asked, key) {
		return nil, false
	}
	return object{"requestId": id}, true
}

func (b *bridge) asked(table map[string]string, key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, asked := table[key]
	return asked
}

func (b *bridge) ask(table map[string]string, key, method string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	table[key] = method
}

// answered takes a request off those that wait, and says what it asked.
func (b *bridge) answered(table map[string]string, key string) (method string, asked bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	method, asked = table[key]
	delete(table, key)
	return method, asked
}

func (b *bridge) waiting(table map[string]string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(table)
}

// lineWriter writes one message on a line, whole, whoever else writes.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) send(m object) error {
	line, err := write(m)
	if err != nil {
		return err
	}
	return l.writeLine(line)
}

func (l *lineWriter) writeLine(line []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(line)
	return err
}

// agentWriter sends lines to the agent: through a bounded queue when
// served, or directly in synchronous unit tests.
type agentWriter struct {
	direct *lineWriter
	queue  *agentQueue
}

func (a *agentWriter) send(m object) error {
	line, err := write(m)
	if err != nil {
		return err
	}
	if a.queue != nil {
		return a.queue.enqueue(line, true)
	}
	return a.direct.writeLine(line)
}

func (a *agentWriter) trySend(m object) error {
	line, err := write(m)
	if err != nil {
		return err
	}
	if a.queue != nil {
		return a.queue.enqueue(line, false)
	}
	return a.direct.writeLine(line)
}

// agentQueue decouples readers from writes to the workstation, bounded
// in both message count and bytes.
type agentQueue struct {
	mu       sync.Mutex
	cond     *sync.Cond
	pending  [][]byte
	bytes    int
	drained  uint64
	closed   bool
	closeErr error
}

func newAgentQueue() *agentQueue {
	q := &agentQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *agentQueue) hasRoom(n int) bool {
	return len(q.pending) == 0 || (len(q.pending) < maxAgentQueue && q.bytes+n <= maxAgentQueueBytes)
}

func (q *agentQueue) enqueue(line []byte, block bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed && !q.hasRoom(len(line)) {
		if !block {
			return errors.New("the agent is not reading its input")
		}
		lastDrained := q.drained
		stalled := false
		timer := time.AfterFunc(agentQueueStall, func() {
			q.mu.Lock()
			if !q.closed && q.drained == lastDrained {
				stalled = true
				q.cond.Broadcast()
			}
			q.mu.Unlock()
		})
		for !q.closed && !q.hasRoom(len(line)) && !stalled {
			q.cond.Wait()
		}
		timer.Stop()
		if stalled && !q.closed && !q.hasRoom(len(line)) && q.drained == lastDrained {
			q.closed = true
			q.closeErr = errAgentWrite
			q.cond.Broadcast()
			return errors.New("the agent is not reading its input")
		}
	}
	if q.closed {
		if q.closeErr != nil {
			return q.closeErr
		}
		return io.ErrClosedPipe
	}
	q.pending = append(q.pending, line)
	q.bytes += len(line)
	q.cond.Broadcast()
	return nil
}

func (q *agentQueue) next() ([]byte, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.pending) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.pending) == 0 {
		return nil, false
	}
	line := q.pending[0]
	q.pending[0] = nil
	q.pending = q.pending[1:]
	if len(q.pending) == 0 {
		q.pending = q.pending[:0]
	}
	q.bytes -= len(line)
	q.drained++
	q.cond.Broadcast()
	return line, true
}

func (q *agentQueue) close(err error) {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		q.closeErr = err
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

func (q *agentQueue) drain(w io.Writer) error {
	for {
		line, ok := q.next()
		if !ok {
			return nil
		}
		if _, err := w.Write(line); err != nil {
			q.close(errAgentWrite)
			return err
		}
	}
}
