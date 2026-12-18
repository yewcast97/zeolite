package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"sync"
	"unicode"

	"github.com/moby/moby/client"

	"zeolite/internal/sandbox"
	"zeolite/internal/sandboximage"
)

// TerminalSession is the connection of one Terminal Session: a login
// shell in a sandbox's workstation, on a TTY. What it prints is read
// from the connection and what is typed is written to it.
type TerminalSession struct {
	o           *Orchestrator
	pod         *pod
	container   string
	id          string
	execID      string
	stream      client.HijackedResponse
	detachOnce  sync.Once
	wasStopping bool
	closeOnce   sync.Once
}

// sessionCommand is the command a Terminal Session runs in the
// workstation. The supervisor records it as this session's, so that
// Close can end it: Docker would leave it running. When from is non-empty,
// the supervisor starts the login shell in that session's working directory.
func sessionCommand(id, from string) []string {
	if from != "" {
		return []string{sandboximage.SupervisorPath, "shell", id, from}
	}
	return []string{sandboximage.SupervisorPath, "shell", id}
}

// OpenTerminalSession starts a Terminal Session in the sandbox's
// workstation: a login shell, as the agent's user, in /workspace, or in the
// working directory of fromSessionID when it names an open session of this
// sandbox. Whatever else runs in it, its user starts there by typing.
func (o *Orchestrator) OpenTerminalSession(ctx context.Context, sandboxID, fromSessionID string) (*TerminalSession, error) {
	o.mu.Lock()
	p := o.running[sandboxID]
	o.mu.Unlock()
	if p == nil {
		return nil, fmt.Errorf("the sandbox is not running")
	}
	p.mu.Lock()
	ws := p.workstation
	ready := p.workstationReady
	if fromSessionID != "" && !p.sessions[fromSessionID] {
		fromSessionID = ""
	}
	p.mu.Unlock()
	if !ready || ws == "" {
		return nil, fmt.Errorf("the sandbox is not running")
	}
	raw := make([]byte, 8)
	rand.Read(raw)
	id := hex.EncodeToString(raw)

	size := client.ConsoleSize{Height: 24, Width: 80}
	created, err := o.docker.ExecCreate(ctx, ws, client.ExecCreateOptions{
		User:         sandboximage.WorkstationUser,
		TTY:          true,
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		ConsoleSize:  size,
		Env:          []string{"TERM=xterm-256color"},
		WorkingDir:   sandbox.HomePath,
		Cmd:          sessionCommand(id, fromSessionID),
	})
	if err != nil {
		return nil, fmt.Errorf("starting a terminal session: %w", err)
	}
	attached, err := o.docker.ExecAttach(ctx, created.ID, client.ExecAttachOptions{TTY: true, ConsoleSize: size})
	if err != nil {
		return nil, fmt.Errorf("starting a terminal session: %w", err)
	}
	p.mu.Lock()
	if p.sessions == nil {
		p.sessions = map[string]bool{}
	}
	p.sessions[id] = true
	p.mu.Unlock()
	return &TerminalSession{o: o, pod: p, container: ws, id: id, execID: created.ID, stream: attached.HijackedResponse}, nil
}

// HasSession reports whether a Terminal Session of this ID is open in a
// sandbox's workstation: one the app opened there, and has not closed.
// What a workstation says of a session is taken only for such a one.
func (o *Orchestrator) HasSession(sandboxID, sessionID string) bool {
	o.mu.Lock()
	p := o.running[sandboxID]
	o.mu.Unlock()
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[sessionID]
}

// SharedFolderOf returns the Mac path of the Shared Folder mounted by a
// running sandbox, or empty if the sandbox is not running or has none.
func (o *Orchestrator) SharedFolderOf(sandboxID string) string {
	o.mu.Lock()
	p := o.running[sandboxID]
	o.mu.Unlock()
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopping {
		return ""
	}
	return p.sharedFolder
}

// PasteImage writes an image into a running sandbox's workstation under
// sandbox.PasteDir by invoking supervisor paste and returns its
// workstation path.
func (o *Orchestrator) PasteImage(ctx context.Context, sandboxID, ext string, data []byte) (string, error) {
	if !sandbox.ValidPasteImageExt(ext) {
		return "", fmt.Errorf("unsupported image extension %q", ext)
	}
	if len(data) == 0 || len(data) > sandbox.MaxPasteImageBytes {
		return "", fmt.Errorf("image size %d is out of range", len(data))
	}
	o.mu.Lock()
	p := o.running[sandboxID]
	o.mu.Unlock()
	if p == nil {
		return "", fmt.Errorf("the sandbox is not running")
	}
	p.mu.Lock()
	ws := p.workstation
	ready := p.workstationReady
	stopping := p.stopping
	p.mu.Unlock()
	if !ready || stopping || ws == "" {
		return "", fmt.Errorf("the sandbox is not running")
	}
	out, code, err := o.exec(ctx, ws, sandboximage.WorkstationUser, data, sandboximage.SupervisorPath, "paste", ext)
	if err != nil {
		return "", fmt.Errorf("storing pasted image: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("storing pasted image: exit %d: %s", code, strings.TrimSpace(out))
	}
	got := strings.TrimSpace(out)
	if !validPasteWorkstationPath(got, ext) {
		return "", fmt.Errorf("unexpected pasted image path %q", got)
	}
	return got, nil
}

func validPasteWorkstationPath(p, ext string) bool {
	if p == "" || path.Clean(p) != p || !strings.HasPrefix(p, sandbox.PasteDir+"/") {
		return false
	}
	base := strings.TrimPrefix(p, sandbox.PasteDir+"/")
	if strings.Contains(base, "/") || !strings.HasPrefix(base, "image-") || !strings.HasSuffix(base, ext) {
		return false
	}
	return !strings.ContainsFunc(base, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	})
}

// ID is the session's ID in its workstation: the name under which the
// supervisor recorded it, and reports on it.
func (s *TerminalSession) ID() string { return s.id }

func (s *TerminalSession) Read(p []byte) (int, error)  { return s.stream.Reader.Read(p) }
func (s *TerminalSession) Write(p []byte) (int, error) { return s.stream.Conn.Write(p) }

// Resize tells the shell's TTY the size of the terminal that shows it.
func (s *TerminalSession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return fmt.Errorf("terminal size %dx%d must be positive", cols, rows)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dockerCallTimeout)
	defer cancel()
	_, err := s.o.docker.ExecResize(ctx, s.execID, client.ExecResizeOptions{
		Height: uint(rows),
		Width:  uint(cols),
	})
	return err
}

// Detach immediately drops the session from the pod's open sessions and
// closes its hijacked stream without blocking on Docker exec. It reports
// whether the pod was already stopping when detached.
func (s *TerminalSession) Detach() bool {
	s.detachOnce.Do(func() {
		s.pod.mu.Lock()
		delete(s.pod.sessions, s.id)
		s.wasStopping = s.pod.stopping
		s.pod.mu.Unlock()
		s.stream.Close()
	})
	return s.wasStopping
}

// Close ends the session: the connection closes, and the shell and
// everything started from it are hung up unless the pod is already stopping.
func (s *TerminalSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.Detach() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), dockerCallTimeout)
		defer cancel()
		out, code, execErr := s.o.exec(ctx, s.container, sandboximage.WorkstationUser, nil, sandboximage.SupervisorPath, "hangup", s.id)
		if execErr != nil {
			err = execErr
		} else if code != 0 {
			err = fmt.Errorf("hanging up session %s: exit %d: %s", s.id, code, strings.TrimSpace(out))
		}
	})
	return err
}
