package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"

	"zeolite/internal/sandbox"
)

// A sandbox's Link is reached from its workstation in two steps. The
// app runs `supervisor link` in the workstation, and its standard
// streams are the Link: asks go out on it, and answers come back. The
// link listens on a socket of the workstation's own, a file under /tmp.
// Whatever asks something of the app there, as the MCP server by which
// an agent runs Host Tools does, connects to that socket, writes its
// ask and waits for its answer: one connection is one ask, and closing
// it withdraws the ask.

// linkSocket is where the link listens.
var linkSocket = filepath.Join(sandbox.SupervisorDir, "link.sock")

func encodeLinkLine(r sandbox.LinkRequest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// link carries the asks that arrive on the socket to the app, on out,
// and each answer that comes back on in to whoever asked. It returns
// when in ends: the sandbox is stopping.
func link(socket string, in io.Reader, out io.Writer) error {
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return err
	}
	os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(socket)
	// The workstation's user, and nobody else there is.
	os.Chmod(socket, 0o600)

	var (
		mu      sync.Mutex
		next    uint64
		waiting = map[uint64]chan sandbox.LinkAnswer{}
		outMu   sync.Mutex
	)
	writeLine := func(line []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		_, err := out.Write(line)
		return err
	}
	done := make(chan struct{})
	defer close(done)

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var r sandbox.LinkRequest
				if err := json.NewDecoder(io.LimitReader(conn, sandbox.LinkMaxLine)).Decode(&r); err != nil {
					return
				}
				mu.Lock()
				next++
				r.ID, r.Cancel = next, false
				mu.Unlock()

				line, err := encodeLinkLine(r)
				if err != nil {
					return
				}
				if len(line) > sandbox.LinkMaxLine {
					json.NewEncoder(conn).Encode(sandbox.LinkAnswer{
						ID:      r.ID,
						Refused: "the call is larger than may be sent: pass fewer or shorter arguments",
					})
					return
				}

				answer := make(chan sandbox.LinkAnswer, 1)
				mu.Lock()
				waiting[r.ID] = answer
				mu.Unlock()

				if err := writeLine(line); err != nil {
					mu.Lock()
					delete(waiting, r.ID)
					mu.Unlock()
					return
				}

				// Whoever asked says nothing more: when its end of the
				// connection closes, it has stopped waiting.
				left := make(chan struct{})
				go func() {
					io.Copy(io.Discard, conn)
					close(left)
				}()
				select {
				case a := <-answer:
					json.NewEncoder(conn).Encode(a)
				case <-left:
					mu.Lock()
					delete(waiting, r.ID)
					mu.Unlock()
					if cancelLine, err := encodeLinkLine(sandbox.LinkRequest{ID: r.ID, Cancel: true}); err == nil {
						writeLine(cancelLine)
					}
				case <-done:
					mu.Lock()
					delete(waiting, r.ID)
					mu.Unlock()
				}
			}()
		}
	}()

	answers := json.NewDecoder(in)
	for {
		var a sandbox.LinkAnswer
		if err := answers.Decode(&a); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		mu.Lock()
		answer := waiting[a.ID]
		delete(waiting, a.ID)
		mu.Unlock()
		if answer != nil {
			answer <- a
		}
	}
}

// ask hands one ask to the link and waits for its answer. Closing stop
// withdraws it. Why it has no answer is said to an agent, as a tool's
// answer: in the agent's words, a call and what answers it, and none of
// the app's.
func ask(socket string, r sandbox.LinkRequest, stop <-chan struct{}) (sandbox.LinkAnswer, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return sandbox.LinkAnswer{}, errors.New("what answers this tool is not connected now")
	}
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			conn.Close()
		case <-done:
		}
	}()
	enc := json.NewEncoder(conn)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return sandbox.LinkAnswer{}, err
	}
	var a sandbox.LinkAnswer
	if err := json.NewDecoder(conn).Decode(&a); err != nil {
		return sandbox.LinkAnswer{}, errors.New("the call ended before it was answered: try again")
	}
	return a, nil
}
