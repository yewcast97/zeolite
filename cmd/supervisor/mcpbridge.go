package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zeolite/internal/sandbox"
)

// mcpCallSocket is where bridges send the calls they see, for the
// supervisor to report. It is a datagram socket: a bridge that cannot
// reach it loses the record and carries on.
var mcpCallSocket = filepath.Join(sandbox.SupervisorDir, "mcp-calls.sock")

// summaryLimit is how much of a message's payload is logged.
const summaryLimit = 240

func listenMCPCalls() (*net.UnixConn, error) {
	os.Remove(mcpCallSocket)
	return net.ListenUnixgram("unixgram", &net.UnixAddr{Name: mcpCallSocket, Net: "unixgram"})
}

// browserTabWords is what the browser MCP bridge tells an agent in both
// the server's initialize instructions and the tab-related tools'
// descriptions so unused tabs do not accumulate in memory.
const browserTabWords = "Close each tab when you are done with it (with `browser_tabs` action `\"close\"`), and call `browser_close` when you finish browsing so no tabs stay open, to release memory."

// browserTabGuidanceTools are the Playwright MCP tools whose descriptions
// carry browserTabWords so clients that ignore server instructions still
// surface the guidance to the model.
var browserTabGuidanceTools = map[string]bool{
	"browser_navigate": true,
	"browser_tabs":     true,
	"browser_close":    true,
}

const maxTrackedBridgeRequests = 64

func validCDPTargetID(id string) bool {
	if id == "" || len(id) > 512 || id == "." || id == ".." {
		return false
	}
	if strings.ContainsAny(id, "/\\?# \t\r\n") {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return false
		}
	}
	return true
}

// closeBrowserPages closes every open page target of the local Chromium
// daemon on port. Playwright MCP's browser_close over --cdp-endpoint only
// disconnects Playwright's CDP client without closing any tab in Chromium,
// so running this when a browser_close call finishes makes browser_close
// actually close the agent's open pages and release their renderer memory.
func closeBrowserPages(port int) {
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Get(base + "/json/list")
	if err != nil {
		return
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if rerr != nil || resp.StatusCode != http.StatusOK {
		return
	}
	var targets []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if json.Unmarshal(body, &targets) != nil {
		return
	}
	for _, t := range targets {
		if t.Type != "page" || !validCDPTargetID(t.ID) {
			continue
		}
		if cresp, cerr := client.Get(base + "/json/close/" + t.ID); cerr == nil {
			io.Copy(io.Discard, io.LimitReader(cresp.Body, 4<<10))
			cresp.Body.Close()
		}
	}
}

// browserBridge watches initialize, tools/list, and browser_close requests
// on the browser MCP bridge: it attaches browserTabWords to initialize and
// tools/list replies, and closes the agent daemon's open pages when
// browser_close finishes while leaving all other traffic untouched.
type browserBridge struct {
	mu             sync.Mutex
	pending        map[string]string
	onBrowserClose func()
}

func newBrowserBridge(onBrowserClose func()) *browserBridge {
	return &browserBridge{
		pending:        map[string]string{},
		onBrowserClose: onBrowserClose,
	}
}

func normalizeRPCID(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return "", false
	}
	norm, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(norm), true
}

func (b *browserBridge) noteRequest(line []byte) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(line, &req) != nil {
		return
	}
	kind := ""
	switch req.Method {
	case "initialize", "tools/list":
		kind = req.Method
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(req.Params, &p) == nil && p.Name == "browser_close" {
			kind = "browser_close"
		}
	}
	if kind == "" {
		return
	}
	id, ok := normalizeRPCID(req.ID)
	if !ok {
		return
	}
	b.mu.Lock()
	if _, exists := b.pending[id]; exists || len(b.pending) < maxTrackedBridgeRequests {
		b.pending[id] = kind
	}
	b.mu.Unlock()
}

func (b *browserBridge) rewriteResponse(line []byte) []byte {
	b.mu.Lock()
	empty := len(b.pending) == 0
	b.mu.Unlock()
	if empty {
		return line
	}
	var hdr struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(line, &hdr) != nil {
		return line
	}
	id, ok := normalizeRPCID(hdr.ID)
	if !ok {
		return line
	}
	b.mu.Lock()
	method, tracked := b.pending[id]
	if tracked {
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if !tracked {
		return line
	}
	var msg map[string]any
	if json.Unmarshal(line, &msg) != nil || msg["error"] != nil {
		return line
	}
	result, ok := msg["result"].(map[string]any)
	if !ok {
		return line
	}
	if method == "browser_close" {
		if isErr, _ := result["isError"].(bool); !isErr && b.onBrowserClose != nil {
			b.onBrowserClose()
		}
		return line
	}
	changed := false
	switch method {
	case "initialize":
		existing, _ := result["instructions"].(string)
		if !strings.Contains(existing, browserTabWords) {
			if strings.TrimSpace(existing) == "" {
				result["instructions"] = browserTabWords
			} else {
				result["instructions"] = strings.TrimRight(existing, "\n") + "\n\n" + browserTabWords
			}
			changed = true
		}
	case "tools/list":
		tools, ok := result["tools"].([]any)
		if !ok {
			return line
		}
		for _, rawTool := range tools {
			tool, ok := rawTool.(map[string]any)
			if !ok {
				continue
			}
			toolName, _ := tool["name"].(string)
			if !browserTabGuidanceTools[toolName] {
				continue
			}
			desc, _ := tool["description"].(string)
			if strings.Contains(desc, browserTabWords) {
				continue
			}
			desc = strings.TrimSpace(desc)
			if desc == "" {
				tool["description"] = browserTabWords
			} else {
				if !strings.HasSuffix(desc, ".") && !strings.HasSuffix(desc, "!") && !strings.HasSuffix(desc, "?") {
					desc += "."
				}
				tool["description"] = desc + " " + browserTabWords
			}
			changed = true
		}
	}
	if !changed {
		return line
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(msg); err != nil {
		return line
	}
	out := buf.Bytes()
	if !bytes.HasSuffix(line, []byte("\n")) {
		out = bytes.TrimSuffix(out, []byte("\n"))
	}
	return out
}

// bridged is the command line of the MCP server of a name: this program
// as the server by which an agent tells its user of its state, the
// Playwright MCP server for the agent's window of the Web Test Browser,
// or this program as the server by which an agent runs Host Tools where
// the sandbox is given some. A name the sandbox has no server of is an
// error: an entry of an agent's registry names nothing else to run.
func bridged(cfg sandbox.SupervisorConfig, self, name string) ([]string, error) {
	switch {
	case name == sandbox.StateServer:
		return []string{self, "state"}, nil
	case name == sandbox.BrowserServer:
		return []string{"playwright-mcp", "--cdp-endpoint", fmt.Sprintf("http://127.0.0.1:%d", sandbox.AgentBrowserPort)}, nil
	case name == sandbox.HostToolServer && cfg.HostTools != nil:
		return []string{self, "host-tools"}, nil
	}
	return nil, fmt.Errorf("there is no MCP server %q here", name)
}

// mcpBridge runs the sandbox's MCP server of a name, which speaks over
// standard input and output, passing each line through (enriching
// initialize and tools/list on the browser server with browserTabWords)
// and logging what crosses.
func mcpBridge(name string) error {
	cfg, err := readConfig(configPath)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	command, err := bridged(cfg, self, name)
	if err != nil {
		return err
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = os.Environ()
	cmd.Stderr = os.Stderr
	toServer, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	fromServer, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	var filter *browserBridge
	if name == sandbox.BrowserServer {
		filter = newBrowserBridge(func() { closeBrowserPages(sandbox.AgentBrowserPort) })
	}

	log, _ := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: mcpCallSocket, Net: "unixgram"})
	record := func(line []byte, fromAgent bool) {
		if log == nil {
			return
		}
		call := describeMCPMessage(line)
		call.Time, call.Server, call.FromAgent = time.Now(), name, fromAgent
		if data, err := json.Marshal(call); err == nil {
			log.Write(data)
		}
	}

	go func() {
		copyLines(toServer, os.Stdin, func(line []byte) []byte {
			if filter != nil {
				filter.noteRequest(line)
			}
			record(line, true)
			return line
		})
		toServer.Close()
	}()
	copyLines(os.Stdout, fromServer, func(line []byte) []byte {
		if filter != nil {
			line = filter.rewriteResponse(line)
		}
		record(line, false)
		return line
	})
	return cmd.Wait()
}

// copyLines copies src to dst a line at a time, passing each through see.
func copyLines(dst io.Writer, src io.Reader, see func(line []byte) []byte) {
	r := bufio.NewReaderSize(src, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if see != nil {
				line = see(line)
			}
			if _, werr := dst.Write(line); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// describeMCPMessage reads what a JSON-RPC message is: its method, and
// the start of its params, result or error.
func describeMCPMessage(line []byte) sandbox.MCPCall {
	var msg struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(line, &msg); err != nil {
		return sandbox.MCPCall{Summary: "not JSON-RPC: " + truncate(string(line))}
	}
	call := sandbox.MCPCall{Method: truncate(msg.Method)}
	switch {
	case msg.Error != nil:
		call.Summary = "error " + truncate(string(msg.Error))
	case msg.Result != nil:
		call.Summary = truncate(string(msg.Result))
	case msg.Params != nil:
		call.Summary = truncate(string(msg.Params))
	}
	return call
}

func truncate(s string) string {
	r := []rune(s)
	if len(r) <= summaryLimit {
		return s
	}
	return string(r[:summaryLimit]) + "…"
}
