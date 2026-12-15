package orchestrator

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"

	"zeolite/internal/sandbox"
	"zeolite/internal/sandboximage"
)

func dockerFrame(stream byte, p []byte) []byte {
	header := []byte{stream, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[4:], uint32(len(p)))
	return append(header, p...)
}

type fakeContainer struct {
	id         string
	name       string
	labels     map[string]string
	hostConfig container.HostConfig
	running    bool
	exitCode   int64
	staticLogs []byte

	mu        sync.Mutex
	logs      [][]byte
	logClosed bool
	logCond   *sync.Cond
	tunUp     bool
	stopCh    chan struct{}
	stopOnce  sync.Once
}

func newFakeContainer(id, name string, labels map[string]string, hc container.HostConfig) *fakeContainer {
	c := &fakeContainer{
		id:         id,
		name:       name,
		labels:     labels,
		hostConfig: hc,
		stopCh:     make(chan struct{}),
	}
	c.logCond = sync.NewCond(&c.mu)
	return c
}

func (c *fakeContainer) pushLog(line string) {
	c.mu.Lock()
	if !c.logClosed {
		c.logs = append(c.logs, dockerFrame(1, []byte(line+"\n")))
		c.logCond.Broadcast()
	}
	c.mu.Unlock()
}

func (c *fakeContainer) pushRawLog(raw []byte) {
	c.mu.Lock()
	if !c.logClosed {
		c.logs = append(c.logs, raw)
		c.logCond.Broadcast()
	}
	c.mu.Unlock()
}

func (c *fakeContainer) closeLogs() {
	c.mu.Lock()
	c.logClosed = true
	c.logCond.Broadcast()
	c.mu.Unlock()
}

func (c *fakeContainer) stop() {
	c.stopOnce.Do(func() {
		c.mu.Lock()
		c.running = false
		c.logClosed = true
		c.logCond.Broadcast()
		c.mu.Unlock()
		close(c.stopCh)
	})
}

type fakeExec struct {
	id          string
	containerID string
	cmd         []string
	attachStdin bool
	running     bool
	exitCode    int
	inspects    int
}

type podDaemon struct {
	server *httptest.Server

	mu            sync.Mutex
	ncpu          int
	nextContainer int
	nextExec      int
	images        map[string]bool
	containers    map[string]*fakeContainer // by ID
	byName        map[string]*fakeContainer // by name
	execs         map[string]*fakeExec
	removed       []string
	asked         []string

	// Optional test hooks.
	onBuild            func(tag, network string, ctx context.Context)
	onCreate           func(name string, hc container.HostConfig) (status int, msg string)
	onCreateAfter      func(c *fakeContainer, ctx context.Context) bool // returns true to drop response without replying
	onRemove           func(target string, ctx context.Context) (status int, msg string)
	onInspect          func(target string) (status int, body string)
	onVolumeRemove     func(name string, ctx context.Context) (status int, msg string)
	onGatekeeperStart  func(c *fakeContainer)
	onWorkstationStart func(c *fakeContainer)
	onTun              func(conn io.Writer) bool // returns true to hold open, false to close immediately
	onExecInspect      func(e *fakeExec) (running bool, exitCode int)
	onRunOnce          func(entrypoint []string, mounts []mount.Mount) ([]byte, int64)
	runOnceLogs        []byte
	runOnceExit        int64
}

func newPodDaemon(t *testing.T) *podDaemon {
	t.Helper()
	d := &podDaemon{
		ncpu:       4,
		images:     map[string]bool{},
		containers: map[string]*fakeContainer{},
		byName:     map[string]*fakeContainer{},
		execs:      map[string]*fakeExec{},
	}
	d.server = httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(func() {
		d.mu.Lock()
		for _, c := range d.containers {
			c.stop()
		}
		d.mu.Unlock()
		d.server.Close()
	})
	return d
}

func (d *podDaemon) endpoint() string {
	return "tcp://" + strings.TrimPrefix(d.server.URL, "http://")
}

func (d *podDaemon) findLocked(target string) *fakeContainer {
	if c, ok := d.containers[target]; ok {
		return c
	}
	return d.byName[target]
}

func (d *podDaemon) findByRole(role string) *fakeContainer {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.containers {
		if c.labels[labelRole] == role {
			return c
		}
	}
	return nil
}

func (d *podDaemon) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Api-Version", "1.52")
	path := apiVersion.ReplaceAllString(r.URL.Path, "")
	d.mu.Lock()
	d.asked = append(d.asked, r.Method+" "+path)
	d.mu.Unlock()

	switch {
	case path == "/_ping":
		w.WriteHeader(http.StatusOK)

	case path == "/info":
		d.mu.Lock()
		ncpu := d.ncpu
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"Architecture": "aarch64", "NCPU": ncpu})

	case path == "/build":
		io.Copy(io.Discard, r.Body)
		tag := r.URL.Query().Get("t")
		netMode := r.URL.Query().Get("networkmode")
		d.mu.Lock()
		onBuild := d.onBuild
		d.mu.Unlock()
		if onBuild != nil {
			onBuild(tag, netMode, r.Context())
			if r.Context().Err() != nil {
				return
			}
		}
		d.mu.Lock()
		d.images[tag] = true
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"stream":"Step 1/1 : FROM scratch"}`+"\n")

	case strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json"):
		tag := strings.TrimSuffix(strings.TrimPrefix(path, "/images/"), "/json")
		d.mu.Lock()
		ok := d.images[tag]
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"message": "No such image: " + tag})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"Id": "sha256:" + strings.Repeat("0", 64)})

	case path == "/containers/json" && r.Method == http.MethodGet:
		var filters map[string][]string
		if raw := r.URL.Query().Get("filters"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &filters)
		}
		labelFilters := filters["label"]
		d.mu.Lock()
		var items []map[string]any
		for _, c := range d.containers {
			matched := true
			for _, lf := range labelFilters {
				if k, v, hasEq := strings.Cut(lf, "="); hasEq {
					if c.labels[k] != v {
						matched = false
						break
					}
				} else {
					if _, ok := c.labels[lf]; !ok {
						matched = false
						break
					}
				}
			}
			if matched {
				items = append(items, map[string]any{
					"Id":     c.id,
					"Names":  []string{"/" + c.name},
					"Labels": c.labels,
				})
			}
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(items)

	case path == "/containers/create" && r.Method == http.MethodPost:
		var body struct {
			Entrypoint []string             `json:"Entrypoint"`
			Labels     map[string]string    `json:"Labels"`
			HostConfig container.HostConfig `json:"HostConfig"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		name := r.URL.Query().Get("name")
		d.mu.Lock()
		hook := d.onCreate
		d.mu.Unlock()
		if hook != nil {
			if status, msg := hook(name, body.HostConfig); status != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				json.NewEncoder(w).Encode(map[string]string{"message": msg})
				return
			}
		}
		d.mu.Lock()
		d.nextContainer++
		id := fmt.Sprintf("cid-%d", d.nextContainer)
		if name == "" {
			name = id
		}
		c := newFakeContainer(id, name, body.Labels, body.HostConfig)
		if d.onRunOnce != nil && len(body.Entrypoint) > 0 {
			c.staticLogs, c.exitCode = d.onRunOnce(body.Entrypoint, body.HostConfig.Mounts)
		} else {
			c.staticLogs = d.runOnceLogs
			c.exitCode = d.runOnceExit
		}
		d.containers[id] = c
		d.byName[name] = c
		after := d.onCreateAfter
		d.mu.Unlock()
		if after != nil && after(c, r.Context()) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"Id": id})

	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/attach") && r.Method == http.MethodPost:
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/attach")
		d.mu.Lock()
		c := d.findLocked(target)
		d.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		go func() {
			<-c.stopCh
			conn.Close()
		}()
		io.Copy(io.Discard, rw)

	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/start") && r.Method == http.MethodPost:
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/start")
		d.mu.Lock()
		c := d.findLocked(target)
		onGK := d.onGatekeeperStart
		onWS := d.onWorkstationStart
		d.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		c.mu.Lock()
		c.running = true
		c.mu.Unlock()
		switch c.labels[labelRole] {
		case roleGatekeeper:
			if onGK != nil {
				onGK(c)
			} else {
				c.pushLog(`{"ready":{"rulesetHash":"hash1"}}`)
				c.pushLog(`{"gate":{"open":true,"interface":"en0","interfaceChange":1,"exitAddress":"203.0.114.7"}}`)
			}
		case roleWorkstation:
			if onWS != nil {
				onWS(c)
			}
		}
		w.WriteHeader(http.StatusNoContent)

	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/wait") && r.Method == http.MethodPost:
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/wait")
		d.mu.Lock()
		c := d.findLocked(target)
		d.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int64{"StatusCode": c.exitCode})

	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/logs") && r.Method == http.MethodGet:
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/logs")
		d.mu.Lock()
		c := d.findLocked(target)
		d.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
		flusher, _ := w.(http.Flusher)
		if r.URL.Query().Get("follow") != "1" && r.URL.Query().Get("follow") != "true" {
			if len(c.staticLogs) > 0 {
				w.Write(c.staticLogs)
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		done := r.Context().Done()
		stopWake := context.AfterFunc(r.Context(), func() {
			c.mu.Lock()
			c.logCond.Broadcast()
			c.mu.Unlock()
		})
		defer stopWake()
		idx := 0
		for {
			c.mu.Lock()
			for idx >= len(c.logs) && !c.logClosed && r.Context().Err() == nil {
				c.logCond.Wait()
			}
			if idx < len(c.logs) {
				chunk := c.logs[idx]
				idx++
				c.mu.Unlock()
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				continue
			}
			c.mu.Unlock()
			select {
			case <-done:
			default:
			}
			return
		}

	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json") && r.Method == http.MethodGet:
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		d.mu.Lock()
		hook := d.onInspect
		c := d.findLocked(target)
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if hook != nil {
			if status, body := hook(target); status != 0 {
				w.WriteHeader(status)
				io.WriteString(w, body)
				return
			}
		}
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"message": "No such container: " + target})
			return
		}
		c.mu.Lock()
		running := c.running
		c.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{
			"Id":     c.id,
			"State":  map[string]any{"Running": running},
			"Config": map[string]any{"Labels": c.labels},
		})

	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/exec") && r.Method == http.MethodPost:
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/exec")
		var body struct {
			Cmd         []string
			AttachStdin bool
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		c := d.findLocked(target)
		if c == nil {
			d.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		d.nextExec++
		eid := fmt.Sprintf("exec-%d", d.nextExec)
		d.execs[eid] = &fakeExec{
			id:          eid,
			containerID: c.id,
			cmd:         body.Cmd,
			attachStdin: body.AttachStdin,
			running:     true,
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"Id": eid})

	case strings.HasPrefix(path, "/exec/") && strings.HasSuffix(path, "/start") && r.Method == http.MethodPost:
		eid := strings.TrimSuffix(strings.TrimPrefix(path, "/exec/"), "/start")
		io.Copy(io.Discard, r.Body)
		d.mu.Lock()
		ex := d.execs[eid]
		var c *fakeContainer
		if ex != nil {
			c = d.containers[ex.containerID]
		}
		onTun := d.onTun
		d.mu.Unlock()
		if ex == nil || c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		switch {
		case len(ex.cmd) >= 2 && ex.cmd[0] == "nft" && ex.cmd[1] == "-f":
			io.Copy(io.Discard, rw)
		case len(ex.cmd) >= 2 && ex.cmd[0] == "nft" && ex.cmd[1] == "-s":
			conn.Write(dockerFrame(1, []byte("table inet zeolite_backstop { }\n")))
		case len(ex.cmd) >= 3 && ex.cmd[0] == sandboximage.GatekeeperPath && ex.cmd[1] == "verify":
			c.mu.Lock()
			devs := []string{"lo"}
			if c.tunUp {
				devs = append(devs, sandbox.TUNDevice)
			}
			c.mu.Unlock()
			verdict, _ := json.Marshal(map[string]any{
				"nonce":       ex.cmd[2],
				"ok":          true,
				"rulesetHash": "hash1",
				"devices":     devs,
			})
			conn.Write(dockerFrame(1, verdict))
		case len(ex.cmd) >= 1 && ex.cmd[0] == sandboximage.TunPath:
			c.mu.Lock()
			c.tunUp = true
			c.mu.Unlock()
			hold := true
			if onTun != nil {
				hold = onTun(conn)
			} else {
				conn.Write(dockerFrame(2, []byte(sandbox.TUNReady+"\n")))
			}
			if hold {
				go func() {
					<-c.stopCh
					conn.Close()
				}()
				io.Copy(io.Discard, rw)
			}
		case len(ex.cmd) >= 2 && ex.cmd[0] == sandboximage.SupervisorPath && ex.cmd[1] == "link":
			go func() {
				<-c.stopCh
				conn.Close()
			}()
			io.Copy(io.Discard, rw)
		}
		d.mu.Lock()
		ex.running = false
		d.mu.Unlock()

	case strings.HasPrefix(path, "/exec/") && strings.HasSuffix(path, "/json") && r.Method == http.MethodGet:
		eid := strings.TrimSuffix(strings.TrimPrefix(path, "/exec/"), "/json")
		d.mu.Lock()
		ex := d.execs[eid]
		hook := d.onExecInspect
		var running bool
		var code int
		if ex != nil {
			ex.inspects++
			if hook != nil {
				running, code = hook(ex)
			} else {
				running, code = ex.running, ex.exitCode
			}
		}
		d.mu.Unlock()
		if ex == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ID": eid, "Running": running, "ExitCode": code})

	case strings.HasPrefix(path, "/containers/") && r.Method == http.MethodDelete:
		target := strings.TrimPrefix(path, "/containers/")
		d.mu.Lock()
		hook := d.onRemove
		d.mu.Unlock()
		if hook != nil {
			if status, msg := hook(target, r.Context()); status != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				json.NewEncoder(w).Encode(map[string]string{"message": msg})
				return
			}
		}
		d.mu.Lock()
		c := d.findLocked(target)
		if c == nil {
			d.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"message": "No such container: " + target})
			return
		}
		d.removed = append(d.removed, target)
		delete(d.containers, c.id)
		delete(d.byName, c.name)
		d.mu.Unlock()
		c.stop()
		w.WriteHeader(http.StatusNoContent)

	case strings.HasPrefix(path, "/volumes/") && r.Method == http.MethodDelete:
		name := strings.TrimPrefix(path, "/volumes/")
		d.mu.Lock()
		hook := d.onVolumeRemove
		d.mu.Unlock()
		if hook != nil {
			if status, msg := hook(name, r.Context()); status != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				json.NewEncoder(w).Encode(map[string]string{"message": msg})
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func testSandboxConfig(id string) sandbox.Config {
	cfg := sandbox.NewConfig(id, "Sandbox "+id)
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{{Name: "en0", AnyExitAddress: true}}
	return cfg
}

func testStartOptions() (StartOptions, *recordingCarrier) {
	c := &recordingCarrier{}
	opts := StartOptions{
		ConditionsMet: func() bool { return true },
		Carry: func(cfg sandbox.CarrierConfig, stream io.ReadWriteCloser, report func(sandbox.CarrierReport), ended func(error)) (Carrier, error) {
			return c, nil
		},
	}
	return opts, c
}

// Stop keeps a sandbox registered and reports StateError if Docker fails to
// remove its containers; SharedFolderMounted stays true, RemoveHome refuses,
// and a later Stop succeeds once Docker allows removal.
func TestStopKeepsASandboxWhoseContainersWereNotRemoved(t *testing.T) {
	d := newPodDaemon(t)
	failRemove := true
	d.onRemove = func(target string, ctx context.Context) (int, string) {
		if failRemove {
			return http.StatusInternalServerError, "the daemon could not remove the container"
		}
		return 0, ""
	}
	var mu sync.Mutex
	var updates []sandbox.Update
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		mu.Lock()
		updates = append(updates, u)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })

	folder := "/Users/Shared/zeolite/shared.noindex/research"
	_, stop := context.WithCancel(context.Background())
	ws := newFakeContainer("ws-id", WorkstationContainer("s1"), nil, container.HostConfig{})
	gk := newFakeContainer("gk-id", GatekeeperContainer("s1"), nil, container.HostConfig{})
	d.mu.Lock()
	d.containers[ws.id], d.byName[ws.name] = ws, ws
	d.containers[gk.id], d.byName[gk.name] = gk, gk
	d.mu.Unlock()

	p := &pod{
		cfg:              sandbox.Config{ID: "s1"},
		workstation:      ws.id,
		workstationReady: true,
		gatekeeper:       gk.id,
		stop:             stop,
		sharedFolder:     folder,
		gateSaid:         make(chan struct{}),
		gone:             make(chan struct{}),
		status:           sandbox.Status{State: sandbox.StateGateOpen},
	}
	o.running["s1"] = p
	o.Stop(context.Background(), "s1")

	if !o.SharedFolderMounted(folder) {
		t.Error("SharedFolderMounted became false though containers were not removed")
	}
	if err := o.RemoveHome(context.Background(), "s1"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("RemoveHome did not refuse for unremoved sandbox: %v", err)
	}
	p.mu.Lock()
	st := p.status
	p.mu.Unlock()
	if st.State != sandbox.StateError {
		t.Errorf("status after failed removal = %+v, want StateError", st)
	}

	// Retry Stop once Docker allows removal.
	failRemove = false
	o.Stop(context.Background(), "s1")
	if o.SharedFolderMounted(folder) {
		t.Error("SharedFolderMounted stayed true after retry removed containers")
	}
	if err := o.RemoveHome(context.Background(), "s1"); err != nil {
		t.Errorf("RemoveHome failed after containers were removed: %v", err)
	}
	p.mu.Lock()
	st = p.status
	p.mu.Unlock()
	if st.State != sandbox.StateStopped {
		t.Errorf("status after retry Stop = %+v, want StateStopped", st)
	}

	// Pre-start leftover cleanup also fails Start on a non-404 error.
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}
	failRemove = true
	opts, _ := testStartOptions()
	if err := o.Start(context.Background(), testSandboxConfig("s2"), opts); err == nil || !strings.Contains(err.Error(), "removing leftover containers") {
		t.Errorf("Start with failing pre-start removal = %v, want removal error", err)
	}
}

// Each container removal in teardown gets its own bounded deadline, so a
// timed-out workstation removal does not prevent the gatekeeper from being
// removed.
func TestContainerRemovalsHaveIndependentDeadlines(t *testing.T) {
	orig := containerRemoveTimeout
	containerRemoveTimeout = 150 * time.Millisecond
	t.Cleanup(func() { containerRemoveTimeout = orig })

	d := newPodDaemon(t)
	var gkRemoved bool
	var mu sync.Mutex
	d.onRemove = func(target string, ctx context.Context) (int, string) {
		if target == "ws-slow" {
			<-ctx.Done()
			return http.StatusRequestTimeout, "slow workstation"
		}
		if target == "gk-fast" {
			mu.Lock()
			gkRemoved = true
			mu.Unlock()
		}
		return 0, ""
	}
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })

	ws := newFakeContainer("ws-slow", WorkstationContainer("s1"), nil, container.HostConfig{})
	gk := newFakeContainer("gk-fast", GatekeeperContainer("s1"), nil, container.HostConfig{})
	d.mu.Lock()
	d.containers[ws.id], d.byName[ws.name] = ws, ws
	d.containers[gk.id], d.byName[gk.name] = gk, gk
	d.mu.Unlock()

	_, stop := context.WithCancel(context.Background())
	p := &pod{cfg: sandbox.Config{ID: "s1"}, workstation: ws.id, gatekeeper: gk.id, stop: stop, gateSaid: make(chan struct{}), gone: make(chan struct{})}
	o.running["s1"] = p

	// Even with a tight caller context, gatekeeper removal still runs under its own deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	o.Stop(ctx, "s1")

	mu.Lock()
	removed := gkRemoved
	mu.Unlock()
	if !removed {
		t.Error("gatekeeper was not removed after slow workstation removal timed out")
	}
}

// A pod's teardown removes only its own container IDs and removes o.running[id]
// only if that slot still holds the same pod pointer.
func TestTeardownActsOnlyOnItsOwnPod(t *testing.T) {
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })

	wsA := newFakeContainer("ws-a", WorkstationContainer("s1"), nil, container.HostConfig{})
	gkA := newFakeContainer("gk-a", GatekeeperContainer("s1"), nil, container.HostConfig{})
	d.mu.Lock()
	d.containers[wsA.id], d.byName[wsA.name] = wsA, wsA
	d.containers[gkA.id], d.byName[gkA.name] = gkA, gkA
	d.mu.Unlock()

	_, stopA := context.WithCancel(context.Background())
	a := &pod{cfg: sandbox.Config{ID: "s1"}, workstation: wsA.id, gatekeeper: gkA.id, stop: stopA, gateSaid: make(chan struct{}), gone: make(chan struct{})}
	o.running["s1"] = a
	o.Stop(context.Background(), "s1")

	// Start a second pod b for the same sandbox ID "s1".
	wsB := newFakeContainer("ws-b", WorkstationContainer("s1"), nil, container.HostConfig{})
	gkB := newFakeContainer("gk-b", GatekeeperContainer("s1"), nil, container.HostConfig{})
	d.mu.Lock()
	d.containers[wsB.id], d.byName[wsB.name] = wsB, wsB
	d.containers[gkB.id], d.byName[gkB.name] = gkB, gkB
	d.removed = nil
	d.mu.Unlock()

	_, stopB := context.WithCancel(context.Background())
	b := &pod{cfg: sandbox.Config{ID: "s1"}, workstation: wsB.id, gatekeeper: gkB.id, stop: stopB, gateSaid: make(chan struct{}), gone: make(chan struct{})}
	o.running["s1"] = b

	// Late teardown on a must not touch b or b's containers.
	if err := o.teardown(context.Background(), a); err != nil {
		t.Fatalf("late teardown on a: %v", err)
	}
	o.mu.Lock()
	current := o.running["s1"]
	o.mu.Unlock()
	if current != b {
		t.Fatal("late teardown of pod a removed pod b from o.running")
	}
	d.mu.Lock()
	removed := slices.Clone(d.removed)
	_, wsBAlive := d.containers[wsB.id]
	_, gkBAlive := d.containers[gkB.id]
	d.mu.Unlock()
	if len(removed) != 0 || !wsBAlive || !gkBAlive {
		t.Errorf("late teardown of pod a touched pod b's containers: removed=%v wsB=%v gkB=%v", removed, wsBAlive, gkBAlive)
	}
}

// A single line longer than 1 MiB is skipped by tail and the lines after it
// continue to be read.
func TestALongLineDoesNotEndTheTail(t *testing.T) {
	d := newPodDaemon(t)
	var log bytes.Buffer
	log.Write(dockerFrame(1, []byte(`{"status":{"clock":"one"}}`+"\n")))
	long := bytes.Repeat([]byte("x"), 1<<20+1)
	for len(long) > 0 {
		n := min(len(long), 16<<10)
		log.Write(dockerFrame(1, long[:n]))
		long = long[n:]
	}
	log.Write(dockerFrame(1, []byte("\n"+`{"status":{"clock":"two"}}`+"\n")))

	c := newFakeContainer("c-tail", "c-tail", nil, container.HostConfig{})
	c.pushRawLog(log.Bytes())
	c.closeLogs()
	d.mu.Lock()
	d.containers[c.id], d.byName[c.name] = c, c
	d.mu.Unlock()

	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })

	var got []string
	if err := o.tail(context.Background(), c.id, func(line []byte) { got = append(got, string(line)) }); err != nil {
		t.Fatalf("tail returned error %v", err)
	}
	want := []string{`{"status":{"clock":"one"}}`, `{"status":{"clock":"two"}}`}
	if !slices.Equal(got, want) {
		t.Errorf("tail read %q, want %q", got, want)
	}
}

// Start, live gate/workstation/MCP updates, and Stop work end-to-end against
// the fake Docker daemon.
func TestStartStopFullLifecycle(t *testing.T) {
	d := newPodDaemon(t)
	var mu sync.Mutex
	var statuses []sandbox.Status
	var wsUpdates []sandbox.WorkstationStatus
	var mcpCalls []sandbox.MCPCall
	gotWS := make(chan struct{}, 1)
	gotMCP := make(chan struct{}, 1)
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		mu.Lock()
		defer mu.Unlock()
		if u.Status != nil {
			statuses = append(statuses, *u.Status)
		}
		if u.Workstation != nil {
			wsUpdates = append(wsUpdates, *u.Workstation)
			select {
			case gotWS <- struct{}{}:
			default:
			}
		}
		if u.MCPCall != nil {
			mcpCalls = append(mcpCalls, *u.MCPCall)
			select {
			case gotMCP <- struct{}{}:
			default:
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })

	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := testSandboxConfig("s1")
	opts, carrier := testStartOptions()
	if err := o.Start(context.Background(), cfg, opts); err != nil {
		t.Fatal(err)
	}

	// Send both valid and forged workstation reports over the workstation log stream.
	ws := d.findByRole(roleWorkstation)
	if ws == nil {
		t.Fatal("workstation container not found")
	}
	ws.pushLog(`{"status":{"clock":"2026-12-04T15:00:00+09:00","browser":{"ready":false,"error":"it exited: status 9"}}}`)
	ws.pushLog(`{"mcpCall":{"server":"browser","fromAgent":true,"method":"tools/call","summary":"ok"}}`)
	ws.pushLog(`{"mcpCall":{"server":"forged-server","fromAgent":true,"method":"evil","summary":"drop"}}`)

	select {
	case <-gotWS:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for workstation update")
	}
	select {
	case <-gotMCP:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for MCPCall update")
	}

	o.Stop(context.Background(), "s1")

	mu.Lock()
	defer mu.Unlock()
	if len(wsUpdates) == 0 || wsUpdates[0].Clock != "2026-12-04T15:00:00+09:00" || wsUpdates[0].Browser.Ready || wsUpdates[0].Browser.Error != "it exited" {
		t.Errorf("unexpected sanitized workstation updates: %+v", wsUpdates)
	}
	if len(mcpCalls) != 1 || mcpCalls[0].Server != "browser" {
		t.Errorf("unexpected sanitized MCPCalls: %+v", mcpCalls)
	}
	if len(statuses) == 0 || statuses[len(statuses)-1].State != sandbox.StateStopped {
		t.Errorf("final status = %+v, want StateStopped", statuses)
	}
	carrier.mu.Lock()
	stopped := carrier.stopped
	carrier.mu.Unlock()
	if stopped != 1 {
		t.Errorf("carrier.Stop called %d times, want 1", stopped)
	}
	// Workstation was removed before gatekeeper, and both by container ID.
	d.mu.Lock()
	removed := slices.Clone(d.removed)
	d.mu.Unlock()
	if len(removed) != 2 || removed[0] != ws.id || !strings.HasPrefix(removed[1], "cid-") {
		t.Errorf("removed order = %v, want workstation ID %s then gatekeeper ID", removed, ws.id)
	}
}

// An unexpected workstation exit while running tears down the pod and sets
// StateError "the workstation stopped".
func TestUnexpectedWorkstationExitEndsTheSandbox(t *testing.T) {
	d := newPodDaemon(t)
	errStatus := make(chan sandbox.Status, 1)
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		if u.Status != nil && u.Status.State == sandbox.StateError {
			select {
			case errStatus <- *u.Status:
			default:
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}
	opts, carrier := testStartOptions()
	if err := o.Start(context.Background(), testSandboxConfig("s1"), opts); err != nil {
		t.Fatal(err)
	}

	ws := d.findByRole(roleWorkstation)
	if ws == nil {
		t.Fatal("workstation not found")
	}
	// Closing workstation logs simulates PID 1 exiting unexpectedly.
	ws.closeLogs()

	select {
	case st := <-errStatus:
		if !strings.Contains(st.Error, "the workstation stopped") {
			t.Errorf("status error = %q, want 'the workstation stopped'", st.Error)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for StateError after workstation exit")
	}
	o.mu.Lock()
	_, stillRunning := o.running["s1"]
	o.mu.Unlock()
	if stillRunning {
		t.Error("pod stayed in o.running after workstation exit")
	}
	carrier.mu.Lock()
	stopped := carrier.stopped
	carrier.mu.Unlock()
	if stopped != 1 {
		t.Errorf("carrier.Stop called %d times, want 1", stopped)
	}
}

// Stop waits until the Link handler returns so Host Tools finish closing before
// Stop completes.
func TestStopWaitsForLinkHandlerToReturn(t *testing.T) {
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	linkStarted := make(chan struct{})
	releaseLink := make(chan struct{})
	linkReturned := make(chan struct{})
	opts, _ := testStartOptions()
	opts.Link = func(stream io.ReadWriteCloser) {
		close(linkStarted)
		io.Copy(io.Discard, stream)
		<-releaseLink
		close(linkReturned)
	}
	if err := o.Start(context.Background(), testSandboxConfig("s1"), opts); err != nil {
		t.Fatal(err)
	}
	<-linkStarted

	stopDone := make(chan struct{})
	go func() {
		o.Stop(context.Background(), "s1")
		close(stopDone)
	}()

	select {
	case <-stopDone:
		t.Fatal("Stop returned before the Link handler finished")
	case <-time.After(100 * time.Millisecond):
	}

	close(releaseLink)
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after Link handler exited")
	}
	select {
	case <-linkReturned:
	default:
		t.Fatal("Link handler did not return before Stop finished")
	}
}

// Calling Stop while Start is in flight cancels Start promptly and leaves the
// final status as StateStopped (never overwritten with StateError).
func TestStopCancelingStartReportsStoppedNotError(t *testing.T) {
	d := newPodDaemon(t)
	gkStarted := make(chan struct{})
	d.onGatekeeperStart = func(c *fakeContainer) {
		// Hold ready so Start blocks in waitReady while Stop runs.
		close(gkStarted)
	}
	var mu sync.Mutex
	var statuses []sandbox.Status
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		if u.Status != nil {
			mu.Lock()
			statuses = append(statuses, *u.Status)
			mu.Unlock()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	startErr := make(chan error, 1)
	opts, _ := testStartOptions()
	go func() {
		startErr <- o.Start(context.Background(), testSandboxConfig("s1"), opts)
	}()

	<-gkStarted
	o.Stop(context.Background(), "s1")

	select {
	case err := <-startErr:
		if err == nil {
			t.Fatal("Start returned nil after Stop canceled it")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not abort promptly when Stop canceled it")
	}

	mu.Lock()
	got := slices.Clone(statuses)
	mu.Unlock()
	if len(got) == 0 || got[len(got)-1].State != sandbox.StateStopped {
		t.Fatalf("statuses = %+v, want final StateStopped", got)
	}
	for _, s := range got {
		if s.State == sandbox.StateError {
			t.Errorf("unexpected StateError emitted when Stop canceled Start: %+v", got)
		}
	}
}

// If Stop runs while opts.Carry is in flight, the Carrier returned by Carry is
// stopped immediately and never leaked.
func TestStopRacingCarryStopsCarrier(t *testing.T) {
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	inCarry := make(chan struct{})
	releaseCarry := make(chan struct{})
	carrier := &recordingCarrier{}
	opts := StartOptions{
		ConditionsMet: func() bool { return true },
		Carry: func(cfg sandbox.CarrierConfig, stream io.ReadWriteCloser, report func(sandbox.CarrierReport), ended func(error)) (Carrier, error) {
			close(inCarry)
			<-releaseCarry
			return carrier, nil
		},
	}

	startErr := make(chan error, 1)
	go func() {
		startErr <- o.Start(context.Background(), testSandboxConfig("s1"), opts)
	}()
	<-inCarry
	stopDone := make(chan struct{})
	go func() {
		o.Stop(context.Background(), "s1")
		close(stopDone)
	}()
	// Wait until Stop has claimed stopping before Carry returns.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		o.mu.Lock()
		p := o.running["s1"]
		o.mu.Unlock()
		if p != nil && p.isStopping() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(releaseCarry)

	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop hung after racing opts.Carry")
	}
	select {
	case err := <-startErr:
		if err == nil {
			t.Fatal("Start succeeded after Stop raced opts.Carry")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start hung after Stop raced opts.Carry")
	}
	carrier.mu.Lock()
	stopped := carrier.stopped
	carrier.mu.Unlock()
	if stopped == 0 {
		t.Error("Carrier created concurrently with Stop was leaked (Stop never called)")
	}
}

// Canceling Start via Stop while ensureWorkstationImage is reading
// p.gatekeeper and building the workstation image has no data race and
// cleans up cleanly.
func TestStopDuringEnsureWorkstationImageHasNoRace(t *testing.T) {
	d := newPodDaemon(t)
	inWSBuild := make(chan struct{})
	d.onBuild = func(tag, network string, ctx context.Context) {
		if strings.HasPrefix(tag, "zeolite-workstation:") {
			close(inWSBuild)
			<-ctx.Done()
		}
	}
	var mu sync.Mutex
	var statuses []sandbox.Status
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		if u.Status != nil {
			mu.Lock()
			statuses = append(statuses, *u.Status)
			mu.Unlock()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	startErr := make(chan error, 1)
	opts, _ := testStartOptions()
	go func() {
		startErr <- o.Start(context.Background(), testSandboxConfig("s1"), opts)
	}()

	<-inWSBuild
	o.Stop(context.Background(), "s1")

	select {
	case err := <-startErr:
		if err == nil {
			t.Fatal("Start succeeded after Stop canceled workstation image build")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after Stop canceled workstation image build")
	}
	d.mu.Lock()
	_, gkAlive := d.byName[GatekeeperContainer("s1")]
	d.mu.Unlock()
	if gkAlive {
		t.Error("gatekeeper survived Stop during ensureWorkstationImage")
	}
	mu.Lock()
	got := slices.Clone(statuses)
	mu.Unlock()
	if len(got) == 0 || got[len(got)-1].State != sandbox.StateStopped {
		t.Errorf("statuses = %+v, want final StateStopped", got)
	}
}

// If Stop cancels Start mid-ContainerCreate after the daemon already created
// the container (before the HTTP response returns), Stop waits for Start to
// settle and removes the container before returning.
func TestStopRacingContainerCreateRemovesLeakedContainer(t *testing.T) {
	for _, targetName := range []string{GatekeeperContainer("s1"), WorkstationContainer("s1")} {
		t.Run(targetName, func(t *testing.T) {
			d := newPodDaemon(t)
			createdOnDaemon := make(chan struct{})
			d.onCreateAfter = func(c *fakeContainer, ctx context.Context) bool {
				if c.name == targetName {
					close(createdOnDaemon)
					<-ctx.Done()
					return true
				}
				return false
			}
			var mu sync.Mutex
			var statuses []sandbox.Status
			o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
				if u.Status != nil {
					mu.Lock()
					statuses = append(statuses, *u.Status)
					mu.Unlock()
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { o.Close(context.Background()) })
			if err := o.LoadBackstop(context.Background()); err != nil {
				t.Fatal(err)
			}

			startErr := make(chan error, 1)
			opts, _ := testStartOptions()
			go func() {
				startErr <- o.Start(context.Background(), testSandboxConfig("s1"), opts)
			}()

			<-createdOnDaemon
			o.Stop(context.Background(), "s1")

			// Before Stop returns, the container created on the daemon must be gone.
			d.mu.Lock()
			_, stillByName := d.byName[targetName]
			_, gkStill := d.byName[GatekeeperContainer("s1")]
			_, wsStill := d.byName[WorkstationContainer("s1")]
			d.mu.Unlock()
			if stillByName || gkStill || wsStill {
				t.Errorf("container leaked after Stop raced ContainerCreate(%s): target=%v gk=%v ws=%v", targetName, stillByName, gkStill, wsStill)
			}
			select {
			case err := <-startErr:
				if err == nil {
					t.Fatal("Start returned nil after Stop raced ContainerCreate")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Start did not return after Stop raced ContainerCreate")
			}
			if err := o.RemoveHome(context.Background(), "s1"); err != nil {
				t.Errorf("RemoveHome failed after Stop: %v", err)
			}
			mu.Lock()
			got := slices.Clone(statuses)
			mu.Unlock()
			if len(got) == 0 || got[len(got)-1].State != sandbox.StateStopped {
				t.Errorf("statuses = %+v, want final StateStopped", got)
			}
			for _, s := range got {
				if s.State == sandbox.StateError {
					t.Errorf("unexpected StateError when Stop raced ContainerCreate: %+v", got)
				}
			}
		})
	}
}

// Post-stop gate reports are dropped and never flip a stopped sandbox back to
// GATE OPEN.
func TestLateGateReportAfterStopIsDropped(t *testing.T) {
	d := newPodDaemon(t)
	var mu sync.Mutex
	var afterStop []sandbox.Update
	stopped := false
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		mu.Lock()
		if stopped {
			afterStop = append(afterStop, u)
		}
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })

	gk := newFakeContainer("gk-late", GatekeeperContainer("s1"), map[string]string{labelRole: roleGatekeeper}, container.HostConfig{})
	d.mu.Lock()
	d.containers[gk.id], d.byName[gk.name] = gk, gk
	d.mu.Unlock()

	podCtx, cancel := context.WithCancel(context.Background())
	p := &pod{
		cfg:              sandbox.Config{ID: "s1"},
		gatekeeper:       gk.id,
		workstation:      "ws-late",
		workstationReady: true,
		stop:             cancel,
		gateSaid:         make(chan struct{}),
		gone:             make(chan struct{}),
	}
	o.running["s1"] = p
	ready := make(chan sandbox.GateReady, 1)
	failed := make(chan string, 1)
	go o.followGatekeeper(podCtx, p, gk.id, ready, failed)

	// Mark stopping and set StateStopped, then push a late GATE OPEN report.
	p.claimStop()
	o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateStopped})
	mu.Lock()
	stopped = true
	mu.Unlock()

	gk.pushLog(`{"gate":{"open":true,"interface":"en0","interfaceChange":1,"exitAddress":"203.0.114.7"}}`)
	// Also test setStatus directly after stopping.
	o.setStatus(p, sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "203.0.114.7"})
	gk.closeLogs()
	<-p.gone

	mu.Lock()
	late := slices.Clone(afterStop)
	mu.Unlock()
	if len(late) != 0 {
		t.Errorf("post-stop updates were not dropped: %+v", late)
	}
	p.mu.Lock()
	st := p.status
	p.mu.Unlock()
	if st.State != sandbox.StateStopped {
		t.Errorf("status flipped to %+v after Stop", st)
	}
}

// Ten full Start/Stop cycles leak zero goroutines, and tun EOF / >64 KiB
// stderr lines do not hang Start.
func TestTenStartsAndStopsLeakNoGoroutines(t *testing.T) {
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Warm up one cycle, then close idle keep-alive HTTP connections so
	// pooled transport goroutines do not skew the goroutine delta.
	opts, _ := testStartOptions()
	if err := o.Start(context.Background(), testSandboxConfig("warm"), opts); err != nil {
		t.Fatal(err)
	}
	o.Stop(context.Background(), "warm")
	d.server.CloseClientConnections()
	time.Sleep(50 * time.Millisecond)
	base := runtime.NumGoroutine()

	for i := range 10 {
		id := fmt.Sprintf("s-%d", i)
		opts, _ := testStartOptions()
		if err := o.Start(context.Background(), testSandboxConfig(id), opts); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		o.Stop(context.Background(), id)
	}

	d.server.CloseClientConnections()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= base+2 {
			break
		}
		d.server.CloseClientConnections()
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > base+2 {
		t.Errorf("goroutines grew from %d to %d after 10 starts and stops", base, after)
	}
}

func TestTunEOFAndLargeStderrDoNotHangStart(t *testing.T) {
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Case 1: tun exits immediately with EOF and no stderr (must not hang 15s).
	d.onTun = func(conn io.Writer) bool { return false }
	opts, _ := testStartOptions()
	start := time.Now()
	err = o.Start(context.Background(), testSandboxConfig("tun-eof"), opts)
	if err == nil || !strings.Contains(err.Error(), "TUN device was not made") {
		t.Errorf("tun EOF gave %v, want TUN error", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("tun EOF hung for %v", elapsed)
	}

	// Case 2: tun writes a >64 KiB stderr line after ready (must not stall StdCopy).
	d.onTun = func(conn io.Writer) bool {
		conn.Write(dockerFrame(2, []byte(sandbox.TUNReady+"\n")))
		conn.Write(dockerFrame(2, bytes.Repeat([]byte("e"), 128<<10)))
		return true
	}
	opts, _ = testStartOptions()
	if err := o.Start(context.Background(), testSandboxConfig("tun-big"), opts); err != nil {
		t.Fatalf("tun with large stderr failed: %v", err)
	}
	o.Stop(context.Background(), "tun-big")
}

// Separate orchestrator instances use distinct Backstop helper containers and
// RemoveOrphans only removes containers labelled for its own instance.
func TestInstancesAreIsolated(t *testing.T) {
	d := newPodDaemon(t)
	oDef, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oDef.docker.Close() })
	oA, err := NewForInstance(context.Background(), d.endpoint(), "inst-a", func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oA.docker.Close() })
	oPath, err := NewForInstance(context.Background(), d.endpoint(), "/Users/alice/Application Support/zeolite", func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oPath.docker.Close() })

	if got := oDef.BackstopHelperContainer(); got != "zeolite-backstop" {
		t.Errorf("default helper = %q, want zeolite-backstop", got)
	}
	if got := oA.BackstopHelperContainer(); got != "zeolite-backstop-inst-a" {
		t.Errorf("inst-a helper = %q, want zeolite-backstop-inst-a", got)
	}
	if got := oPath.BackstopHelperContainer(); !strings.HasPrefix(got, "zeolite-backstop-") || strings.ContainsAny(got, "/ ") {
		t.Errorf("path-based helper = %q, want hashed container name", got)
	}

	if err := oA.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := oPath.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}
	opts, _ := testStartOptions()
	if err := oA.Start(context.Background(), testSandboxConfig("sa"), opts); err != nil {
		t.Fatal(err)
	}
	opts2, _ := testStartOptions()
	if err := oPath.Start(context.Background(), testSandboxConfig("sb"), opts2); err != nil {
		t.Fatal(err)
	}

	// RemoveOrphans on oPath must remove only sb's containers, leaving sa's
	// containers and oA's Backstop helper untouched.
	if err := oPath.RemoveOrphans(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	_, saWS := d.byName[WorkstationContainer("sa")]
	_, saGK := d.byName[GatekeeperContainer("sa")]
	_, sbWS := d.byName[WorkstationContainer("sb")]
	_, sbGK := d.byName[GatekeeperContainer("sb")]
	_, helperA := d.byName[oA.BackstopHelperContainer()]
	_, helperPath := d.byName[oPath.BackstopHelperContainer()]
	d.mu.Unlock()
	if !saWS || !saGK || !helperA {
		t.Errorf("oPath.RemoveOrphans touched oA's containers: saWS=%v saGK=%v helperA=%v", saWS, saGK, helperA)
	}
	if sbWS || sbGK {
		t.Errorf("oPath.RemoveOrphans left its own orphans behind: sbWS=%v sbGK=%v", sbWS, sbGK)
	}
	if !helperPath {
		t.Error("oPath.RemoveOrphans removed its own Backstop helper")
	}

	// Closing oPath removes only oPath's helper, leaving oA's helper intact.
	oPath.Close(context.Background())
	d.mu.Lock()
	_, helperAStill := d.byName[oA.BackstopHelperContainer()]
	_, helperPathAfter := d.byName[oPath.BackstopHelperContainer()]
	d.mu.Unlock()
	if !helperAStill || helperPathAfter {
		t.Errorf("oPath.Close affected wrong helper: helperA=%v helperPath=%v", helperAStill, helperPathAfter)
	}
	oA.Close(context.Background())
}

// Start and RemoveHome mutually exclude for the same sandbox ID.
func TestRemoveHomeAndStartMutuallyExclude(t *testing.T) {
	d := newPodDaemon(t)
	inDelete := make(chan struct{})
	releaseDelete := make(chan struct{})
	d.onVolumeRemove = func(name string, ctx context.Context) (int, string) {
		close(inDelete)
		<-releaseDelete
		return 0, ""
	}
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	removeDone := make(chan error, 1)
	go func() { removeDone <- o.RemoveHome(context.Background(), "s1") }()
	<-inDelete

	opts, _ := testStartOptions()
	if err := o.Start(context.Background(), testSandboxConfig("s1"), opts); err == nil || !strings.Contains(err.Error(), "Home is being deleted") {
		t.Errorf("Start during RemoveHome = %v, want refusal", err)
	}
	if err := o.RemoveHome(context.Background(), "s1"); err == nil || !strings.Contains(err.Error(), "already being deleted") {
		t.Errorf("second RemoveHome during RemoveHome = %v, want refusal", err)
	}
	close(releaseDelete)
	if err := <-removeDone; err != nil {
		t.Fatalf("RemoveHome failed: %v", err)
	}
	if err := o.Start(context.Background(), testSandboxConfig("s1"), opts); err != nil {
		t.Fatalf("Start after RemoveHome failed: %v", err)
	}
	o.Stop(context.Background(), "s1")
}

// runOnce caps stdout/stderr with cappedBuffer and configures container memory,
// PID and log limits.
func TestRunOnceCapsOutputAndLimitsContainer(t *testing.T) {
	d := newPodDaemon(t)
	var seenHC container.HostConfig
	d.onCreate = func(name string, hc container.HostConfig) (int, string) {
		seenHC = hc
		return 0, ""
	}
	d.runOnceLogs = dockerFrame(1, bytes.Repeat([]byte("a"), maxExecOutput+1024))
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })

	_, err = o.runOnce(context.Background(), []string{"cat", "/vm-mounts"}, mount.Mount{Type: mount.TypeBind, Source: "/proc/1/mounts", Target: "/vm-mounts", ReadOnly: true})
	if err == nil || !strings.Contains(err.Error(), errTooMuchOutput.Error()) {
		t.Errorf("runOnce with >1 MiB output = %v, want %v", err, errTooMuchOutput)
	}
	if seenHC.Resources.Memory <= 0 || seenHC.Resources.PidsLimit == nil || *seenHC.Resources.PidsLimit <= 0 || seenHC.LogConfig.Type == "" {
		t.Errorf("runOnce container lacks limits: %+v", seenHC)
	}
}

// Start refuses CPUs above the VM's before creating any container or building.
func TestStartChecksVMCPUsEarly(t *testing.T) {
	d := newPodDaemon(t)
	d.ncpu = 2
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })
	cfg := testSandboxConfig("s1")
	cfg.Resources.CPUs = 4
	opts, _ := testStartOptions()
	if err := o.Start(context.Background(), cfg, opts); err == nil || !strings.Contains(err.Error(), "VM has 2") {
		t.Errorf("Start with 4 CPUs on 2-CPU VM = %v, want early refusal", err)
	}
	d.mu.Lock()
	containers := len(d.containers)
	d.mu.Unlock()
	if containers != 0 {
		t.Errorf("created %d containers despite exceeding VM CPUs", containers)
	}
}

// carrierEnded distinguishes a ContainerInspect error from a stopped gatekeeper.
func TestCarrierEndedDistinguishesInspectErrorFromStoppedGatekeeper(t *testing.T) {
	for _, tc := range []struct {
		name      string
		onInspect func(string) (int, string)
		want      string
	}{
		{
			name: "inspect error keeps Carrier error",
			onInspect: func(string) (int, string) {
				return http.StatusInternalServerError, `{"message":"daemon busy"}`
			},
			want: "Carrier stopped",
		},
		{
			name: "stopped gatekeeper reports gatekeeper stopped",
			onInspect: func(string) (int, string) {
				return http.StatusOK, `{"Id":"gk-1","State":{"Running":false}}`
			},
			want: "the gatekeeper stopped",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newPodDaemon(t)
			d.onInspect = tc.onInspect
			var got sandbox.Status
			o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
				if u.Status != nil {
					got = *u.Status
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { o.docker.Close() })
			_, stop := context.WithCancel(context.Background())
			p := &pod{cfg: sandbox.Config{ID: "s1"}, gatekeeper: "gk-1", stop: stop, gateSaid: make(chan struct{}), gone: make(chan struct{})}
			o.running["s1"] = p
			o.carrierEnded(p, fmt.Errorf("pipe broke"))
			if got.State != sandbox.StateError || !strings.Contains(got.Error, tc.want) {
				t.Errorf("status = %+v, want StateError containing %q", got, tc.want)
			}
		})
	}
}

// o.exec polls ExecInspect until inspected.Running becomes false.
func TestExecPollsUntilNotRunning(t *testing.T) {
	d := newPodDaemon(t)
	d.onExecInspect = func(e *fakeExec) (bool, int) {
		if e.inspects < 3 {
			return true, 0
		}
		return false, 7
	}
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })
	c := newFakeContainer("c-exec", "c-exec", nil, container.HostConfig{})
	d.mu.Lock()
	d.containers[c.id], d.byName[c.name] = c, c
	d.mu.Unlock()

	_, code, err := o.exec(context.Background(), c.id, "0", nil, "true")
	if err != nil {
		t.Fatalf("o.exec: %v", err)
	}
	if code != 7 {
		t.Errorf("exit code = %d, want 7 after polling Running=false", code)
	}
}

// A timezone probe timeout reports waiting for the timezone probe rather than
// saying the gatekeeper did not become ready.
func TestTimezoneTimeoutMessageDiffersFromGatekeeperReadiness(t *testing.T) {
	orig := timezoneTimeout
	timezoneTimeout = 80 * time.Millisecond
	t.Cleanup(func() { timezoneTimeout = orig })

	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := testSandboxConfig("tz-slow")
	cfg.Clock = sandbox.ClockPolicy{
		Timezone:         sandbox.TimezoneAuto,
		TimezoneProbeURL: "https://ipapi.co/timezone",
	}
	opts, _ := testStartOptions()
	err = o.Start(context.Background(), cfg, opts)
	if err == nil {
		t.Fatal("Start succeeded without timezone answer")
	}
	if !strings.Contains(err.Error(), "timezone probe") || strings.Contains(err.Error(), "gatekeeper did not become ready") {
		t.Errorf("timezone timeout error = %q, want timezone probe wording", err.Error())
	}
}

// Auto-discovered timezones share sandbox.ValidTimezone with manual
// configs: non-zones and wrong-case names are rejected while canonical
// IANA names are accepted.
func TestAutoTimezoneUsesSandboxValidTimezone(t *testing.T) {
	run := func(t *testing.T, id, tz string) error {
		t.Helper()
		d := newPodDaemon(t)
		d.onGatekeeperStart = func(c *fakeContainer) {
			c.pushLog(`{"ready":{"rulesetHash":"hash1"}}`)
			c.pushLog(`{"gate":{"open":true,"interface":"en0","interfaceChange":1,"exitAddress":"203.0.114.7"}}`)
			c.pushLog(fmt.Sprintf(`{"ready":{"rulesetHash":"hash1","timezone":%q}}`, tz))
		}
		o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { o.Close(context.Background()) })
		if err := o.LoadBackstop(context.Background()); err != nil {
			t.Fatal(err)
		}
		cfg := testSandboxConfig(id)
		cfg.Clock = sandbox.ClockPolicy{
			Timezone:         sandbox.TimezoneAuto,
			TimezoneProbeURL: "https://ipapi.co/timezone",
		}
		opts, _ := testStartOptions()
		return o.Start(context.Background(), cfg, opts)
	}

	for _, bad := range []string{"Local", "Factory", "localtime", "posixrules", "posix/UTC", "right/UTC", "europe/berlin"} {
		t.Run("reject_"+bad, func(t *testing.T) {
			err := run(t, "tz-bad", bad)
			if err == nil || !strings.Contains(err.Error(), "not an IANA timezone") {
				t.Errorf("Start with probe timezone %q = %v, want not an IANA timezone error", bad, err)
			}
		})
	}
	for _, good := range []string{"UTC", "Europe/Berlin"} {
		t.Run("accept_"+good, func(t *testing.T) {
			if err := run(t, "tz-good", good); err != nil {
				t.Errorf("Start with probe timezone %q failed: %v", good, err)
			}
		})
	}
}

// When Docker returns 409 Conflict ("removal of container ... is already in
// progress"), removeContainer waits until Docker confirms the container is
// gone (NotFound) and returns nil, retries if the container remains outside
// the removing state, and respects context deadlines.
func TestRemoveContainerWaitsOutConcurrentRemovalInProgress(t *testing.T) {
	// Case 1: 409 removal already in progress -> inspect sees "removing" then NotFound -> nil.
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.docker.Close() })

	var inspects atomic.Int32
	d.onRemove = func(string, context.Context) (int, string) {
		return http.StatusConflict, `{"message":"removal of container ws-1 is already in progress"}`
	}
	d.onInspect = func(string) (int, string) {
		if inspects.Add(1) == 1 {
			return http.StatusOK, `{"Id":"ws-1","State":{"Running":false,"Status":"removing"}}`
		}
		return http.StatusNotFound, `{"message":"No such container: ws-1"}`
	}
	if err := o.removeContainer(context.Background(), "ws-1"); err != nil {
		t.Fatalf("removeContainer on 409 -> NotFound = %v, want nil", err)
	}
	if inspects.Load() < 2 {
		t.Errorf("expected at least 2 inspects, got %d", inspects.Load())
	}

	// Case 2: 409 conflict clears while container remains exited -> retries remove and succeeds.
	var removes atomic.Int32
	d.onRemove = func(string, context.Context) (int, string) {
		if removes.Add(1) == 1 {
			return http.StatusConflict, `{"message":"removal of container ws-2 is already in progress"}`
		}
		return http.StatusNoContent, ""
	}
	d.onInspect = func(string) (int, string) {
		return http.StatusOK, `{"Id":"ws-2","State":{"Running":false,"Status":"exited"}}`
	}
	if err := o.removeContainer(context.Background(), "ws-2"); err != nil {
		t.Fatalf("removeContainer on 409 -> exited -> retry = %v, want nil", err)
	}
	if removes.Load() != 2 {
		t.Errorf("remove calls = %d, want 2", removes.Load())
	}

	// Case 3: stuck in "removing" -> respects ctx deadline.
	d.onRemove = func(string, context.Context) (int, string) {
		return http.StatusConflict, `{"message":"removal of container ws-3 is already in progress"}`
	}
	d.onInspect = func(string) (int, string) {
		return http.StatusOK, `{"Id":"ws-3","State":{"Running":false,"Status":"removing"}}`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := o.removeContainer(ctx, "ws-3"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("removeContainer stuck in removing = %v, want DeadlineExceeded", err)
	}
}

// If the gatekeeper's log stream ends after GateReady but before the
// workstation becomes ready, followGatekeeper cancels the in-flight Start
// so the sandbox fails cleanly into StateError and tears down instead of
// running on without gate telemetry.
func TestGatekeeperExitDuringStartFailsAndTearsDown(t *testing.T) {
	d := newPodDaemon(t)
	errStatus := make(chan sandbox.Status, 1)
	o, err := New(context.Background(), d.endpoint(), func(u sandbox.Update) {
		if u.Status != nil && u.Status.State == sandbox.StateError {
			select {
			case errStatus <- *u.Status:
			default:
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })
	if err := o.LoadBackstop(context.Background()); err != nil {
		t.Fatal(err)
	}

	wsCanceled := make(chan bool, 1)
	d.onCreateAfter = func(c *fakeContainer, ctx context.Context) bool {
		if c.labels[labelRole] != roleWorkstation {
			return false
		}
		if gk := d.findByRole(roleGatekeeper); gk != nil {
			gk.closeLogs()
		}
		select {
		case <-ctx.Done():
			wsCanceled <- true
			return true
		case <-time.After(3 * time.Second):
			wsCanceled <- false
			return false
		}
	}

	opts, carrier := testStartOptions()
	startErr := o.Start(context.Background(), testSandboxConfig("s1"), opts)
	if startErr == nil || !strings.Contains(startErr.Error(), "the gatekeeper stopped") {
		t.Fatalf("Start = %v, want error mentioning 'the gatekeeper stopped'", startErr)
	}
	if !<-wsCanceled {
		t.Error("workstation creation was not canceled when gatekeeper exited mid-Start")
	}
	select {
	case st := <-errStatus:
		if !strings.Contains(st.Error, "the gatekeeper stopped") {
			t.Errorf("StateError = %q, want 'the gatekeeper stopped'", st.Error)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StateError")
	}
	o.mu.Lock()
	_, stillRunning := o.running["s1"]
	o.mu.Unlock()
	if stillRunning {
		t.Error("pod stayed in o.running after mid-Start gatekeeper exit")
	}
	carrier.mu.Lock()
	stopped := carrier.stopped
	carrier.mu.Unlock()
	if stopped != 1 {
		t.Errorf("carrier.Stop called %d times, want 1", stopped)
	}
}

// ExposedMacFolders verifies OtherRootPath by reading its marker file inside
// the VM: a valid marker token omits it from exposed (without treating it as
// this instance's mounted root), while a missing or malformed marker reports
// it as exposed. For the default instance (Path == OtherRootPath), exact
// MarkerToken matching is still required.
func TestExposedMacFoldersVerifiesOtherRootMarker(t *testing.T) {
	d := newPodDaemon(t)
	o, err := New(context.Background(), d.endpoint(), func(sandbox.Update) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close(context.Background()) })

	const (
		usersRoot  = "/Users/Shared/zeolite/shared.noindex"
		customRoot = "/tmp/test-home/shared.noindex"
		markerName = ".zeolite-shared-folder-root"
		ownToken   = "A234567BCDEFGHIJKLMNOPQRST"
		otherToken = "Z765432YXWVUTSRQPONMLKJIHG"
	)

	var table string
	markers := map[string]string{}
	d.onRunOnce = func(entrypoint []string, mounts []mount.Mount) ([]byte, int64) {
		if len(entrypoint) == 2 && entrypoint[0] == "cat" && entrypoint[1] == "/vm-mounts" {
			return dockerFrame(1, []byte(table)), 0
		}
		if len(entrypoint) == 2 && entrypoint[0] == "cat" && entrypoint[1] == "/shared-folder-root/"+markerName && len(mounts) == 1 {
			if tok, ok := markers[mounts[0].Source]; ok {
				return dockerFrame(1, []byte(tok+"\n")), 0
			}
			return dockerFrame(2, []byte("cat: no such file")), 1
		}
		return dockerFrame(2, []byte("unexpected command")), 1
	}

	// Custom data dir + VM mounts usersRoot with a valid marker: not exposed, not mounted for this instance.
	table = "/dev/vda1 / ext4 rw 0 0\nlima " + usersRoot + " virtiofs rw 0 0\n"
	markers[usersRoot] = otherToken
	exposed, mounted, err := o.ExposedMacFolders(context.Background(), SharedFolderRoot{
		Path:          customRoot,
		MarkerName:    markerName,
		MarkerToken:   ownToken,
		OtherRootPath: usersRoot,
	})
	if err != nil || len(exposed) != 0 || mounted {
		t.Fatalf("custom dir with valid usersRoot marker: exposed=%v mounted=%v err=%v", exposed, mounted, err)
	}

	// Missing marker in usersRoot: fails closed and reports usersRoot as exposed.
	delete(markers, usersRoot)
	exposed, mounted, err = o.ExposedMacFolders(context.Background(), SharedFolderRoot{
		Path:          customRoot,
		MarkerName:    markerName,
		MarkerToken:   ownToken,
		OtherRootPath: usersRoot,
	})
	if err != nil || !slices.Equal(exposed, []string{usersRoot}) || mounted {
		t.Fatalf("custom dir with missing usersRoot marker: exposed=%v mounted=%v err=%v", exposed, mounted, err)
	}

	// Invalid marker format in usersRoot: fails closed and reports usersRoot as exposed.
	markers[usersRoot] = "not-a-valid-marker"
	exposed, mounted, err = o.ExposedMacFolders(context.Background(), SharedFolderRoot{
		Path:          customRoot,
		MarkerName:    markerName,
		MarkerToken:   ownToken,
		OtherRootPath: usersRoot,
	})
	if err != nil || !slices.Equal(exposed, []string{usersRoot}) || mounted {
		t.Fatalf("custom dir with malformed usersRoot marker: exposed=%v mounted=%v err=%v", exposed, mounted, err)
	}

	// Default instance (Path == OtherRootPath): another valid-format token is rejected; exact ownToken is required.
	markers[usersRoot] = otherToken
	exposed, mounted, err = o.ExposedMacFolders(context.Background(), SharedFolderRoot{
		Path:          usersRoot,
		MarkerName:    markerName,
		MarkerToken:   ownToken,
		OtherRootPath: usersRoot,
	})
	if err != nil || !slices.Equal(exposed, []string{usersRoot}) || mounted {
		t.Fatalf("default dir with wrong token: exposed=%v mounted=%v err=%v", exposed, mounted, err)
	}
	markers[usersRoot] = ownToken
	exposed, mounted, err = o.ExposedMacFolders(context.Background(), SharedFolderRoot{
		Path:          usersRoot,
		MarkerName:    markerName,
		MarkerToken:   ownToken,
		OtherRootPath: usersRoot,
	})
	if err != nil || len(exposed) != 0 || !mounted {
		t.Fatalf("default dir with matching token: exposed=%v mounted=%v err=%v", exposed, mounted, err)
	}
}
