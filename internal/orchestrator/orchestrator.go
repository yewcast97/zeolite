// Package orchestrator is everything that talks to Docker: it builds the
// sandbox images, creates and removes a sandbox's containers in the
// order that keeps the gate locked, keeps and deletes its Home, sends
// the heartbeat, tails what the containers report, and opens Terminal
// Sessions.
package orchestrator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"zeolite/internal/sandbox"
	"zeolite/internal/sandboximage"
)

// Labels on the containers and volumes the orchestrator creates.
// Sandbox containers carry labelSandbox, labelRole and labelInstance (and
// labelACPBridge on a workstation started with an ACP Bridge), by which
// an instance finds its own orphans without touching another instance's
// sandboxes. The Backstop's helper container carries labelInstance and
// labelRole. A Home and a workstation's /tmp carry labelSandbox, for
// whoever looks for a Home whose sandbox was lost, and are never listed
// here.
const (
	labelSandbox  = "zeolite.sandbox"  // the sandbox's ID
	labelRole     = "zeolite.role"     // gatekeeper, workstation, or backstop
	labelInstance = "zeolite.instance" // the app instance that owns the container
	// labelACPBridge is on the workstation of a sandbox that was started
	// with an ACP Bridge.
	labelACPBridge = "zeolite.acp-bridge"

	defaultInstance = "default"

	dockerCallTimeout = 10 * time.Second
	maxTailLine       = 1 << 20
)

// containerRemoveTimeout bounds a single container removal so one slow
// removal cannot starve another container's removal or hang Stop.
var containerRemoveTimeout = 30 * time.Second

// ColimaEndpoint is the Docker endpoint of the Colima profile the app
// uses: a VM of its own, which mounts no folder of the Mac but the
// Shared Folders' root.
func ColimaEndpoint() string {
	home, _ := os.UserHomeDir()
	return "unix://" + filepath.Join(home, ".colima", "zeolite", "docker.sock")
}

// Orchestrator runs sandboxes on one Docker daemon.
type Orchestrator struct {
	docker   *client.Client
	arch     string
	cpus     int
	instance string
	// listen is told every Update, from whatever goroutine has one.
	listen func(sandbox.Update)

	mu             sync.Mutex
	running        map[string]*pod
	removingHome   map[string]bool
	suspendedState bool
	// backstop identifies the backstop this run loaded, empty before it
	// did.
	backstop string

	// suspended is true from the Mac's going to sleep until it wakes,
	// and suspendEpoch increments on every transition so an in-flight
	// heartbeat never reports pre-sleep Host Conditions or physical exits.
	suspended    atomic.Bool
	suspendEpoch atomic.Uint64
}

// InstanceForDir derives a short deterministic hex identifier for an
// instance from its canonical data directory, ready to scope its
// containers and Backstop helper in the VM.
func InstanceForDir(dir string) string {
	canonical := dir
	if abs, err := filepath.Abs(dir); err == nil {
		canonical = abs
	}
	if resolved, err := filepath.EvalSymlinks(canonical); err == nil {
		canonical = resolved
	}
	sum := sha256.Sum256([]byte(filepath.Clean(canonical)))
	return hex.EncodeToString(sum[:6])
}

// instanceKey normalizes an instance identifier into a safe container-name
// and label token. Empty and "default" map to defaultInstance; valid short
// IDs are kept verbatim; anything else (such as a data directory path) is
// hashed via InstanceForDir.
func instanceKey(instance string) string {
	if instance == "" || instance == defaultInstance {
		return defaultInstance
	}
	if sandbox.ValidID(instance) {
		return instance
	}
	return InstanceForDir(instance)
}

func (o *Orchestrator) instanceName() string {
	if o.instance == "" {
		return defaultInstance
	}
	return o.instance
}

// New connects to the Docker daemon at endpoint under the default instance.
// listen is called with every Update, from other goroutines.
func New(ctx context.Context, endpoint string, listen func(sandbox.Update)) (*Orchestrator, error) {
	return NewForInstance(ctx, endpoint, defaultInstance, listen)
}

// NewForInstance connects to the Docker daemon at endpoint, scoping
// container labels, orphan cleanup and the Backstop's helper container to
// instance so separate app instances and test runs do not disturb each
// other's running sandboxes.
func NewForInstance(ctx context.Context, endpoint, instance string, listen func(sandbox.Update)) (*Orchestrator, error) {
	docker, err := client.New(client.WithHost(endpoint))
	if err != nil {
		return nil, err
	}
	info, err := docker.Info(ctx, client.InfoOptions{})
	if err != nil {
		docker.Close()
		return nil, fmt.Errorf("the Docker daemon at %s does not answer: %w", endpoint, err)
	}
	return &Orchestrator{
		docker:       docker,
		arch:         info.Info.Architecture,
		cpus:         info.Info.NCPU,
		instance:     instanceKey(instance),
		listen:       listen,
		running:      map[string]*pod{},
		removingHome: map[string]bool{},
	}, nil
}

// Close stops every sandbox, removes the backstop's helper and closes the
// connection. The backstop itself stays in the VM.
func (o *Orchestrator) Close(ctx context.Context) {
	o.mu.Lock()
	ids := make([]string, 0, len(o.running))
	for id := range o.running {
		ids = append(ids, id)
	}
	o.mu.Unlock()
	for _, id := range ids {
		o.Stop(ctx, id)
	}
	o.removeBackstopHelper(ctx)
	o.docker.Close()
}

// GatekeeperContainer and WorkstationContainer name a sandbox's
// containers.
func GatekeeperContainer(sandboxID string) string  { return "zeolite-" + sandboxID + "-gatekeeper" }
func WorkstationContainer(sandboxID string) string { return "zeolite-" + sandboxID + "-workstation" }

// RemoveOrphans removes what a previous run of this instance left behind:
// every sandbox container labelled with this instance, and with each
// workstation its /tmp. Containers belonging to other instances are left
// untouched. A sandbox whose app died is locked for good, its heartbeat
// stream having ended, and has no way out, its Packet stream having ended
// too: nothing of it is worth keeping.
func (o *Orchestrator) RemoveOrphans(ctx context.Context) error {
	instance := o.instanceName()
	containers, err := o.docker.ContainerList(ctx, client.ContainerListOptions{
		All: true,
		Filters: client.Filters{}.
			Add("label", labelSandbox).
			Add("label", labelInstance+"="+instance),
	})
	if err != nil {
		return err
	}
	var errs []error
	// Workstations first: a workstation must never outlive its gatekeeper.
	for _, role := range []string{roleWorkstation, roleGatekeeper} {
		for _, c := range containers.Items {
			if c.Labels[labelRole] != role || c.Labels[labelInstance] != instance {
				continue
			}
			if err := o.removeContainerWithTimeout(ctx, c.ID); err != nil && !cerrdefs.IsNotFound(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Where the steps of an image's build run, as Docker names it. No step
// runs on a bridge.
//
// The gatekeeper's image is built on the VM's own network: its steps are
// the app's own, the install of two of Debian's packages, and they have
// to run before any sandbox has a namespace, since that image is what
// makes one. What they send leaves as the VM's own traffic does, by no
// Allowed Interface. The image they make runs on that network already,
// as the Backstop's helper, with more than they have.
//
// A workstation's image is built in the namespace of the sandbox it is
// built for: its steps are a Capability Pack's, and whoever wrote the
// packages it installs. Docker runs build-step containers with its
// default capabilities (unlike the workstation itself, which runs with
// none), while their network is still the sandbox's namespace alone:
// what they send goes into the sandbox's TUN device and to its Carrier,
// behind its ruleset and under its lease, or nowhere.
const vmNetwork = "host"

// namespaceOf names the network namespace of a container, for what
// joins it.
func namespaceOf(containerID string) string { return "container:" + containerID }

// ensureGatekeeperImage builds the gatekeeper's image unless it is
// there, on the VM's own network, and returns it.
func (o *Orchestrator) ensureGatekeeperImage(ctx context.Context) (sandboximage.Image, error) {
	image, err := sandboximage.Gatekeeper(o.arch)
	if err != nil {
		return sandboximage.Image{}, err
	}
	return image, o.ensureImage(ctx, image, nil, vmNetwork)
}

// ensureImage builds an image unless one with its tag exists. The tag
// names the image's content, so an existing one is the right one. When
// the image is not there, before (if non-nil) runs before the build
// starts. Its steps run on network.
func (o *Orchestrator) ensureImage(ctx context.Context, img sandboximage.Image, before func() error, network string) error {
	exists, err := o.imageExists(ctx, img.Tag)
	if err != nil || exists {
		return err
	}
	if before != nil {
		if err := before(); err != nil {
			return err
		}
	}
	return o.buildImage(ctx, img, network)
}

// imageExists is whether Docker has an image under a tag.
func (o *Orchestrator) imageExists(ctx context.Context, tag string) (bool, error) {
	_, err := o.docker.ImageInspect(ctx, tag)
	if cerrdefs.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// buildImage builds an image, with its steps on network: the one place
// that asks Docker to build.
func (o *Orchestrator) buildImage(ctx context.Context, img sandboximage.Image, network string) error {
	res, err := o.docker.ImageBuild(ctx, bytes.NewReader(img.Context), client.ImageBuildOptions{
		Tags:        []string{img.Tag},
		NetworkMode: network,
		Remove:      true,
		ForceRemove: true,
	})
	if err != nil {
		return fmt.Errorf("building %s: %w", img.Tag, err)
	}
	defer res.Body.Close()

	// The daemon reports progress, and failure, as JSON lines.
	var tail []string
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		var line struct {
			Stream string `json:"stream"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(scanner.Bytes(), &line) != nil {
			continue
		}
		if line.Error != "" {
			return fmt.Errorf("building %s: %s\n%s", img.Tag, line.Error, strings.Join(tail, ""))
		}
		if s := line.Stream; strings.TrimSpace(s) != "" {
			if tail = append(tail, s); len(tail) > 20 {
				tail = tail[1:]
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("building %s: %w", img.Tag, err)
	}
	if exists, err := o.imageExists(ctx, img.Tag); err != nil || !exists {
		return fmt.Errorf("building %s: the daemon reported no error and made no image", img.Tag)
	}
	return nil
}

// maxExecOutput is the most a command run in a container may print: more
// than any answer the app asks for takes, the largest of which is a
// ruleset as nft lists it.
const maxExecOutput = 1 << 20

// errTooMuchOutput is what a capped buffer answers a write past its cap.
var errTooMuchOutput = errors.New("the command printed more than the app takes")

// cappedBuffer holds what a command printed, up to a cap.
type cappedBuffer struct {
	bytes.Buffer
	cap int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.cap {
		return 0, errTooMuchOutput
	}
	return b.Buffer.Write(p)
}

// exec runs a command in a container, with stdin on its standard input
// when there is any, and returns what it printed and its exit code. What
// it printed on standard error is returned where it printed nothing else
// and failed.
func (o *Orchestrator) exec(ctx context.Context, container, user string, stdin []byte, command ...string) (stdout string, exitCode int, err error) {
	created, err := o.docker.ExecCreate(ctx, container, client.ExecCreateOptions{
		User:         user,
		AttachStdin:  stdin != nil,
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          command,
	})
	if err != nil {
		return "", 0, err
	}
	attached, err := o.docker.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return "", 0, err
	}
	defer attached.Close()
	if stdin != nil {
		go func() {
			attached.Conn.Write(stdin)
			attached.CloseWrite()
		}()
	}
	out, errOut := &cappedBuffer{cap: maxExecOutput}, &cappedBuffer{cap: maxExecOutput}
	copied := make(chan error, 1)
	go func() {
		_, err := stdcopy.StdCopy(out, errOut, attached.Reader)
		copied <- err
	}()
	select {
	case err := <-copied:
		if err != nil {
			return "", 0, err
		}
	case <-ctx.Done():
		return "", 0, ctx.Err()
	}
	for {
		inspected, err := o.docker.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
		if err != nil {
			return "", 0, err
		}
		if !inspected.Running {
			if inspected.ExitCode != 0 && out.Len() == 0 {
				return errOut.String(), inspected.ExitCode, nil
			}
			return out.String(), inspected.ExitCode, nil
		}
		select {
		case <-ctx.Done():
			return "", 0, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// tail reads the JSON lines a container writes to its standard output,
// calling line with each, until the container stops or ctx ends. Lines
// longer than maxTailLine are skipped so that one oversized line cannot
// end the stream.
func (o *Orchestrator) tail(ctx context.Context, container string, line func([]byte)) error {
	logs, err := o.docker.ContainerLogs(ctx, container, client.ContainerLogsOptions{ShowStdout: true, Follow: true})
	if err != nil {
		return err
	}
	defer logs.Close()
	stopClose := context.AfterFunc(ctx, func() { logs.Close() })
	defer stopClose()
	// The stream interleaves standard output and error in frames.
	pr, pw := io.Pipe()
	go func() {
		_, err := stdcopy.StdCopy(pw, io.Discard, logs)
		pw.CloseWithError(err)
	}()
	defer pr.Close()
	r := bufio.NewReaderSize(pr, 64<<10)
	for {
		got, err := sandbox.ReadLine(r, maxTailLine)
		if errors.Is(err, sandbox.ErrLineTooLong) {
			if skipErr := sandbox.SkipLine(r); skipErr != nil {
				if errors.Is(skipErr, io.EOF) {
					return nil
				}
				return skipErr
			}
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(got) > 0 && got[len(got)-1] == '\r' {
			got = got[:len(got)-1]
		}
		line(got)
	}
}
