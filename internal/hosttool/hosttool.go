// Package hosttool is the app's side of a sandbox's Host Tools: programs
// of this Mac that the sandbox's agent runs. It starts each under the
// Host Tool Wall, a Seatbelt profile that leaves it the system's own
// software, Homebrew's and the sandbox's Allowed Applications to read,
// the sandbox's Shared Folder and its Host Tool Scratch to write, and
// nothing else of this Mac: no file of the user's, no network, no other
// program.
//
// The launch is part of the Wall. A Host Tool has the environment this
// package gives it and none of the app's, no standard input, a process
// group of its own that ends with its run, a bound on how long it runs
// and on how much of what it prints is sent back.
//
// The package reads nothing in a Shared Folder and nothing a Host Tool
// printed: it names the one to the Wall, and passes the other on. It is
// called with one request at a time, and reads no stream: what carries
// a request here from a workstation is the sandbox's Link.
//
// The GPU Shim is loaded by a variable of the loader's, which this Mac's
// own programs drop for whatever they start: every shell, env, xargs,
// find. So a run that is given the GPU has the variable set again after
// them, three ways: bash and zsh set it from the Shell Startup File; sh
// at the head of a request, which reads no such file, is started as
// bash; and a program of Homebrew's started by its name is started by
// its Homebrew Wrapper, which sets it. All three are in gpu.go.
package hosttool

//go:generate mkdir -p bin
//go:generate clang -dynamiclib -arch arm64 -arch x86_64 -O2 -framework CoreFoundation -framework Security -o bin/gpushim.dylib gpushim/gpushim.c

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"zeolite/internal/agentfiles"
	"zeolite/internal/sandbox"
)

// The Wall, and what a sandbox's Setup may add to it.
var (
	//go:embed wall.sb
	wall string
	//go:embed gpu.sb
	gpuRules string
	//go:embed macname.sb
	macNameRules string
	//go:embed bin/gpushim.dylib
	gpuShim []byte
)

// DefaultRoot is where the Host Tools' folders are: beside the Shared
// Folders' root, which the VM mounts, and not in it. It is not under the
// user's home, whose path holds the user's name: a Host Tool is told
// where its Scratch is.
const DefaultRoot = "/Users/Shared/zeolite/hosttool.noindex"

// The system's programs that start a Host Tool: sandbox-exec puts the
// Wall around env, and env starts the tool in its folder. The loader's
// variables do not pass through sandbox-exec, so the one that loads the
// GPU Shim is set by env, inside the Wall.
const (
	sandboxExec = "/usr/bin/sandbox-exec"
	envProgram  = "/usr/bin/env"
)

// homebrewBin is where Homebrew keeps its programs on this Mac.
const homebrewBin = "/opt/homebrew/bin"

// applicationsDir is where this Mac keeps its applications, and
// xcodeApplication the one that holds its compilers, where it is there.
const (
	applicationsDir  = "/Applications"
	xcodeApplication = "Xcode.app"
)

// The rules a sandbox's Setup adds to the Wall for each of its Allowed
// Applications: one to read it and to run what is in it, and with the
// GPU one more, by which a tool hands the shader compiler the
// application to read, as it may itself. The folder is the rule's
// parameter: its name is in no rule.
const (
	applicationRule          = `(allow file-read* file-test-existence file-map-executable process-exec (subpath (param "APPLICATION_%d")))` + "\n"
	applicationExtensionRule = `(allow file-issue-extension (require-all (extension-class "com.apple.app-sandbox.read") (subpath (param "APPLICATION_%d"))))` + "\n"
)

// Tools starts Host Tools on this Mac.
type Tools struct {
	root string
	// gpu is what a run that is given the GPU has beside the Wall.
	gpu gpuFiles
	// homebrewBin is Homebrew's folder of programs, and applicationsDir
	// the folder a sandbox's Allowed Applications are in.
	homebrewBin     string
	applicationsDir string
	// xcode and commandLineTools are this Mac's compilers, as each of
	// the two holds them: a Host Tool has Xcode's where Xcode is an
	// Allowed Application of its sandbox, and the command line tools'
	// otherwise.
	xcode, commandLineTools compilers
	// installErr is why Install did not complete: Serve, Applications and
	// CheckApplications return it while RemoveScratch still works.
	installErr error

	// wrappersMu serializes updates to the Homebrew Wrappers folder
	// without holding mu while scanning Homebrew's bin folder.
	wrappersMu sync.Mutex

	mu sync.Mutex
	// serving are the sandboxes whose Host Tools are being served, and
	// removing those whose Scratch is currently being deleted: a Scratch
	// is not deleted under a serving sandbox, and Serve waits or refuses
	// while its Scratch is being deleted.
	serving  map[string]int
	removing map[string]bool
}

// Install makes the Host Tools' root and writes there what a run that is
// given the GPU has, the GPU Shim first, or finds them as this build of
// the app has them. Even when Install returns an error, the returned
// Tools can still delete an existing Scratch via RemoveScratch.
func Install(root string) (*Tools, error) { return install(root, homebrewBin) }

// install is Install with Homebrew's folder of programs named: a test
// names one of its own.
func install(root, homebrewBin string) (*Tools, error) {
	clean := filepath.Clean(root)
	t := &Tools{
		root:            clean,
		gpu:             gpuFilesIn(clean),
		homebrewBin:     homebrewBin,
		applicationsDir: applicationsDir,
		serving:         map[string]int{},
		removing:        map[string]bool{},
	}
	fail := func(err error) (*Tools, error) {
		t.installErr = err
		return t, err
	}
	if _, err := os.Stat(sandboxExec); err != nil {
		return fail(fmt.Errorf("this Mac has no %s: Host Tools cannot be walled", sandboxExec))
	}
	for _, dir := range []string{filepath.Dir(clean), clean} {
		if err := agentfiles.OwnDir(dir); err != nil {
			return fail(err)
		}
	}
	// Seatbelt names a file by the path it resolves to.
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return fail(err)
	}
	t.root = resolved
	t.gpu = gpuFilesIn(resolved)
	if err := agentfiles.OwnDir(t.scratchRoot()); err != nil {
		return fail(err)
	}
	if err := t.installGPU(); err != nil {
		return fail(fmt.Errorf("what a Host Tool with the GPU is given: %w", err))
	}
	t.findCompilers()
	return t, nil
}

// verifyExistingDir checks that path, if it exists, is a real folder
// owned by the current user and not a symbolic link.
func verifyExistingDir(path string) (exists bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s is not a folder", path)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != os.Getuid() {
		return false, fmt.Errorf("%s belongs to another user", path)
	}
	return true, nil
}

// compilers are this Mac's compilers as one place holds them: dirs are
// their folders, which stand first in a Host Tool's PATH, and
// developerDir and sdk where they and their SDK are, as a Host Tool is
// told.
type compilers struct {
	dirs         []string
	developerDir string
	sdk          string
}

// findCompilers looks where this Mac keeps its compilers. The system's
// own cc and swiftc are shims that look them up through a cache outside
// the Wall, so a Host Tool is given their real folders first.
func (t *Tools) findCompilers() {
	const commandLineTools = "/Library/Developer/CommandLineTools"
	t.xcode, t.commandLineTools = compilers{}, compilers{}
	if isDir(commandLineTools) {
		t.commandLineTools = compilers{
			dirs:         []string{commandLineTools + "/usr/bin"},
			developerDir: commandLineTools,
			sdk:          sdkIn(commandLineTools + "/SDKs/MacOSX.sdk"),
		}
	}
	if xcode := filepath.Join(t.applicationsDir, xcodeApplication, "Contents/Developer"); isDir(xcode) {
		t.xcode = compilers{
			dirs:         append([]string{xcode + "/Toolchains/XcodeDefault.xctoolchain/usr/bin", xcode + "/usr/bin"}, t.commandLineTools.dirs...),
			developerDir: xcode,
			sdk:          sdkIn(xcode + "/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"),
		}
	}
}

// sdkIn is an SDK's folder, or nothing where it is not there.
func sdkIn(dir string) string {
	if !isDir(dir) {
		return ""
	}
	return dir
}

// compilersOf are the compilers a sandbox's Host Tools have: Xcode's,
// where Xcode is one of its Allowed Applications, and the command line
// tools' otherwise, which the Wall lets every tool read.
func (t *Tools) compilersOf(s Settings) compilers {
	if t.xcode.developerDir != "" && slices.Contains(s.Applications, xcodeApplication) {
		return t.xcode
	}
	return t.commandLineTools
}

// path is a Host Tool's PATH: this Mac's compilers, Homebrew's programs
// and the system's. With the GPU the Homebrew Wrappers stand just before
// Homebrew's programs, so that one started by its name is started by
// its wrapper.
func (t *Tools) path(s Settings) string {
	dirs := append([]string{}, t.compilersOf(s).dirs...)
	if s.GPU {
		dirs = append(dirs, t.gpu.wrappers)
	}
	return strings.Join(append(dirs, t.homebrewBin, "/usr/bin", "/bin"), ":")
}

// Applications lists what this Mac has in /Applications that a Setup
// can name: the folders at its top, by name. A link there is none of
// them: where it leads is not the Wall's to open.
func (t *Tools) Applications() ([]string, error) {
	if t.installErr != nil {
		return nil, t.installErr
	}
	entries, err := os.ReadDir(t.applicationsDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() && sandbox.ValidApplicationName(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}

// CheckApplications says why a sandbox's Allowed Applications cannot be
// given as they are named, or nil: each is a folder of /Applications
// itself. One that is a link is refused: a tool that reads it reads
// where it leads, which may be the user's home.
func (t *Tools) CheckApplications(names []string) error {
	if t.installErr != nil {
		return t.installErr
	}
	for _, name := range names {
		if !sandbox.ValidApplicationName(name) {
			return fmt.Errorf("%q does not name an application", name)
		}
		if info, err := os.Lstat(filepath.Join(t.applicationsDir, name)); err != nil || !info.IsDir() {
			return fmt.Errorf("%s is not a folder of %s: it cannot be an Allowed Application", name, t.applicationsDir)
		}
	}
	return nil
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func (t *Tools) scratchRoot() string { return filepath.Join(t.root, "scratch") }

// Settings are what the Host Tools of one sandbox run with.
type Settings struct {
	SandboxID string
	// SharedFolder is the sandbox's Shared Folder, as this Mac has it.
	SharedFolder string
	// GPU and MacName are what the sandbox's Setup adds to the Wall.
	GPU     bool
	MacName bool
	// Applications are the sandbox's Allowed Applications, by name.
	Applications []string
}

// profile is the Wall for these settings: the Wall, what the sandbox's
// Setup adds to it of the GPU and of this Mac's name, and the rules of
// its Allowed Applications, each of which names its application by a
// parameter.
func profile(s Settings) string {
	rules := wall
	if s.GPU {
		rules += gpuRules
	}
	if s.MacName {
		rules += macNameRules
	}
	for n := range s.Applications {
		rules += fmt.Sprintf(applicationRule, n)
		if s.GPU {
			rules += fmt.Sprintf(applicationExtensionRule, n)
		}
	}
	return rules
}

// parameters are what the Wall's rules name: the sandbox's two folders,
// the GPU's folder, and its Allowed Applications, in their order.
func (t *Tools) parameters(s Settings, sc scratch, shared string) []string {
	args := []string{"-D", "SHARED=" + shared, "-D", "SCRATCH=" + sc.dir, "-D", "GPU=" + t.gpu.dir}
	for n, name := range s.Applications {
		args = append(args, "-D", fmt.Sprintf("APPLICATION_%d=%s", n, filepath.Join(t.applicationsDir, name)))
	}
	return args
}

// scratch is a sandbox's Host Tool Scratch, with its folders.
type scratch struct{ dir, home, tmp, cache, userCache string }

func (t *Tools) scratchOf(sandboxID string) scratch {
	dir := filepath.Join(t.scratchRoot(), sandboxID)
	return scratch{
		dir:   dir,
		home:  filepath.Join(dir, "home"),
		tmp:   filepath.Join(dir, "tmp"),
		cache: filepath.Join(dir, "cache"),
		// The folder Metal keeps its caches in, which the GPU Shim names.
		userCache: filepath.Join(dir, "cache", "user"),
	}
}

// prepare makes a sandbox's Host Tool Scratch where it is not there.
func (t *Tools) prepare(sandboxID string) (scratch, error) {
	if !sandbox.ValidID(sandboxID) {
		return scratch{}, fmt.Errorf("%q is not a sandbox's ID", sandboxID)
	}
	sc := t.scratchOf(sandboxID)
	for _, dir := range []string{t.scratchRoot(), sc.dir, sc.home, sc.tmp, sc.cache, sc.userCache} {
		if err := agentfiles.OwnDir(dir); err != nil {
			return scratch{}, fmt.Errorf("the Host Tool Scratch: %w", err)
		}
	}
	return sc, nil
}

func (t *Tools) releaseServing(sandboxID string) {
	t.mu.Lock()
	if t.serving[sandboxID] <= 1 {
		delete(t.serving, sandboxID)
	} else {
		t.serving[sandboxID]--
	}
	t.mu.Unlock()
}

// RemoveScratch deletes a sandbox's Host Tool Scratch, as the sandbox's
// destruction does: by its ID, without following a link out of it, and
// never while the sandbox's Host Tools are served. What a Host Tool left
// there to stay is deleted with the rest: a folder it made read-only,
// and what it put under a flag or ACL that forbids deleting it.
//
// RemoveScratch still works when Install returned an error: if the
// Scratch root does not exist it returns nil, and if a Scratch exists
// in a real folder owned by this user it removes it.
func (t *Tools) RemoveScratch(sandboxID string) error {
	if !sandbox.ValidID(sandboxID) {
		return fmt.Errorf("%q is not a sandbox's ID", sandboxID)
	}
	t.mu.Lock()
	if t.serving[sandboxID] > 0 {
		t.mu.Unlock()
		return errors.New("the sandbox's Host Tools are running: stop the sandbox first")
	}
	if t.removing[sandboxID] {
		t.mu.Unlock()
		return errors.New("the sandbox's Host Tool Scratch is already being deleted")
	}
	t.removing[sandboxID] = true
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.removing, sandboxID)
		t.mu.Unlock()
	}()

	if info, err := os.Lstat(filepath.Dir(t.root)); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a folder", filepath.Dir(t.root))
	}
	for _, dir := range []string{t.root, t.scratchRoot()} {
		exists, err := verifyExistingDir(dir)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
	}
	return agentfiles.Remove(t.scratchRoot(), sandboxID)
}

// environment is what every Host Tool of a sandbox is given, and
// nothing of the app's own: where its files go, which is its Scratch,
// and where this Mac's programs are.
func (t *Tools) environment(s Settings, sc scratch, customSDKRoot, customCyclesArchives bool) []string {
	env := []string{
		"PATH=" + t.path(s),
		"HOME=" + sc.home,
		"TMPDIR=" + sc.tmp + "/",
		"XDG_CACHE_HOME=" + sc.cache,
		"TZ=UTC",
		"LANG=en_US.UTF-8",
	}
	compilers := t.compilersOf(s)
	if compilers.developerDir != "" {
		env = append(env, "DEVELOPER_DIR="+compilers.developerDir)
	}
	if compilers.sdk != "" && !customSDKRoot {
		env = append(env, "SDKROOT="+compilers.sdk)
	}
	if s.GPU {
		env = append(env,
			sandbox.HostToolCacheEnv+"="+sc.userCache+"/",
		)
		if !customCyclesArchives {
			// Blender is signed so that nothing is loaded into it, the
			// GPU Shim neither. Its renderer keeps compiled kernels in
			// Metal's binary archives, which end the program where the
			// user's cache folder is not known: this is its own switch
			// that turns them off unless a locally re-signed Scratch copy
			// overrides it.
			env = append(env, sandbox.HostToolCyclesBinaryArchivesEnv+"=1")
		}
		env = append(env,
			// Where bash and zsh find the Shell Startup File.
			"BASH_ENV="+t.gpu.startup,
			"ZDOTDIR="+t.gpu.dir,
		)
	}
	return env
}

// command is the run of a request, not yet started: sandbox-exec, which
// puts the Wall around env, which starts the program in its folder.
func (t *Tools) command(s Settings, sc scratch, shared string, r sandbox.HostToolRequest) *exec.Cmd {
	args := append(append([]string{"-p", profile(s)}, t.parameters(s, sc, shared)...), envProgram)
	if r.Dir != "" {
		// The change of folder is env's, inside the Wall: the app
		// follows no link an agent made.
		args = append(args, "-C", r.Dir)
	}
	argv := r.Argv
	if s.GPU {
		args = append(args, shimVariable+"="+t.gpu.shim)
		argv = shellThatReadsTheStartupFile(argv)
	}
	args = append(args, argv...)
	cmd := exec.Command(sandboxExec, args...)
	cmd.Dir = shared
	names := make([]string, 0, len(r.Env))
	for name := range r.Env {
		names = append(names, name)
	}
	sort.Strings(names)
	_, customSDKRoot := r.Env["SDKROOT"]
	_, customCyclesArchives := r.Env[sandbox.HostToolCyclesBinaryArchivesEnv]
	env := make([]string, 0, len(names)+12)
	for _, name := range names {
		if (name == "SDKROOT" || name == sandbox.HostToolCyclesBinaryArchivesEnv) && r.Env[name] == "" {
			continue
		}
		env = append(env, name+"="+r.Env[name])
	}
	// The app's fixed environment comes last so no request entry can
	// override it. SDKROOT and CYCLES_METAL_DISABLE_BINARY_ARCHIVES are
	// defaulted only when the request did not set them.
	cmd.Env = append(env, t.environment(s, sc, customSDKRoot, customCyclesArchives)...)
	// No standard input: exec gives the null device. A process group of
	// its own, so that the run's every process ends with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

// run runs one request to its end, or until ctx is done, and returns
// what it printed. shared is the Shared Folder as Seatbelt names it.
func (t *Tools) run(ctx context.Context, s Settings, sc scratch, shared string, r sandbox.HostToolRequest) sandbox.HostToolResult {
	var result sandbox.HostToolResult
	if err := r.Check(); err != nil {
		result.Refused = err.Error()
		return result
	}
	if err := t.CheckApplications(s.Applications); err != nil {
		result.Refused = "no program can be run on the Mac now: your user has to look into it"
		return result
	}
	seconds := r.Seconds
	if seconds == 0 {
		seconds = sandbox.HostToolDefaultSeconds
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()

	cmd := t.command(s, sc, shared, r)
	// The tool writes to pipes of the app's own, which outlive it only
	// until its group is ended: a process it left behind holds none open.
	stdout, stderr := newCapture(), newCapture()
	if err := errors.Join(stdout.open(), stderr.open()); err != nil {
		stdout.abandon()
		stderr.abandon()
		log.Printf("hosttool: opening output pipes for %s: %v", s.SandboxID, err)
		result.Refused = "the program could not be started on the Mac: your user has to look into it"
		return result
	}
	cmd.Stdout, cmd.Stderr = stdout.w, stderr.w
	if err := cmd.Start(); err != nil {
		stdout.abandon()
		stderr.abandon()
		log.Printf("hosttool: starting program for %s: %v", s.SandboxID, err)
		result.Refused = "the program could not be started on the Mac: your user has to look into it"
		return result
	}
	stdout.started()
	stderr.started()

	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	select {
	case <-exited:
	case <-ctx.Done():
		result.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		// Kill the main process directly too in case it moved itself into
		// another process group; only here while cmd.Wait has not reaped it.
		_ = cmd.Process.Kill()
	}
	// The run is over when its program is, or its time: whatever is left
	// of its process group ends now.
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	<-exited

	result.ExitCode = cmd.ProcessState.ExitCode()
	result.Stdout, result.Stderr = stdout.text(), stderr.text()
	result.Truncated = stdout.more || stderr.more
	return result
}
