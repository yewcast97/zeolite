package main

import (
	"bytes"
	"errors"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"zeolite/internal/sandbox"
)

// The supervisor says of each Terminal Session which agent runs in it,
// if one does. It reads the kernel's list of processes and nothing a
// session printed: a process is of a session by its session ID, and is
// an agent by the name it was started under.

// interpreters are the programs that run an agent written in their
// language: such a process is the agent whose script it was given.
var interpreters = map[string]bool{"node": true, "bun": true, "deno": true}

// scriptEndings are what a script's name ends with besides the agent's
// own name.
var scriptEndings = []string{".js", ".mjs", ".cjs", ".py"}

// Interpreter options that consume the following argument as their value.
var (
	nodeValueFlags = map[string]bool{
		"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true,
		"-C": true, "--conditions": true, "--env-file": true, "--env-file-if-exists": true,
		"--input-type": true, "--redirect-warnings": true, "--title": true,
		"--inspect-port": true, "--max-old-space-size": true,
	}
	nodeEvalFlags = map[string]bool{"-e": true, "--eval": true, "-p": true, "--print": true}
	bunValueFlags = map[string]bool{
		"-r": true, "--preload": true, "--env-file": true, "--cwd": true,
		"--config": true, "--conditions": true, "--define": true,
	}
	denoValueFlags = map[string]bool{
		"--config": true, "--import-map": true, "--lock": true, "--env-file": true,
		"--preload": true, "--v8-flags": true, "--location": true, "--cert": true,
		"--seed": true, "--ext": true,
	}
	pythonValueFlags = map[string]bool{"-W": true, "-X": true, "--check-hash-based-pycs": true}
)

func isShortC(arg string) bool { return len(arg) == 2 && arg[0] == '-' && arg[1] == 'c' }

func scriptAgent(arg string) string {
	script := path.Base(arg)
	for _, ending := range scriptEndings {
		script = strings.TrimSuffix(script, ending)
	}
	if _, known := sandbox.KnownAgent(script); known {
		return script
	}
	return ""
}

// agentOf is the Agent Executable of the agent a command line is, or
// empty: the name of the program it was started under, or, under an
// interpreter, the name of the script it was given. A shell is no
// interpreter here: a shell script named like an agent is not taken for
// one, and neither is a shell that was told an agent's name.
func agentOf(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	name := path.Base(argv[0])
	if _, known := sandbox.KnownAgent(name); known {
		return name
	}
	isPython := strings.HasPrefix(name, "python")
	if !interpreters[name] && !isPython {
		return ""
	}
	isNode, isBun, isDeno := name == "node", name == "bun", name == "deno"
	sawRun := false
	for i := 1; i < len(argv); {
		arg := argv[i]
		if arg == "" {
			i++
			continue
		}
		if arg == "--" {
			if i+1 < len(argv) {
				return scriptAgent(argv[i+1])
			}
			return ""
		}
		// What the interpreter itself is told comes before its script.
		if strings.HasPrefix(arg, "-") {
			if (isNode && nodeEvalFlags[arg]) || (isBun && (arg == "-e" || arg == "--eval")) || (isPython && isShortC(arg)) {
				return ""
			}
			if isPython && arg == "-m" {
				if i+1 < len(argv) {
					return scriptAgent(argv[i+1])
				}
				return ""
			}
			if (isNode && nodeValueFlags[arg]) ||
				(isBun && (bunValueFlags[arg] || isShortC(arg))) ||
				(isDeno && (denoValueFlags[arg] || isShortC(arg))) ||
				(isPython && pythonValueFlags[arg]) {
				i += 2
				continue
			}
			i++
			continue
		}
		if (isBun || isDeno) && !sawRun && arg == "run" {
			sawRun = true
			i++
			continue
		}
		return scriptAgent(arg)
	}
	return ""
}

// commandLine is the command line of a process, as the kernel shows it.
func commandLine(pid int) []string {
	data, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "cmdline"))
	if err != nil || len(data) == 0 {
		return nil
	}
	parts := bytes.Split(bytes.TrimRight(data, "\x00"), []byte{0})
	argv := make([]string, len(parts))
	for i, part := range parts {
		argv[i] = string(part)
	}
	return argv
}

// sessionStates says, for each Terminal Session that is recorded and
// has a process left, which agent runs in it: the agent among its
// processes, the lowest process ID first where there are several. It
// scans /proc once per report and removes session files whose shell has
// exited or whose leader PID has been reused. When process discovery
// fails, every session record is preserved and the error is returned.
func sessionStates() ([]sandbox.SessionState, error) {
	entries, err := os.ReadDir(sessionDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	type recorded struct {
		id   string
		path string
		rec  sessionRecord
	}
	var sessions []recorded
	for _, e := range entries {
		if !sessionIDPattern.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(sessionDir, e.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		rec, ok := parseSessionRecord(data)
		if !ok {
			continue
		}
		sessions = append(sessions, recorded{id: e.Name(), path: p, rec: rec})
	}
	if len(sessions) == 0 {
		return nil, nil
	}

	procEntries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}

	bySession := map[int][]int{}
	startTimes := map[int]uint64{}
	var statErr error
	for _, e := range procEntries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "stat"))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ESRCH) && statErr == nil {
				statErr = err
			}
			continue
		}
		stat := string(raw)
		if st, ok := statState(stat); ok && (st == 'Z' || st == 'X') {
			continue
		}
		if start, ok := statStartTime(stat); ok {
			startTimes[pid] = start
		}
		if session, ok := statSession(stat); ok {
			bySession[session] = append(bySession[session], pid)
		}
	}

	var states []sandbox.SessionState
	incomplete := false
	for _, s := range sessions {
		if s.rec.hasStart {
			if curStart, alive := startTimes[s.rec.pid]; alive && curStart != s.rec.startTime {
				os.Remove(s.path)
				continue
			}
		}
		members := bySession[s.rec.pid]
		if len(members) == 0 {
			if statErr != nil {
				incomplete = true
				continue
			}
			os.Remove(s.path)
			continue
		}
		sort.Ints(members)
		state := sandbox.SessionState{ID: s.id}
		for _, pid := range members {
			if agent := agentOf(commandLine(pid)); agent != "" {
				state.Agent = agent
				break
			}
		}
		states = append(states, state)
	}
	if incomplete {
		return nil, statErr
	}
	sort.Slice(states, func(i, j int) bool { return states[i].ID < states[j].ID })
	return states, nil
}
