package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"zeolite/internal/sandbox"
)

// A Terminal Session is a login shell the app starts with a TTY
// `docker exec`. Docker leaves it, and what it started, running when the
// app's connection closes, so the session is recorded here and ended on
// request.

// sessionDir holds one file per Terminal Session, named by its ID and
// containing the shell's process ID and start time.
var sessionDir = filepath.Join(sandbox.SupervisorDir, "sessions")

var sessionIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

func sessionFile(id string) (string, error) {
	if !sessionIDPattern.MatchString(id) {
		return "", fmt.Errorf("%q is not a session ID", id)
	}
	return filepath.Join(sessionDir, id), nil
}

// sessionRecord is what a session file holds: the leader's PID and,
// when /proc provides it, the leader's start time so PID reuse cannot
// alias a dead session onto a live process.
type sessionRecord struct {
	pid       int
	startTime uint64
	hasStart  bool
}

func parseSessionRecord(data []byte) (sessionRecord, bool) {
	fields := strings.Fields(string(data))
	if len(fields) != 1 && len(fields) != 2 {
		return sessionRecord{}, false
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 1 {
		return sessionRecord{}, false
	}
	if len(fields) == 2 {
		start, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return sessionRecord{}, false
		}
		return sessionRecord{pid: pid, startTime: start, hasStart: true}, true
	}
	return sessionRecord{pid: pid}, true
}

func writeSessionAtomic(file string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".session-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, file); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// registerSession publishes the session's leader atomically and checks
// for a hangup tombstone written before or concurrently with startup.
// If hungUp is true, the session was already hung up and the caller
// must exit without starting the shell.
func registerSession(id string, pid int) (file string, hungUp bool, err error) {
	file, err = sessionFile(id)
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		return "", false, err
	}
	tomb := file + ".hungup"
	if _, err := os.Lstat(tomb); err == nil {
		os.Remove(tomb)
		return "", true, nil
	}
	content := strconv.Itoa(pid)
	if start, ok := processStartTime(pid); ok {
		content += " " + strconv.FormatUint(start, 10)
	}
	if err := writeSessionAtomic(file, []byte(content)); err != nil {
		return "", false, err
	}
	// Re-check the tombstone after the atomic rename so a concurrent
	// hangup cannot be missed.
	if _, err := os.Lstat(tomb); err == nil {
		os.Remove(file)
		os.Remove(tomb)
		return "", true, nil
	}
	return file, false, nil
}

// shellArgv is the command line of a session's shell: a login shell,
// which a leading hyphen in its name tells it to be. It is given no
// text to read and no program to start: what runs in a session, its
// user types there.
var shellArgv = []string{"-bash"}

// enterSessionDir changes the working directory to the live leader shell's
// current directory when from names an open recorded session. Missing,
// invalid, or PID-reused sessions leave the current directory unchanged.
func enterSessionDir(from string) bool {
	if from == "" {
		return false
	}
	file, err := sessionFile(from)
	if err != nil {
		return false
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	rec, ok := parseSessionRecord(data)
	if !ok || leaderReused(rec) {
		return false
	}
	return os.Chdir(filepath.Join(procDir, strconv.Itoa(rec.pid), "cwd")) == nil
}

// withoutEnv returns a copy of env with entries named by any of keys removed.
func withoutEnv(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		drop := false
		for _, key := range keys {
			if strings.HasPrefix(entry, key+"=") {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, entry)
		}
	}
	return out
}

// shell records this process as the session's and becomes its login
// shell, keeping its process ID. When from names an open session, the
// shell starts in that session's working directory (or stays in its
// initial directory if unavailable). With a TTY exec that process leads
// a session of its own, which is how hangup finds everything started
// from it.
func shell(id, from string) error {
	file, hungUp, err := registerSession(id, os.Getpid())
	if err != nil || hungUp {
		return err
	}
	env := os.Environ()
	if enterSessionDir(from) {
		env = withoutEnv(env, "PWD")
	}
	err = syscall.Exec("/bin/bash", shellArgv, env)
	os.Remove(file)
	return err
}

// hangup ends a Terminal Session: every process in the shell's session
// gets SIGHUP, as when a terminal closes, and SIGKILL if it stays. A
// tombstone file is written before checking the session file so a
// hangup arriving before shell publishes its PID prevents the shell
// from running.
func hangup(id string) error {
	file, err := sessionFile(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		return err
	}
	tomb := file + ".hungup"
	if err := writeSessionAtomic(tomb, nil); err != nil {
		return err
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		// shell has not written its session file yet; leave the
		// tombstone so shell exits immediately when it checks.
		return nil
	}
	if err != nil {
		return err
	}
	defer os.Remove(tomb)
	defer os.Remove(file)
	rec, ok := parseSessionRecord(data)
	if !ok {
		return fmt.Errorf("session %s has no process recorded", id)
	}
	if leaderReused(rec) {
		return nil
	}

	endSession(rec.pid)
	return nil
}

// leaderReused reports whether rec's PID now belongs to a different
// process than the shell that wrote the session file.
func leaderReused(rec sessionRecord) bool {
	if !rec.hasStart {
		return false
	}
	start, ok := processStartTime(rec.pid)
	return ok && start != rec.startTime
}

// endSession ends every process whose session a process leads: each
// gets SIGHUP, as when a terminal closes, and then repeated SIGKILL
// passes (bounded by sessionKillGrace) until none remain, so processes
// that fork while dying are ended too. A process that made a session of
// its own is no longer of this one, and is not found.
func endSession(leader int) {
	if !signalSession(leader, syscall.SIGHUP) {
		return
	}
	deadline := time.Now().Add(sessionGrace)
	for time.Now().Before(deadline) {
		if len(sessionMembers(leader)) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	killDeadline := time.Now().Add(sessionKillGrace)
	for {
		if !signalSession(leader, syscall.SIGKILL) {
			return
		}
		if !time.Now().Before(killDeadline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sessionGrace is how long a session's processes have to end after
// SIGHUP, and sessionKillGrace bounds repeated SIGKILL passes.
var (
	sessionGrace     = 2 * time.Second
	sessionKillGrace = 500 * time.Millisecond
)

func signalSession(leader int, sig syscall.Signal) bool {
	signalled := false
	for _, pid := range sessionMembers(leader) {
		if err := syscall.Kill(pid, sig); !errors.Is(err, syscall.ESRCH) {
			signalled = true
		}
	}
	return signalled
}

// sessionMembers lists the live (non-zombie) processes whose session is
// the leader's.
func sessionMembers(leader int) []int {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "stat"))
		if err != nil {
			continue
		}
		stat := string(raw)
		if st, ok := statState(stat); ok && (st == 'Z' || st == 'X') {
			continue
		}
		if session, ok := statSession(stat); ok && session == leader {
			pids = append(pids, pid)
		}
	}
	return pids
}

// statSession reads the session ID from a line of /proc/<pid>/stat.
func statSession(stat string) (int, bool) {
	return statField(stat, 3)
}

// statState reads the single-character state from /proc/<pid>/stat.
func statState(stat string) (byte, bool) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) == 0 || len(fields[0]) == 0 {
		return 0, false
	}
	return fields[0][0], true
}

// statStartTime reads the start time (field 22, index 19 after ')')
// from a line of /proc/<pid>/stat.
func statStartTime(stat string) (uint64, bool) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) <= 19 {
		return 0, false
	}
	n, err := strconv.ParseUint(fields[19], 10, 64)
	return n, err == nil
}

func processStartTime(pid int) (uint64, bool) {
	raw, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	return statStartTime(string(raw))
}

// statField reads a number from a line of /proc/<pid>/stat: "pid (comm)
// state ppid pgrp session ...", counted from the state, which is 0. The
// command may hold spaces and parentheses, so fields are counted from
// its last ")".
func statField(stat string, i int) (int, bool) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) <= i {
		return 0, false
	}
	n, err := strconv.Atoi(fields[i])
	return n, err == nil
}
