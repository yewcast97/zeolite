//go:build darwin

// Package agentfiles deletes what agents wrote on this Mac's disk: a
// Shared Folder, a sandbox's Host Tool Scratch.
//
// Such a tree is the agents', links and all, and so is how it was left.
// Nothing here reads a file of it or follows a link in it: the package
// lists folders, changes what forbids deleting them, and deletes by
// names. A test holds it.
package agentfiles

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// maxOpenDirs is how many ancestor directory descriptors a walk keeps
	// open besides the root folder's own. When a tree goes deeper, the
	// shallowest cached descriptors are closed and reopened strictly
	// downward on ascent, never with "..".
	maxOpenDirs = 64
	// readdirBatch is how many names are read from a directory at a time.
	// On APFS, unlinking while reading from the same descriptor can skip
	// entries, so the listing descriptor is closed and reopened after any
	// entry is deleted.
	readdirBatch = 256
)

// errOtherVolume marks an entry whose device number differs from the
// folder's own: a mounted volume that the walk leaves untouched.
var errOtherVolume = errors.New("entry is on another volume")

// Remove deletes the tree of a name in a folder of the app's, and
// everything in the tree. It is no error for there to be no such tree,
// or no such folder. Whether the tree may be deleted is for the caller
// to know: this deletes.
//
// Every step names an entry by its parent folder's descriptor and its
// own name, never following a link and never stepping upward with "..".
// Only entries on the folder's own volume are loosened or deleted: what
// is mounted in the tree is another disk and is left as it is.
//
// An agent may have left the tree so that it cannot be deleted as it
// is, by a build's habit or to stay: a folder that is read-only, a
// file, folder or link under a flag that forbids changing it, or an
// access control list that forbids deleting it. Those are loosened
// inside the tree; the folder that holds the tree is left as it is.
func Remove(folder, name string) error {
	if !entryName(name) {
		return fmt.Errorf("%q is not the name of a tree in %s", name, folder)
	}
	root, err := os.OpenRoot(folder)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.OpenFile(".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return err
	}
	return removeTree(int(dir.Fd()), name, st.Dev)
}

// entryName is whether a name is one entry's in a folder: not empty,
// not the folder itself or the one above it, and with no separator.
func entryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsRune(name, '/')
}

// forbidsDeleting are the flags a file's owner sets that keep it, and
// what a folder holds, from being changed or deleted: chflags uchg and
// uappnd.
const forbidsDeleting = unix.UF_IMMUTABLE | unix.UF_APPEND

// Darwin's extended security constants (sys/kauth.h): an attribute
// carrying kauthFilesecNoACL clears any ACL on an entry without
// changing its owner or group.
const (
	kauthFilesecMagic = 0x012cc16d
	kauthFilesecNoACL = ^uint32(0)
)

type attrReference struct {
	offset int32
	length uint32
}

type kauthFilesec struct {
	magic      uint32
	owner      [16]byte
	group      [16]byte
	entryCount uint32
	flags      uint32
}

type emptyACL struct {
	ref  attrReference
	fsec kauthFilesec
}

// dirFrame is one level of a downward-only walk. Frame 0 is the root
// folder owned by the caller and is never evicted or loosened.
type dirFrame struct {
	name     string
	fd       int
	loosened bool
	failed   map[string]bool
	listed   bool
	subdirs  []string
}

// dirStack tracks ancestor directory descriptors with a bounded number
// open at once.
type dirStack struct {
	volume    int32
	maxOpen   int
	openCount int
	frames    []dirFrame
}

func newDirStack(rootFd int, volume int32) *dirStack {
	return &dirStack{
		volume:  volume,
		maxOpen: maxOpenDirs,
		frames:  []dirFrame{{fd: rootFd}},
	}
}

func (s *dirStack) closeAll() {
	for i := 1; i < len(s.frames); i++ {
		if s.frames[i].fd >= 0 {
			unix.Close(s.frames[i].fd)
			s.frames[i].fd = -1
		}
	}
	s.openCount = 0
}

func (s *dirStack) push(name string) {
	s.frames = append(s.frames, dirFrame{name: name, fd: -1})
}

func (s *dirStack) pop() dirFrame {
	top := len(s.frames) - 1
	frame := s.frames[top]
	if top > 0 && frame.fd >= 0 {
		unix.Close(frame.fd)
		s.openCount--
		frame.fd = -1
	}
	s.frames = s.frames[:top]
	return frame
}

// evictOne closes the shallowest cached non-root descriptor other than
// keepA and keepB.
func (s *dirStack) evictOne(keepA, keepB int) bool {
	for i := 1; i < len(s.frames); i++ {
		if i == keepA || i == keepB || s.frames[i].fd < 0 {
			continue
		}
		unix.Close(s.frames[i].fd)
		s.frames[i].fd = -1
		s.openCount--
		return true
	}
	return false
}

// openDir opens one child directory without following links, verifying
// it stays on the walk's volume. extra reserves room for a descriptor
// not stored in frames (such as a listing handle).
func (s *dirStack) openDir(parentFd int, name string, keepA, keepB, extra int) (int, error) {
	if !entryName(name) {
		return -1, unix.EINVAL
	}
	for {
		for s.openCount+extra >= s.maxOpen {
			if !s.evictOne(keepA, keepB) {
				break
			}
		}
		fd, err := unix.Openat(parentFd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			var st unix.Stat_t
			if statErr := unix.Fstat(fd, &st); statErr != nil {
				unix.Close(fd)
				return -1, statErr
			}
			if st.Dev != s.volume {
				unix.Close(fd)
				return -1, fmt.Errorf("%s: %w", name, errOtherVolume)
			}
			return fd, nil
		}
		if errors.Is(err, unix.EMFILE) && s.evictOne(keepA, keepB) {
			if s.maxOpen > s.openCount+extra {
				s.maxOpen = max(2, s.openCount+extra)
			}
			continue
		}
		return -1, err
	}
}

// ensureOpen makes sure frames[target].fd is open by stepping strictly
// downward from the nearest open ancestor, keeping frames[protect].fd
// open when protect >= 0.
func (s *dirStack) ensureOpen(target, protect int) (int, error) {
	if s.frames[target].fd >= 0 {
		return s.frames[target].fd, nil
	}
	anc := target - 1
	for anc > 0 && s.frames[anc].fd < 0 {
		anc--
	}
	for i := anc + 1; i <= target; i++ {
		parentFd := s.frames[i-1].fd
		fd, err := s.openDir(parentFd, s.frames[i].name, i-1, protect, 0)
		if err != nil && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) && !s.frames[i].loosened {
			loosenOne(parentFd, s.frames[i].name, s.volume)
			s.frames[i].loosened = true
			fd, err = s.openDir(parentFd, s.frames[i].name, i-1, protect, 0)
		}
		if err != nil {
			return -1, err
		}
		s.frames[i].fd = fd
		s.openCount++
		for s.openCount > s.maxOpen {
			if !s.evictOne(i, protect) {
				break
			}
		}
	}
	return s.frames[target].fd, nil
}

// openListDir opens a fresh descriptor at directory offset zero for
// frames[top] so APFS never skips entries across unlink batches.
func (s *dirStack) openListDir(top int) (*os.File, error) {
	parentFd, err := s.ensureOpen(top-1, top)
	if err != nil {
		return nil, err
	}
	fd, err := s.openDir(parentFd, s.frames[top].name, top-1, top, 1)
	if err != nil && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) && !s.frames[top].loosened {
		loosenOne(parentFd, s.frames[top].name, s.volume)
		s.frames[top].loosened = true
		fd, err = s.openDir(parentFd, s.frames[top].name, top-1, top, 1)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), s.frames[top].name), nil
}

// loosenFrame loosens frames[idx] via its parent descriptor, never
// touching frame 0 (the caller's folder).
func (s *dirStack) loosenFrame(idx int) {
	if idx < 1 || s.frames[idx].loosened {
		return
	}
	if parentFd, err := s.ensureOpen(idx-1, idx); err == nil {
		loosenOne(parentFd, s.frames[idx].name, s.volume)
		s.frames[idx].loosened = true
	}
}

func (f *dirFrame) markFailed(name string) {
	if f.failed == nil {
		f.failed = map[string]bool{}
	}
	f.failed[name] = true
}

// removeTree deletes name inside rootFd while staying on volume and
// keeping open descriptors bounded.
func removeTree(rootFd int, name string, volume int32) error {
	if !entryName(name) {
		return fmt.Errorf("%q is not one entry's name", name)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(rootFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Dev != volume {
		return fmt.Errorf("%s: %w", name, errOtherVolume)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		err := unix.Unlinkat(rootFd, name, 0)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		loosenStat(rootFd, name, st)
		err = unix.Unlinkat(rootFd, name, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}

	stack := newDirStack(rootFd, volume)
	defer stack.closeAll()
	stack.push(name)

	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	var listDir *os.File
	closeList := func() {
		if listDir != nil {
			listDir.Close()
			listDir = nil
		}
	}
	defer closeList()

	for len(stack.frames) > 1 {
		top := len(stack.frames) - 1
		if listDir == nil {
			var err error
			listDir, err = stack.openListDir(top)
			if err != nil {
				frame := stack.pop()
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				if errors.Is(err, errOtherVolume) {
					record(err)
					if len(stack.frames) > 1 {
						stack.frames[len(stack.frames)-1].markFailed(frame.name)
					}
					continue
				}
				// Even if the directory could not be opened, try removing it
				// in case it is empty and its parent allows unlinking.
				if parentFd, perr := stack.ensureOpen(len(stack.frames)-1, -1); perr == nil {
					if uerr := unix.Unlinkat(parentFd, frame.name, unix.AT_REMOVEDIR); uerr == nil || errors.Is(uerr, unix.ENOENT) {
						continue
					}
				}
				record(err)
				if len(stack.frames) > 1 {
					stack.frames[len(stack.frames)-1].markFailed(frame.name)
				}
				continue
			}
		}

		names, readErr := listDir.Readdirnames(readdirBatch)
		unlinked, descended := false, false
		for _, child := range names {
			if !entryName(child) || stack.frames[top].failed[child] {
				continue
			}
			curFd, err := stack.ensureOpen(top, -1)
			if err != nil {
				if !errors.Is(err, unix.ENOENT) {
					record(err)
				}
				closeList()
				readErr = io.EOF
				break
			}
			var entry unix.Stat_t
			if err := unix.Fstatat(curFd, child, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					unlinked = true
					continue
				}
				record(err)
				stack.frames[top].markFailed(child)
				continue
			}
			if entry.Dev != volume {
				record(fmt.Errorf("%s: %w", child, errOtherVolume))
				stack.frames[top].markFailed(child)
				continue
			}
			if entry.Mode&unix.S_IFMT == unix.S_IFDIR {
				closeList()
				stack.push(child)
				descended = true
				break
			}
			err = unix.Unlinkat(curFd, child, 0)
			if err != nil && !errors.Is(err, unix.ENOENT) {
				stack.loosenFrame(top)
				if curFd, err = stack.ensureOpen(top, -1); err == nil {
					loosenStat(curFd, child, entry)
					err = unix.Unlinkat(curFd, child, 0)
				}
			}
			if err == nil || errors.Is(err, unix.ENOENT) {
				unlinked = true
				continue
			}
			record(err)
			stack.frames[top].markFailed(child)
		}
		if descended {
			continue
		}
		if unlinked {
			closeList()
			continue
		}
		if readErr == nil {
			continue
		}
		closeList()
		if !errors.Is(readErr, io.EOF) {
			record(readErr)
		}

		frame := stack.pop()
		parentIdx := len(stack.frames) - 1
		parentFd, err := stack.ensureOpen(parentIdx, -1)
		if err != nil {
			if !errors.Is(err, unix.ENOENT) {
				record(err)
			}
			continue
		}
		err = unix.Unlinkat(parentFd, frame.name, unix.AT_REMOVEDIR)
		if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTEMPTY) {
			if parentIdx >= 1 {
				stack.loosenFrame(parentIdx)
				parentFd, err = stack.ensureOpen(parentIdx, -1)
			} else {
				err = nil
			}
			if err == nil {
				if !frame.loosened {
					loosenOne(parentFd, frame.name, volume)
				}
				err = unix.Unlinkat(parentFd, frame.name, unix.AT_REMOVEDIR)
			}
		}
		if err != nil && !errors.Is(err, unix.ENOENT) {
			record(err)
			if parentIdx >= 1 {
				stack.frames[parentIdx].markFailed(frame.name)
			}
		}
	}
	return firstErr
}

// loosen takes from the entry of a name in a folder, and from all under
// it, what keeps a tree from being deleted: the flags that forbid it,
// any access control list, and a folder's mode. What cannot be loosened
// is left: deleting the tree then says why it could not.
//
// Every step names an entry by its folder's descriptor and its own name,
// and takes the entry itself where it is a link: nothing outside the
// tree is listed or changed, whatever a link in it leads to. And the
// walk stays on one volume, the one its first folder is on: an entry on
// another is where a disk is mounted, and is left as it is with all
// under it.
func loosen(folder int, name string, volume int32) {
	// A name with a separator in it is a path, and one that begins with
	// a separator is taken from the root of this Mac whatever folder it
	// is given with: neither is ever an entry's name.
	if !entryName(name) {
		return
	}
	var entry unix.Stat_t
	if unix.Fstatat(folder, name, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil || entry.Dev != volume {
		return
	}
	loosenStat(folder, name, entry)
	if entry.Mode&unix.S_IFMT != unix.S_IFDIR {
		return
	}

	stack := newDirStack(folder, volume)
	defer stack.closeAll()
	stack.push(name)
	stack.frames[1].loosened = true

	for len(stack.frames) > 1 {
		top := len(stack.frames) - 1
		if !stack.frames[top].listed {
			stack.frames[top].listed = true
			listDir, err := stack.openListDir(top)
			if err != nil {
				stack.pop()
				continue
			}
			for {
				names, readErr := listDir.Readdirnames(readdirBatch)
				if len(names) > 0 {
					curFd, err := stack.ensureOpen(top, -1)
					if err != nil {
						break
					}
					for _, child := range names {
						if !entryName(child) {
							continue
						}
						var childStat unix.Stat_t
						if unix.Fstatat(curFd, child, &childStat, unix.AT_SYMLINK_NOFOLLOW) != nil || childStat.Dev != volume {
							continue
						}
						loosenStat(curFd, child, childStat)
						if childStat.Mode&unix.S_IFMT == unix.S_IFDIR {
							stack.frames[top].subdirs = append(stack.frames[top].subdirs, child)
						}
					}
				}
				if readErr != nil {
					break
				}
			}
			listDir.Close()
		}
		subdirs := stack.frames[top].subdirs
		if len(subdirs) == 0 {
			stack.pop()
			continue
		}
		last := len(subdirs) - 1
		sub := subdirs[last]
		stack.frames[top].subdirs = subdirs[:last]
		stack.push(sub)
		stack.frames[len(stack.frames)-1].loosened = true
	}
}

// loosenOne loosens one entry in folder when it stays on volume.
func loosenOne(folder int, name string, volume int32) {
	if !entryName(name) {
		return
	}
	var entry unix.Stat_t
	if unix.Fstatat(folder, name, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil || entry.Dev != volume {
		return
	}
	loosenStat(folder, name, entry)
}

// loosenStat clears flags that forbid deleting an entry, strips any
// access control list, and makes a directory readable and writable by
// its owner.
func loosenStat(folder int, name string, entry unix.Stat_t) {
	if entry.Flags&forbidsDeleting != 0 {
		setFlags(folder, name, entry.Flags&^forbidsDeleting)
	}
	clearACL(folder, name)
	if entry.Mode&unix.S_IFMT == unix.S_IFDIR {
		unix.Fchmodat(folder, name, 0o700, unix.AT_SYMLINK_NOFOLLOW)
	}
}

// setAttr sets one common attribute on the entry of a name in a folder,
// without following a link.
func setAttr(folder int, name string, attr uint32, buf unsafe.Pointer, size uintptr) error {
	path, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	attributes := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: attr}
	//lint:ignore SA1019 golang.org/x/sys/unix has no setattrlistat wrapper taking a directory descriptor, entry name, and FSOPT_NOFOLLOW.
	_, _, errno := unix.Syscall6(unix.SYS_SETATTRLISTAT, uintptr(folder), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&attributes)),
		uintptr(buf), size, unix.FSOPT_NOFOLLOW)
	if errno != 0 {
		return errno
	}
	return nil
}

// setFlags sets the flags of the entry of a name in a folder: of the
// entry itself where it is a link. A file's flags are otherwise set by
// its path, which follows links on the way, or by its descriptor, which
// a file that may not be read and may not be changed does not give.
func setFlags(folder int, name string, flags uint32) error {
	return setAttr(folder, name, unix.ATTR_CMN_FLAGS, unsafe.Pointer(&flags), unsafe.Sizeof(flags))
}

// clearACL strips any extended security ACL from the entry of a name in
// a folder, without following a link.
func clearACL(folder int, name string) error {
	buf := emptyACL{
		ref: attrReference{
			offset: int32(unsafe.Sizeof(attrReference{})),
			length: uint32(unsafe.Sizeof(kauthFilesec{})),
		},
		fsec: kauthFilesec{
			magic:      kauthFilesecMagic,
			entryCount: kauthFilesecNoACL,
		},
	}
	return setAttr(folder, name, unix.ATTR_CMN_EXTENDED_SECURITY, unsafe.Pointer(&buf), unsafe.Sizeof(buf))
}
