package dashboard

import (
	"context"
	"io"

	"zeolite/internal/sandbox"
	"zeolite/internal/viewport"
)

// Backend is everything the dashboard asks of the rest of the app. The
// main package implements it over Docker; tests implement it in memory.
//
// Its methods may be slow and are called off the main thread, except
// Interfaces, Validate, Runtime and ACPBridgeCommand, which must answer
// at once.
type Backend interface {
	// Interfaces lists the interfaces of this Mac a sandbox could leave
	// by now, for the form to offer among the Allowed Interfaces.
	Interfaces() []Interface
	// Validate returns what is wrong with a config.
	Validate(cfg sandbox.Config) []sandbox.FieldError
	// Save replaces the saved configs.
	Save(configs []sandbox.Config) error
	// Start starts a sandbox and returns once its workstation runs.
	// What happens to it afterwards comes in Updates.
	Start(cfg sandbox.Config) error
	// Stop stops a sandbox and reports any failure to remove its containers.
	Stop(sandboxID string) error
	// RemoveHome deletes a sandbox's Home, and everything in it, from
	// the VM. It refuses while the sandbox is starting or running, and
	// it is no error for there to be none. Where the VM does not
	// answer it is an error: the Home may be there.
	RemoveHome(sandboxID string) error
	// RemoveHostToolScratch deletes a sandbox's Host Tool Scratch from
	// this Mac's disk. It refuses while the sandbox's Host Tools run, and
	// it is no error for there to be none.
	RemoveHostToolScratch(sandboxID string) error
	// Applications lists the folders of this Mac's /Applications, by
	// name, for the form to offer as a sandbox's Allowed Applications.
	Applications() []string
	// SharedFolders lists the Shared Folders on this Mac's disk, by
	// name.
	SharedFolders() ([]string, error)
	// RemoveSharedFolder deletes a Shared Folder, and everything in it,
	// from this Mac's disk. It refuses while a running sandbox mounts
	// it, and it is no error for there to be none.
	RemoveSharedFolder(name string) error
	// ShowSharedFolder shows a Shared Folder in the Finder.
	ShowSharedFolder(name string) error
	// OpenTerminalSession starts a Terminal Session in a sandbox's
	// workstation: a login shell. When fromSessionID names an open session
	// of that sandbox, the shell starts in its working directory. What runs
	// in it from there, its user types: the app installs no agent, and
	// starts none in a session.
	OpenTerminalSession(sandboxID, fromSessionID string) (TerminalConn, error)
	// PasteImage writes an image from this Mac's clipboard into a running
	// sandbox's workstation under /tmp/zeolite/paste and returns its
	// workstation path and validated image format.
	PasteImage(sandboxID string, data []byte) (PastedImage, error)
	// PasteImageFile makes an image file of this Mac available in a running
	// sandbox's workstation for an explicit paste or drop: a file in the
	// sandbox's own mounted Shared Folder is mapped to /workspace/shared by
	// its path alone without reading it; a file in any other Shared Folder
	// is refused without reading it; and an image file elsewhere on this
	// Mac is read and written into /tmp/zeolite/paste.
	PasteImageFile(sandboxID, hostPath string) (PastedImage, error)
	// OpenBrowser opens a persistent connection to a sandbox's Web Test
	// Browser, delivering Browser Tab updates via CDP target discovery
	// and opening or closing Browser Tabs on that same connection.
	OpenBrowser(sandboxID string) (BrowserConn, error)
	// OpenViewport opens the Viewport Stream of a sandbox's Web Test
	// Browser, on the Browser Tab of an ID, or on the browser's first
	// where the ID is empty. It brings no Browser Tab to the front.
	OpenViewport(sandboxID, tab string) (ViewportStream, error)
	// ACPBridgeCommand is the command line by which an ACP client on
	// this Mac has an agent, named by its Agent Executable, started in a
	// sandbox by the sandbox's ACP Bridge: what the Setup copies.
	ACPBridgeCommand(sandboxID, agent string) string
	// Runtime says what, if anything, is wrong where sandboxes run, and
	// where the Shared Folders are.
	Runtime() Runtime
}

// Interface is one of this Mac's interfaces that a sandbox could leave
// by now, as the form offers it.
type Interface struct {
	// Name is what an Allowed Interface holds: en0.
	Name string
	// Title is what the system calls its port, Wi-Fi, or empty where it
	// has none, as a tunnel.
	Title string
}

// Runtime is the state of what sandboxes run on.
type Runtime struct {
	// ConfigProblem explains why the saved configs could not be loaded.
	ConfigProblem string
	// Problem is why sandboxes cannot be trusted to run there, or empty.
	Problem string
	// SharedFolderRoot is the folder of this Mac that holds the Shared
	// Folders, each in a folder of its name.
	SharedFolderRoot string
}

// PastedImage is an image placed in a sandbox's workstation for a
// Terminal Session's paste or drop: its path in the workstation, and,
// where the app read its bytes, its MIME type and bytes for programs
// that read clipboard offers directly.
type PastedImage struct {
	Path string
	MIME string
	Data []byte
}

// TerminalConn is the connection of a Terminal Session in a workstation:
// what its program prints is read from it, what is typed is written to
// it, and Resize follows the terminal that shows it.
type TerminalConn interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	// ID is the session's ID in its workstation, by which what the
	// workstation says of the session is known for this one's.
	ID() string
}

// BrowserConn is an open persistent connection to a sandbox's Web Test Browser.
type BrowserConn interface {
	NextTabs(ctx context.Context) ([]viewport.BrowserTab, error)
	NewTab(ctx context.Context, address string) (string, error)
	CloseTab(ctx context.Context, tabID string) error
	Close() error
}

// ViewportStream is an open Viewport Stream.
type ViewportStream interface {
	// Next returns the next frame, and says by being called that the
	// one before was shown.
	Next(ctx context.Context) (viewport.Frame, error)
	// Resize updates the page's layout viewport and screencast dimensions.
	Resize(width, height int) error
	Pointer(event viewport.PointerEvent, x, y float64, button, clicks int, mods viewport.Modifiers) error
	Scroll(x, y, dx, dy float64, mods viewport.Modifiers) error
	Text(text string) error
	// Compose shows text in the page as what an input method composes,
	// its caret after caret of its characters; an empty text ends it.
	Compose(text string, caret int) error
	PressKey(key viewport.Key, down bool, mods viewport.Modifiers) error
	// Edit has the page do a command of an Edit menu, and Selection is
	// the text selected in it: the page's word.
	Edit(command viewport.EditCommand) error
	Selection(ctx context.Context) (string, error)
	// Tab is the ID of the Browser Tab the stream shows. Behind is
	// whether that tab stands behind another in its window, where it
	// draws nothing and the stream gives no frame, BehindChanged signals
	// transitions of Behind, and Front brings it to the front of that
	// window.
	Tab() string
	Behind() bool
	BehindChanged() <-chan struct{}
	Front() error
	// Navigate sends the Browser Tab the stream shows to an address,
	// Back to the one before where it is in its own history, and
	// Forward to the one after: nowhere, where there is none.
	Navigate(address string) error
	Back(ctx context.Context) error
	Forward(ctx context.Context) error
	Close() error
}
