package main

import (
	"testing"

	"github.com/egoist/mygo"

	"zeolite/internal/dashboard"
	"zeolite/internal/palette"
)

// The window's own title bar is hidden: the dashboard draws its header
// under the window's controls, and the window is the palette's color
// before its first frame.
func TestWindowHidesItsTitleBar(t *testing.T) {
	opts := windowOptions(nil)
	if opts.TitleBarStyle != mygo.TitleBarHiddenInset {
		t.Errorf("the window's title bar style is %q", opts.TitleBarStyle)
	}
	if opts.TitleBarHeight != dashboard.HeaderHeight {
		t.Errorf("the window's title bar height is %d, want HeaderHeight (%d)", opts.TitleBarHeight, dashboard.HeaderHeight)
	}
	if opts.BackgroundColor != palette.Background {
		t.Errorf("the window's background is %q, want the palette's %q", opts.BackgroundColor, palette.Background)
	}
	if opts.MinWidth != dashboard.MinWindowWidth || opts.MinHeight != dashboard.MinWindowHeight || opts.MinWidth < 900 || opts.MinHeight < 600 {
		t.Errorf("the window may shrink to %d × %d, not to the %d × %d the dashboard says is its least, in which sixteen Panes have room", opts.MinWidth, opts.MinHeight, dashboard.MinWindowWidth, dashboard.MinWindowHeight)
	}
}

func TestViewportWindowOptions(t *testing.T) {
	opts := viewportWindowOptions("Research — Web Test Browser", nil)
	if opts.Title != "Research — Web Test Browser" {
		t.Errorf("title = %q, want %q", opts.Title, "Research — Web Test Browser")
	}
	if opts.Width != dashboard.DefaultViewportWidth || opts.Height != dashboard.DefaultViewportHeight {
		t.Errorf("size = %d × %d, want %d × %d", opts.Width, opts.Height, dashboard.DefaultViewportWidth, dashboard.DefaultViewportHeight)
	}
	if opts.MinWidth != dashboard.MinViewportWidth || opts.MinHeight != dashboard.MinViewportHeight {
		t.Errorf("min size = %d × %d, want %d × %d", opts.MinWidth, opts.MinHeight, dashboard.MinViewportWidth, dashboard.MinViewportHeight)
	}
	if opts.StateKey != "browser" {
		t.Errorf("state key = %q, want %q", opts.StateKey, "browser")
	}
	if opts.TitleBarStyle != mygo.TitleBarHiddenInset {
		t.Errorf("title bar style = %q, want hidden inset", opts.TitleBarStyle)
	}
	if opts.TitleBarHeight != dashboard.HeaderHeight {
		t.Errorf("title bar height = %d, want HeaderHeight (%d)", opts.TitleBarHeight, dashboard.HeaderHeight)
	}
	if opts.BackgroundColor != palette.Background {
		t.Errorf("background = %q, want %q", opts.BackgroundColor, palette.Background)
	}
}

// Closing the window puts every terminal out of sight: no menu item gives
// that a key. The menu bar has no File menu and no Close.
func TestNoMenuItemClosesTheWindow(t *testing.T) {
	var walk func(items []*mygo.MenuItem)
	walk = func(items []*mygo.MenuItem) {
		for _, item := range items {
			switch item.Role {
			case mygo.RoleFileMenu, mygo.RoleClose:
				t.Errorf("the menu bar has an item of role %q", item.Role)
			}
			walk(item.Submenu)
		}
	}
	items := menu()
	walk(items)
	if len(items) != 3 || items[0].Role != mygo.RoleAppMenu || items[1].Role != mygo.RoleEditMenu || items[2].Role != mygo.RoleWindowMenu {
		t.Errorf("the menu bar is not the app's menu, Edit and Window")
	}
}

// Closing the window does not quit the app: the close is refused and the
// window hidden, so that the sandboxes run on. A quit's close goes
// through.
func TestClosingTheWindowHidesIt(t *testing.T) {
	hidden := 0
	hide := func() { hidden++ }

	e := &mygo.CloseEvent{Quitting: false}
	closeWindow(e, hide)
	if !e.DefaultPrevented() || hidden != 1 {
		t.Errorf("a close of the window: refused %v, hidden %d times; want it refused and the window hidden once", e.DefaultPrevented(), hidden)
	}

	e = &mygo.CloseEvent{Quitting: true}
	closeWindow(e, hide)
	if e.DefaultPrevented() || hidden != 1 {
		t.Errorf("a quit's close of the window: refused %v, hidden %d times; want it let through and nothing hidden", e.DefaultPrevented(), hidden-1)
	}
}
