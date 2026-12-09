package dashboard

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
)

// sandboxView is what the dashboard shows and holds for one sandbox.
type sandboxView struct {
	d  *Dashboard
	id string

	// showSetup is whether the Setup shows in the page's place while the
	// sandbox starts or runs: after Check, and when the Header's Setup
	// asks for it. A sandbox that does not run shows nothing else.
	showSetup bool
	// showCalls is whether the MCP calls show in the Panes' place.
	showCalls bool
	// busy is true while a start, a stop or a destroy is under way.
	// starting and stopping distinguish which operation is in flight so
	// Stop can cancel an in-flight Start and Apply ignores stale live status
	// updates while a stop or destroy is stopping the sandbox. startSeq
	// invalidates an earlier Start completion once Stop, Destroy, or another
	// Start supersedes it.
	busy     bool
	starting bool
	stopping bool
	startSeq int

	// What the sandbox last reported.
	status      sandbox.Status
	gate        sandbox.GateTelemetry
	workstation sandbox.WorkstationStatus
	mcpCalls    []sandbox.MCPCall
	// running is the config the sandbox was started with, which says
	// what its page shows until it is started again.
	running sandbox.Config
	// seenExits are the exit addresses the sandbox's gate saw at each
	// Interface since the window opened, the latest first: what the Setup
	// offers among the addresses expected there.
	seenExits map[string][]string

	// The Setup's form.
	draft *draft
	errs  []sandbox.FieldError
	saved bool

	// The Sandbox Terminal: the Panes.
	// sessions are the sandbox's Terminal Sessions, in the order they
	// were opened. root is the page's one part while the sandbox runs: a
	// Pane, or what a Pane was divided into. panes are its Panes in the
	// order they stand, listed again whenever the parts change: one while
	// the sandbox runs, and up to sixteen. paneSeq numbers the Panes as
	// they are made, and partSeq the parts that are divided.
	sessions []*session
	root     *part
	panes    []*pane
	paneSeq  int
	partSeq  int
	// keyboard is the Pane the keyboard was in when the Panes were last
	// built, nil where it was in none.
	keyboard *pane
	// room is where the Panes stood in the window when they were last
	// built: the page under its Header and beside the sidebar.
	room ui.Rect
	// lived counts the times the sandbox's sessions were closed with
	// it: a shell that was being started meanwhile is not shown.
	lived int
	// treeRev increments when the Pane tree structure changes.
	treeRev *ui.Signal[uint64]
	// ended is whether a Terminal Session of the sandbox ended by itself
	// since the user last looked at the sandbox.
	ended bool
}

func newSandboxView(d *Dashboard, cfg sandbox.Config) *sandboxView {
	return &sandboxView{
		d:         d,
		id:        cfg.ID,
		status:    sandbox.Status{State: sandbox.StateStopped},
		running:   cfg,
		seenExits: map[string][]string{},
		draft:     newDraft(cfg, d.backend.Packs()),
		treeRev:   ui.NewSignal[uint64](0),
	}
}

func (v *sandboxView) bumpTree() {
	v.treeRev.Set(v.treeRev.Peek() + 1)
}

func (v *sandboxView) roomBounds() ui.Rect {
	if v.root == nil {
		return ui.Rect{}
	}
	var r ui.Rect
	if p := v.root.pane; p != nil {
		r = p.box.Bounds()
	} else {
		r = v.root.box.Bounds()
	}
	if r.W > 0 && r.H > 0 {
		v.room = r
	}
	return v.room
}

// live is whether the sandbox has containers, or is about to: it runs,
// or it is starting.
func (v *sandboxView) live() bool {
	return running(v.status.State) || v.status.State == sandbox.StateStarting
}

// panesShown is whether the page shows the sandbox's Panes: it runs,
// and neither its Setup nor its MCP calls stand in their place.
func (v *sandboxView) panesShown() bool {
	return running(v.status.State) && !v.showSetup && !v.showCalls
}

// needsUser is whether the sandbox needs its user: its gate is locked,
// a Terminal Session rang or sent a notification and has not been
// looked at since, an agent ended in a session that was Hidden, or a
// Terminal Session ended by itself while the sandbox was not shown.
func (v *sandboxView) needsUser() bool {
	if v.status.State == sandbox.StateGateLocked {
		return true
	}
	needs, _ := v.sessionAttention()
	return needs
}

func (v *sandboxView) sessionAttention() (bool, string) {
	switch rang, agentEnded := v.asks(); {
	case rang:
		return true, "Session needs attention"
	case agentEnded:
		return true, "Agent exited"
	case v.ended:
		return true, "Session exited"
	}
	return false, ""
}

// see takes note of what the user looks at while the sandbox's page is
// the one shown: that a session ended is news no longer, and neither is
// what the sessions in sight asked for. A session is in sight while the
// Panes are: not behind the Setup, and not behind the MCP calls.
// It reports whether any attention state changed.
func (v *sandboxView) see() bool {
	changed := v.ended
	v.ended = false
	if !v.panesShown() {
		return changed
	}
	for _, p := range v.panes {
		sess := p.session
		if sess == nil {
			continue
		}
		if sess.attention {
			sess.attention = false
			changed = true
		}
		// An agent that ended out of sight has been looked at now: its
		// session is a plain shell's from here on.
		if sess.agentEnded {
			sess.agent, sess.agentEnded = "", false
			changed = true
		}
	}
	return changed
}

// streamPack returns the sandbox's first enabled pack with a CDP Viewport
// Stream, if any.
func (v *sandboxView) streamPack() (pack.Manifest, bool) {
	for _, m := range v.streamPacks() {
		if m.ViewportStream.Type == pack.StreamCDP {
			return m, true
		}
	}
	return pack.Manifest{}, false
}

// closeLive ends what the sandbox's workstation was showing, as when it
// stops: its Terminal Sessions with their Panes, and the standalone
// Viewport window when it was running this sandbox's browser.
func (v *sandboxView) closeLive() {
	if v.d.viewport != nil && v.d.viewport.sandboxID == v.id && v.d.viewport.wasRunning {
		v.d.closeViewportWindow()
	}
	v.closeSessions()
	v.showCalls = false
	v.ended = false
}

// mcpCallsLabel is what the Header's control that lists the MCP calls is
// called.
const mcpCallsLabel = "MCP Calls"

func (v *sandboxView) view() {
	d := v.d
	t := ui.Current().Theme()
	ui.Column().Key("sandbox-" + v.id).Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		// The Header is the window's title bar here: it drags the window.
		// It holds the sandbox's name, the glyphs of its Agent Sessions and
		// what can be done with it, each a glyph: its state is its Card's
		// to show.
		ui.Row().Style(
			s.Height(headerHeight), s.NoShrink(true), s.Gap(t.Space(1)),
			s.Padding(0, t.Space(3), 0, t.Space(4)), s.Align(s.Center),
			s.Font(chromeFont), s.Background(panelTheme.Background),
		).DragWindow().Children(func() {
			ui.Text(func() string {
				d.rev.Get()
				if cfg := d.config(v.id); cfg != nil {
					return cfg.Name
				}
				return ""
			}).Style(s.FontSize(textTitle), s.FontWeight(s.Bold), s.MaxLines(1), s.Shrink(1))
			// The Agent Sessions' glyphs, in the order the sessions were
			// opened: the row scrolls where they do not fit.
			ui.Show(func() bool { d.rev.Get(); return running(v.status.State) },
				func() { v.glyphsView() },
				func() { ui.Spacer() },
			)
			// The MCP calls, in the Panes' place, once there is one to
			// list.
			ui.Show(func() bool {
				d.rev.Get()
				return running(v.status.State) && !v.showSetup && len(v.mcpCalls) > 0
			}, func() {
				toggle("mcp-calls", glyphCalls, mcpCallsLabel, func() bool {
					d.rev.Get()
					return v.showCalls
				}).OnClick(func() {
					v.showCalls = !v.showCalls
					d.touch()
				})
			})
			// The standalone Viewport control: one per running sandbox with a
			// browser pack, in the Header.
			ui.DynamicOn(func() string {
				d.rev.Get()
				if !running(v.status.State) {
					return ""
				}
				if m, ok := v.streamPack(); ok {
					return m.Name
				}
				return ""
			}, func(packName string) {
				if packName == "" {
					return
				}
				m, ok := v.streamPack()
				if !ok || m.Name != packName {
					return
				}
				dimmableToggle("show-"+m.Name, glyphViewport, showLabel(m),
					func() string { return showLabel(m) },
					func() string {
						d.rev.Get()
						return v.cannotShowBrowser(m)
					},
					func() bool {
						d.rev.Get()
						return d.viewportShowing(v.id)
					},
				).OnClick(func() { d.openViewport(v.id, "") })
			})
			ui.Show(func() bool { d.rev.Get(); return !v.live() },
				func() {
					glyphButtonIn("start", glyphStart, "Start", "Start", t.Accent).
						Disabled(func() bool { d.rev.Get(); return v.busy }).
						OnClick(func() { d.start(v.id) })
				},
				func() {
					glyphButton("stop", glyphStop, "Stop").
						Disabled(func() bool { d.rev.Get(); return v.busy && !v.starting }).
						OnClick(func() { d.stop(v.id) })
					// Setup shows the Setup in the page's place while the
					// sandbox starts or runs, and the page again.
					toggle("setup", glyphSetup, "Setup", func() bool {
						d.rev.Get()
						return v.showSetup
					}).OnClick(func() {
						v.showSetup = !v.showSetup
						d.touch()
					})
				},
			)
			glyphButton("clone", glyphCopy, "Clone").OnClick(func() { d.clone(v.id) })
			// A start under way would race the deletion of the Home.
			glyphButton("destroy", glyphTrash, "Destroy").
				Disabled(func() bool { d.rev.Get(); return v.busy }).
				OnClick(func() { d.askDestroy(v.id) })
		})
		ui.Show(func() bool {
			d.rev.Get()
			return v.status.State == sandbox.StateError && v.status.Error != ""
		}, func() {
			banner(func() string { d.rev.Get(); return v.status.Error })
		})
		d.runtimeBanner()

		ui.Show(func() bool { d.rev.Get(); return v.live() && !v.showSetup },
			func() { v.terminalView() },
			func() { v.setupView() },
		)
	})
}

// toggle is a control of the Header that shows something in the page's
// place, and the page again: its glyph is in the accent color, on a
// ground of its own, while what it shows is shown.
func toggle(key string, g glyph, label string, on func() bool) ui.Element {
	t := ui.Current().Theme()
	active := false
	b := ui.ButtonBase().Key(key).Style(
		s.Width(glyphButtonSize), s.Height(glyphButtonSize), s.NoShrink(true),
		s.Radius(t.Radius),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
		s.Pressed(s.Background(s.Palette.SurfacePressed)),
		s.Dynamic(func() s.Attr {
			if on() {
				return s.Background(t.SurfacePressed)
			}
			return s.Attr{}
		}),
	).Label(label).Tooltip(label)
	b.Draw(func(p *ui.Painter, r ui.Rect) {
		color := t.Text
		if active {
			color = t.Accent
		}
		g.paint(color, glyphCell)(p, r)
	})
	ui.Watch(on, func(now, _ bool) {
		active = now
		b.Repaint()
	})
	return b
}

// dimmableToggle is a Header control that highlights in the accent color
// while active (such as the open Viewport window) and explains in its
// tooltip when disabled.
func dimmableToggle(key string, g glyph, label string, tip, why func() string, on func() bool) ui.Element {
	t := ui.Current().Theme()
	active := false
	b := ui.ButtonBase().Key(key).Style(
		s.Width(glyphButtonSize), s.Height(glyphButtonSize), s.NoShrink(true),
		s.Radius(t.Radius),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
		s.Pressed(s.Background(s.Palette.SurfacePressed)),
		s.Disabled(s.Background(s.Transparent)),
		s.Dynamic(func() s.Attr {
			if on() {
				return s.Background(t.SurfacePressed)
			}
			return s.Attr{}
		}),
	).Label(label).Tooltip(func() string {
		if w := why(); w != "" {
			return w
		}
		return tip()
	}).Disabled(func() bool { return why() != "" })
	b.Draw(func(p *ui.Painter, r ui.Rect) {
		color := t.Text
		if active {
			color = t.Accent
		}
		g.paint(color, glyphCell)(p, r)
	})
	ui.Watch(on, func(now, _ bool) {
		active = now
		b.Repaint()
	})
	return b
}
