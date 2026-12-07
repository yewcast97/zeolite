package dashboard

import (
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/egoist/mygo/plugins/terminal"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
)

// session is one Terminal Session held by the dashboard: a login shell
// in a sandbox's workstation, and whatever its user started in it. It
// ends when its Pane closes while it is a plain shell's, when its shell
// exits, or with its sandbox.
type session struct {
	// sv is the sandbox the session is of.
	sv *sandboxView
	// id is the session's ID in its workstation.
	id   string
	term *terminal.Terminal
	// agent is the Agent Executable of the agent that runs in the
	// session, as its workstation last said, empty for a plain shell's.
	// An Agent Session is a session that has one: it has a glyph in the
	// Header, and can be Hidden.
	agent string
	// agentEnded is whether the session's agent ended while the session
	// was Hidden: the session keeps its glyph, with the Attention mark,
	// until it is looked at, since what the agent last said is on its
	// screen. over is whether its shell ended there too: its terminal is
	// kept, for that screen, until then.
	agentEnded bool
	over       bool
	// attention is whether the session's agent raised its hand, or the
	// session rang or sent a notification, since the user last looked at
	// it. The workstation says the first, by the sandbox's Link; the
	// terminal says the others, and the app reads nothing else of what
	// a session prints: not the notification's words either.
	attention bool
}

// asks is whether the session wears the Attention mark: its agent raised
// its hand, it rang or sent a notification, or its agent ended, and it
// has not been looked at since.
func (s *session) asks() bool { return s.attention || s.agentEnded }

// pane is one Pane of a running sandbox's page: a place that shows one
// Terminal Session, or a Viewport in its place, and never both.
type pane struct {
	// key tells the Pane from the others of its sandbox for as long as
	// it is there, wherever it stands among them.
	key int
	// session is the Terminal Session the Pane shows, nil while its shell
	// is being started, after its shell ended, and while it shows a
	// Viewport: viewport, which is nil while it shows none.
	session  *session
	viewport *viewportView
	// opening is whether a shell is being started for the Pane, and note
	// what the Pane says while it shows no session: that its shell
	// ended, or why none was started.
	opening bool
	note    string
	failed  bool
	// focus is the terminal's view, by which a session that just came
	// into the Pane is given the keyboard, and box the Pane as the window
	// lays it out, which says whether the keyboard is in it. wantFocus
	// holds a pending focus request until the terminal or viewport mounts.
	focus     ui.Element
	box       ui.Element
	wantFocus bool
	// size is where the Pane stood in the window when it was last laid out,
	// strip and all: empty before its first frame.
	size ui.Rect
	// copied counts the links clicked in the Pane that went to this Mac's
	// clipboard and that its strip still says so of, zero once it says
	// nothing.
	copied int
}

func (p *pane) bounds() ui.Rect {
	if r := p.box.Bounds(); r.W > 0 && r.H > 0 {
		p.size = r
	}
	return p.size
}

func (v *sandboxView) recordKeyboard() {
	v.keyboard = nil
	for _, p := range v.panes {
		if p.box.FocusWithin() {
			v.keyboard = p
		}
	}
}

// What a Pane says while it shows no session.
const (
	paneOpening = "Starting shell…"
	paneEnded   = "Shell exited."
)

// What the controls of a Pane's strip are called: the two that add a
// Pane, by halving the one they stand on, and the two that are not
// always there.
const (
	addPaneBesideLabel = "Add Pane Beside"
	addPaneBelowLabel  = "Add Pane Below"
	hideLabel          = "Hide"
	closePaneLabel     = "Close Pane"
)

// newSessionLabel is what the control that starts a login shell in a
// Pane whose shell ended is called.
const newSessionLabel = "New Session"

// openFirstPane gives a sandbox whose workstation just started its
// first Pane, with a login shell in it.
func (v *sandboxView) openFirstPane() {
	if v.root != nil || !running(v.status.State) {
		return
	}
	p := v.newPane()
	v.root = &part{pane: p}
	v.arrange()
	v.openShell(p)
}

// addPane halves a Pane and gives the other half, right of it or,
// stacked, under it, to a new Pane with a login shell in it, where the
// Pane can be divided so.
func (v *sandboxView) addPane(p *pane, stacked bool) {
	if added := v.divide(p, stacked); added != nil {
		v.openShell(added)
	}
}

// openShell starts a login shell in the sandbox's workstation, off the
// main thread, and shows it in a Pane: the backend starts the shell and
// connects it. What runs in it from there, its user types.
func (v *sandboxView) openShell(p *pane) {
	if p.opening || p.session != nil || p.viewport != nil {
		return
	}
	d, id := v.d, v.id
	lived := v.lived
	p.opening, p.note, p.failed = true, "", false
	v.d.touch()
	go func() {
		conn, err := d.backend.OpenTerminalSession(id)
		d.update(func() {
			p.opening = false
			if err != nil {
				p.note, p.failed = err.Error(), true
				return
			}
			// The sandbox stopped meanwhile, the Pane was closed, or a
			// session or a Viewport was shown in it: the shell that was
			// started for it is hung up.
			if v.lived != lived || !slices.Contains(v.panes, p) || p.session != nil || p.viewport != nil {
				conn.Close()
				return
			}
			opts := terminal.Options{
				Conn:       conn,
				Theme:      terminalTheme,
				ImageLimit: 32 << 20,
			}
			// Without the symbols' font a session still shows: the symbols
			// no font has are boxes then.
			if err := registerSymbolFont(); err == nil {
				opts.Font = terminalFont
			}
			// An agent that takes the whole screen paints it in a color of
			// its own: the room around the grid takes that color, so that
			// no frame of the window's stands around the agent's screen.
			opts.PaddingColor = terminal.PaddingExtend
			// The terminal says when its program rings or sends a
			// notification, on a goroutine of its own. What a notification
			// says is the program's words, and is not taken.
			s := &session{sv: v, id: conn.ID()}
			var attentionPending atomic.Bool
			asks := func() {
				if !attentionPending.CompareAndSwap(false, true) {
					return
				}
				d.update(func() {
					attentionPending.Store(false)
					if s.term != nil {
						s.attention = true
					}
				})
			}
			opts.OnBell = asks
			opts.OnNotify = func(_, _ string) { asks() }
			// A link its user Command-clicks opens in the sandbox's own
			// browser, where a Pane shows it or can, and nowhere on this
			// Mac.
			opts.OpenLink = s.openLink
			term, err := d.newTerminal(opts)
			if err != nil {
				conn.Close()
				p.note, p.failed = err.Error(), true
				return
			}
			s.term = term
			v.sessions = append(v.sessions, s)
			p.session = s
			// A session that just opened is where typing goes. The
			// request waits until the terminal's view is mounted.
			p.wantFocus = true
			// When its shell exits, the session is over: one that was
			// closed is gone by then.
			go func() {
				<-term.Done()
				d.update(func() { v.sessionEnded(s) })
			}()
		})
	}()
}

// sessionEnded takes note that a session's shell ended by itself. One
// that is Hidden stays, with its last screen and the Attention mark on
// its glyph, until it is looked at. One in a Pane goes: its Pane says
// so and offers another, and the sandbox asks for its user until it is
// looked at.
func (v *sandboxView) sessionEnded(s *session) {
	if !slices.Contains(v.sessions, s) {
		return // closed before, with its Pane or with its sandbox
	}
	if v.paneOf(s) == nil {
		s.over, s.agentEnded = true, true
		return
	}
	for _, p := range v.panes {
		if p.session == s {
			p.session, p.note = nil, paneEnded
		}
	}
	v.drop(s)
	v.ended = true
}

// paneOf is the Pane that shows a session, nil for one that is Hidden.
func (v *sandboxView) paneOf(s *session) *pane {
	for _, p := range v.panes {
		if p.session == s {
			return p
		}
	}
	return nil
}

// sessionFacts takes what the workstation says of its Terminal
// Sessions: which agent runs in each. A session whose agent ended while
// it was Hidden keeps its glyph until it is looked at.
func (v *sandboxView) sessionFacts(states []sandbox.SessionState) {
	said := map[string]string{}
	for _, state := range states {
		agent := state.Agent
		if agent != "" {
			if _, known := sandbox.KnownAgent(agent); !known {
				agent = ""
			}
		}
		said[state.ID] = agent
	}
	for _, s := range v.sessions {
		agent, reported := said[s.id]
		switch {
		case s.over || !reported:
			// Its shell ended, or the workstation has not seen it yet.
		case agent != "":
			s.agent, s.agentEnded = agent, false
		case s.agent != "" && v.paneOf(s) == nil:
			s.agentEnded = true
		default:
			s.agent, s.agentEnded = "", false
		}
	}
}

// raised takes note that the agent of a session raised its hand: the
// session asks for its user until it is looked at, as one that rang
// does. A hand of a session the dashboard does not hold is nobody's.
func (v *sandboxView) raised(sessionID string) {
	for _, s := range v.sessions {
		if s.id == sessionID {
			s.attention = true
		}
	}
}

// lose takes note that a session has no Pane any more: an Agent Session
// is Hidden, and goes on; a plain shell's ends, since nothing in the
// Header stands for it.
func (v *sandboxView) lose(s *session) {
	if s != nil && s.agent == "" {
		v.drop(s)
	}
}

// hide takes an Agent Session out of its Pane, which gets a login shell
// of its own: the session goes on, Hidden.
func (v *sandboxView) hide(p *pane) {
	if p.session == nil || p.session.agent == "" || p.session.over || !slices.Contains(v.panes, p) {
		return
	}
	p.session = nil
	v.openShell(p)
}

// show shows a session in a Pane. One that another Pane shows changes
// places with what this one shows, a session or a Viewport. One that is
// Hidden takes the Pane, and what was there loses it: a Viewport is
// closed, and its Browser Tab stays in the browser.
func (v *sandboxView) show(s *session, target *pane) {
	if !slices.Contains(v.sessions, s) || !slices.Contains(v.panes, target) || target.session == s {
		return
	}
	if from := v.paneOf(s); from != nil {
		from.session, target.session = target.session, s
		from.viewport, target.viewport = target.viewport, nil
	} else {
		was := target.session
		target.session = s
		target.leaveViewport()
		v.lose(was)
	}
	target.note, target.failed = "", false
	v.d.touch()
	// The session that came is where typing goes.
	v.giveKeyboard(target)
}

// giveKeyboard has a Pane's terminal take the keyboard, or the frames of
// its Viewport, once the Panes are built as they now stand: a session
// that just came into a Pane has its terminal's view there only once
// mounted.
func (v *sandboxView) giveKeyboard(p *pane) {
	p.wantFocus = true
	v.d.update(func() {
		if !p.wantFocus || !slices.Contains(v.panes, p) {
			return
		}
		switch {
		case p.viewport != nil && p.viewport.frames.Valid():
			p.wantFocus = false
			p.viewport.frames.Focus()
		case p.viewport == nil && p.focus.Valid():
			p.wantFocus = false
			p.focus.Focus()
		}
	})
}

// choose is a click on an Agent Session's glyph: one that is shown gets
// the keyboard, and one that is Hidden a Pane of its own, where there is
// room for another: beside the last Pane that can be divided so, or
// below it where beside is not allowed.
func (v *sandboxView) choose(s *session) {
	if !slices.Contains(v.sessions, s) {
		return
	}
	if p := v.paneOf(s); p != nil {
		v.giveKeyboard(p)
		return
	}
	for _, from := range slices.Backward(v.panes) {
		for _, stacked := range []bool{false, true} {
			if added := v.divide(from, stacked); added != nil {
				added.session = s
				v.giveKeyboard(added)
				return
			}
		}
	}
}

// newSession starts a login shell in a Pane that shows none, or whose
// session's shell ended, or that shows a Viewport, which is closed: its
// Browser Tab stays in the browser.
func (v *sandboxView) newSession(p *pane) {
	p.leaveViewport()
	if s := p.session; s != nil {
		if !s.over {
			return
		}
		p.session = nil
		v.drop(s)
	}
	v.openShell(p)
}

// drop ends a session and forgets it, where it is held.
func (v *sandboxView) drop(s *session) {
	at := slices.Index(v.sessions, s)
	if at < 0 {
		return
	}
	v.sessions = slices.Delete(v.sessions, at, at+1)
	s.term.Close()
}

// closePane takes a Pane away, where it is not the last: its session
// loses it, a Viewport it shows is closed, with its Browser Tab left in
// the browser, and the part it shared its room with takes all of it.
func (v *sandboxView) closePane(p *pane) {
	if v.remove(p) {
		v.lose(p.session)
		p.leaveViewport()
		v.d.touch()
	}
}

// closeSessions ends every session of the sandbox and takes its Panes
// away, as when its workstation stops.
func (v *sandboxView) closeSessions() {
	for _, s := range v.sessions {
		s.term.Close()
	}
	v.sessions, v.panes, v.root, v.keyboard = nil, nil, nil, nil
	v.lived++
	v.bumpTree()
}

// asks is whether a session of the sandbox rang or sent a notification
// and has not been looked at since, and agentEnded whether an agent
// ended out of sight.
func (v *sandboxView) asks() (rang, agentEnded bool) {
	for _, s := range v.sessions {
		rang = rang || s.attention
		agentEnded = agentEnded || s.agentEnded
	}
	return rang, agentEnded
}

// agentSessions are the sandbox's Agent Sessions, shown and Hidden, in
// the order they were opened.
func (v *sandboxView) agentSessions() []*session {
	var out []*session
	for _, s := range v.sessions {
		if _, known := sandbox.KnownAgent(s.agent); known {
			out = append(out, s)
		}
	}
	return out
}

// panesView is the Panes of a running sandbox: one fills the page, and
// each one that was divided shares its room with the Pane it was divided
// for, either side of a divider of their own.
func (v *sandboxView) panesView() {
	ui.DynamicOn(v.treeRev.Get, func(_ uint64) {
		if v.root == nil {
			v.note(paneOpening)
			return
		}
		v.partView(v.root)
	})
}

// paneName is what a Pane is called, by where it stands.
func paneName(i int) string { return fmt.Sprintf("Pane %d", i+1) }

type paneBodyKey struct {
	vpKey   int
	sessID  string
	opening bool
	failed  bool
}

// paneView is one Pane: a strip that names it, says which agent runs in
// its session, or which browser it shows, and holds its controls, over
// the terminal of its session or its Viewport. A Pane whose shell ended
// says so, and its strip offers another. A glyph dragged from the Header
// is dropped on a Pane, which shows a wash of the accent color while one
// is over it.
func (v *sandboxView) paneView(p *pane) {
	c := ui.Current()
	t := c.Theme()
	d := v.d
	i := slices.Index(v.panes, p)
	name := paneName(i)
	n := fmt.Sprint(i + 1)
	over := ui.NewSignal(false)

	container := ui.Column().Key(fmt.Sprintf("pane-%d", p.key)).
		Style(s.Width(s.Fill), s.Height(s.Fill)).
		Label(func() string {
			d.rev.Get()
			if cfg := d.config(v.id); cfg != nil {
				return name + " of " + cfg.Name
			}
			return name
		}).
		Ref(&p.box)

	container.OnDragOver(func(_ *session, isOver bool) {
		over.Set(isOver)
	}).OnDrop(func(dropped *session, _ ui.Point) {
		over.Set(false)
		v.show(dropped, p)
	})

	wash := t.Accent.Alpha(0.22)
	container.DrawOver(func(painter *ui.Painter, r ui.Rect) {
		if r.W > 0 && r.H > 0 {
			p.size = r
		}
		if over.Peek() {
			painter.Fill(r, wash, 0)
		}
	})
	ui.Watch(over.Get, func(_, _ bool) {
		container.Repaint()
	})

	container.Children(func() {
		ui.Row().Style(
			s.NoShrink(true), s.Width(s.Fill), s.Height(stripHeight),
			s.Gap(t.Space(0.5)), s.Padding(0, t.Space(1.5), 0, t.Space(3)),
			s.Align(s.Center), s.Font(chromeFont), s.Background(panelTheme.Background),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(t.Border),
		).Children(func() {
			// The strip's words give way where its Pane is narrow: they are
			// cut on their one line, and its controls keep their size.
			ui.Text(name).Style(s.MaxLines(1), s.TextColor(t.TextMuted), s.Shrink(1), s.MinWidth(0))
			// The agent that runs in the Pane's session, or the browser
			// the Pane shows, in the app's own words: its name as the app
			// knows it.
			subtitle := func() string {
				d.rev.Get()
				switch sess := p.session; {
				case p.viewport != nil:
					return p.viewport.pack.Title
				case sess != nil && agentTitle(sess.agent) != "":
					return agentTitle(sess.agent)
				}
				return ""
			}
			ui.Show(func() bool { return subtitle() != "" }, func() {
				ui.Text(subtitle).Style(s.MaxLines(1), s.Shrink(1), s.MinWidth(0), s.Margin(0, 0, 0, t.Space(2)))
			})
			// A link that was clicked here went to this Mac's clipboard:
			// the strip says so for a moment, in the app's own word.
			ui.Show(func() bool { d.rev.Get(); return p.copied > 0 }, func() {
				ui.Text(copiedSays).Style(s.MaxLines(1), s.TextColor(t.Accent), s.Shrink(1), s.MinWidth(0), s.Margin(0, 0, 0, t.Space(2)))
			})
			ui.Spacer()
			// Another Pane, in half of this one's room: beside it, or below
			// it. One that there is no room for is dimmed, and says why.
			dimmable("add-beside-"+n, glyphAddPaneBeside, addPaneBesideLabel+" "+name,
				func() string { return addPaneBesideLabel },
				func() string {
					d.rev.Get()
					c.Size().Get()
					d.sidebarWidth.Get()
					return v.cannotDivide(p, false)
				},
			).OnClick(func() { v.addPane(p, false) })
			dimmable("add-below-"+n, glyphAddPaneBelow, addPaneBelowLabel+" "+name,
				func() string { return addPaneBelowLabel },
				func() string {
					d.rev.Get()
					c.Size().Get()
					d.sidebarWidth.Get()
					return v.cannotDivide(p, true)
				},
			).OnClick(func() { v.addPane(p, true) })
			// A browser of the sandbox's, in this Pane, in the place of what
			// it shows.
			ui.For(
				func() []string {
					d.rev.Get()
					var names []string
					for _, m := range v.streamPacks() {
						if p.viewport != nil && p.viewport.pack.Name == m.Name {
							continue
						}
						names = append(names, m.Name)
					}
					return names
				},
				func(packName string) string { return packName },
				func(packName string) {
					var manifest pack.Manifest
					for _, m := range v.streamPacks() {
						if m.Name == packName {
							manifest = m
							break
						}
					}
					dimmable("show-"+manifest.Name+"-"+n, glyphViewport, showLabel(manifest)+" in "+name,
						func() string { d.rev.Get(); return showSays(p, manifest) },
						func() string {
							d.rev.Get()
							c.Size().Get()
							d.sidebarWidth.Get()
							return v.cannotShow(p, manifest)
						},
					).OnClick(func() { v.showViewport(p, manifest) })
				},
			)
			// A terminal, in a Pane that shows none: in the browser's place,
			// or where the shell ended.
			ui.Show(func() bool {
				d.rev.Get()
				return p.viewport != nil || (p.session == nil && !p.opening) || (p.session != nil && p.session.over)
			}, func() {
				glyphButtonIn("new-session-"+n, glyphTerminal, newSessionLabel+" in "+name, func() string {
					d.rev.Get()
					if p.viewport != nil {
						return newSessionLabel + " — replace Viewport with a login shell (keeps Browser Tabs open)"
					}
					return newSessionLabel
				}, t.Text).OnClick(func() { v.newSession(p) })
			})
			ui.Show(func() bool {
				d.rev.Get()
				return p.session != nil && p.session.agent != "" && !p.session.over
			}, func() {
				glyphButtonIn("hide-"+n, glyphHide, hideLabel+" the session of "+name, hideLabel+" — keep Agent Session running in the Header", t.Text).
					OnClick(func() { v.hide(p) })
			})
			if len(v.panes) > 1 {
				glyphButtonIn("close-pane-"+n, glyphClose, "Close "+name, closePaneLabel, t.Text).
					OnClick(func() { v.closePane(p) })
			}
		})

		ui.DynamicOn(func() paneBodyKey {
			d.rev.Get()
			k := paneBodyKey{opening: p.opening, failed: p.failed}
			if p.viewport != nil {
				k.vpKey = p.viewport.key
			} else if p.session != nil {
				k.sessID = p.session.id
			}
			return k
		}, func(_ paneBodyKey) {
			switch {
			case p.viewport != nil:
				vp := p.viewport
				ui.Column().Key(fmt.Sprintf("viewport-%d", vp.key)).Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
					vp.view(name)
				})
			case p.session != nil:
				termEl := terminal.View(p.session.term).Key("session-" + p.session.id).
					Style(s.Grow(1), s.Width(s.Fill)).Ref(&p.focus)
				if p.wantFocus {
					p.wantFocus = false
					termEl.AutoFocus()
				}
			case p.opening:
				v.note(paneOpening)
			default:
				color := t.TextMuted
				if p.failed {
					color = t.Danger
				}
				ui.Column().Style(
					s.Grow(1), s.Width(s.Fill),
					s.Align(s.Center), s.Justify(s.Center),
					s.Padding(t.Space(3)), s.Font(chromeFont),
				).Children(func() {
					ui.Text(func() string { d.rev.Get(); return p.note }).Style(s.FontSize(textSmall), s.TextColor(color))
				})
			}
		})
	})
}
