package dashboard

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
)

// agentTitle is what the app calls the agent of a known Agent Executable,
// or empty if unknown.
func agentTitle(executable string) string {
	if a, known := sandbox.KnownAgent(executable); known {
		return a.Title
	}
	return ""
}

// glyphsView is the row of the Agent Sessions' glyphs in the Header,
// which takes the room between the sandbox's name and its controls and
// scrolls where the glyphs do not fit.
func (v *sandboxView) glyphsView() {
	t := ui.Current().Theme()
	ui.ScrollView().Style(
		s.Overflow(s.ScrollX),
		s.Grow(1), s.Shrink(1), s.MinWidth(0), s.Height(headerHeight),
	).Label("Agent Sessions").Children(func() {
		ui.Row().Style(s.Height(headerHeight), s.Gap(t.Space(1)), s.Padding(0, t.Space(3)), s.Align(s.Center)).Children(func() {
			ui.For(
				func() []*session { v.d.rev.Get(); return v.agentSessions() },
				func(sess *session) string { return sess.id },
				func(sess *session) { v.sessionGlyphView(sess) },
			)
		})
	})
}

// sessionGlyphSays is what an Agent Session's glyph says of its session,
// in the app's own words: which agent it is, where it shows, and why it
// asks for its user.
func (v *sandboxView) sessionGlyphSays(s *session) (label, tip string) {
	title := agentTitle(s.agent)
	where := "Hidden"
	tip = title + " · Hidden — drag onto a Pane to show"
	if v.roomForPane() {
		tip = title + " · Hidden — click to open in a new Pane, or drag onto a Pane"
	}
	for i, p := range v.panes {
		if p.session == s {
			where = "in " + paneName(i)
			tip = title + " · " + where + " — click to focus, or drag onto another Pane to swap"
		}
	}
	label = title + ", " + where
	switch {
	case s.agentEnded:
		label += ", agent exited"
		tip += " · agent exited"
	case s.attention:
		label += ", needs attention"
		tip += " · needs attention"
	}
	return label, tip
}

// sessionGlyphView is an Agent Session's glyph: its agent's, muted while
// the session is Hidden, with the Attention mark at its top right while
// the session asks for its user. It is dragged onto a Pane to show the
// session there.
func (v *sandboxView) sessionGlyphView(sess *session) ui.Element {
	t := ui.Current().Theme()
	d := v.d
	type glyphState struct {
		agent  string
		hidden bool
		asks   bool
	}
	var st glyphState
	b := ui.ButtonBase().Key("session-glyph-" + sess.id).Style(
		s.Width(sessionGlyph), s.Height(sessionGlyph), s.NoShrink(true),
		s.Radius(t.Radius),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
		s.Pressed(s.Background(s.Palette.SurfacePressed)),
	).Label(func() string {
		d.rev.Get()
		label, _ := v.sessionGlyphSays(sess)
		return label
	}).Tooltip(func() string {
		d.rev.Get()
		_, tip := v.sessionGlyphSays(sess)
		return tip
	}).Drag(sess).OnClick(func() {
		v.choose(sess)
	})
	b.Draw(func(p *ui.Painter, r ui.Rect) {
		g := agentGlyphs[st.agent]
		color := t.Text
		if st.hidden {
			color = t.TextMuted
		}
		g.paint(color, glyphCell)(p, r)
		if st.asks {
			side := float32(len(glyphHand)) * markCell
			glyphHand.paint(attention, markCell)(p, ui.Rect{X: r.X + r.W - side, Y: r.Y, W: side, H: side})
		}
	})
	ui.Watch(func() glyphState {
		d.rev.Get()
		return glyphState{
			agent:  sess.agent,
			hidden: v.paneOf(sess) == nil,
			asks:   sess.asks(),
		}
	}, func(now, _ glyphState) {
		st = now
		b.Repaint()
	})
	return b
}
