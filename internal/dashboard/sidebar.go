package dashboard

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
)

// card is what a sandbox's Card shows: its name, its status, whether it
// needs its user, and its facts, for whoever rests the pointer on it.
type card struct {
	id, name string
	status   sandbox.Status
	needs    bool
	facts    []fact
}

// cards are the sandboxes' Cards: those that need their user first, and
// among those, and among the others, in the order the sandboxes were
// made.
func (d *Dashboard) cards() []card {
	var first, rest []card
	for _, cfg := range d.configs {
		one := card{id: cfg.ID, name: cfg.Name, status: sandbox.Status{State: sandbox.StateStopped}}
		if v := d.views[cfg.ID]; v != nil {
			one.status = v.status
			one.needs = v.needsUser()
			one.facts = v.facts()
		} else {
			one.facts = []fact{{"State", one.status.String()}}
		}
		if one.needs {
			first = append(first, one)
		} else {
			rest = append(rest, one)
		}
	}
	return append(first, rest...)
}

// sidebarLeast is the least width the sidebar has under the window's
// controls: its edge stands as far right of the last control
// (bar.Left) as the first stands from the window's left edge
// (bar.ControlsLeft). A window that shows no controls on the left, as
// in full screen, asks for nothing.
func sidebarLeast(bar ui.TitleBar) float32 {
	if bar.Left <= 0 {
		return 0
	}
	return bar.Left + max(bar.ControlsLeft, 0)
}

// fitSidebar is the width the sidebar has, of the width its user dragged
// it to, in a window this wide, beside a page that needs this much
// width: no wider than sidebarShare of the window, nor than leaves the
// page what it needs, and no narrower than least, which keeps its edge
// clear of the window's controls. Where these cannot all hold, the
// controls are kept clear.
func fitSidebar(width, window, least, page float32) float32 {
	// The divider takes one of the window's width.
	return max(min(width, window*sidebarShare, window-1-page), least)
}

// The sidebar's two parts, as it names them.
const (
	sidebarSandboxes     = "Sandboxes"
	sidebarSharedFolders = "Shared Folders"
)

// cardKey identifies a sandbox's sidebar row and remounts it only when
// its display name changes, keeping pointer hover and keyboard focus
// intact across telemetry updates.
type cardKey struct {
	id, name string
}

func (d *Dashboard) cardKeys() []cardKey {
	cards := d.cards()
	keys := make([]cardKey, len(cards))
	for i, one := range cards {
		keys[i] = cardKey{id: one.id, name: one.name}
	}
	return keys
}

func (d *Dashboard) cardStatus(id string) sandbox.Status {
	if v := d.views[id]; v != nil {
		return v.status
	}
	return sandbox.Status{State: sandbox.StateStopped}
}

func (d *Dashboard) cardNeeds(id string) bool {
	if v := d.views[id]; v != nil {
		return v.needsUser()
	}
	return false
}

func (d *Dashboard) cardFacts(id string) []fact {
	if v := d.views[id]; v != nil {
		return v.facts()
	}
	return []fact{{"State", sandbox.Status{State: sandbox.StateStopped}.String()}}
}

// sidebarView is the sidebar, where a row chooses what the page shows:
// the Cards of the sandboxes, those that need their user first, and
// then a row for each Shared Folder, which shows the folder's page.
func (d *Dashboard) sidebarView() {
	// The window's controls sit over the sidebar, which starts below them
	// and drags the window where it is empty above its list.
	c := ui.Current()
	bar := c.TitleBar()
	ui.Themed(panelTheme).Style(s.Width(s.Fill), s.Height(s.Fill), s.Font(chromeFont)).Children(func() {
		t := windowTheme
		ui.Box().Style(
			s.Width(s.Fill), s.NoShrink(true),
			s.Height(func() float32 { return max(bar.Get().Bottom, headerHeight-t.Space(4)) }),
		).DragWindow()
		ui.Sidebar(d.selected, func() {
			ui.Show(func() bool { d.rev.Get(); return len(d.configs) > 0 }, func() {
				ui.SidebarSection(sidebarSandboxes, nil, func() {
					ui.For(
						func() []cardKey { d.rev.Get(); return d.cardKeys() },
						func(k cardKey) string { return k.id },
						func(k cardKey) { d.cardView(k) },
					)
				})
			})
			ui.Show(func() bool { d.rev.Get(); return len(d.sharedFolderNames()) > 0 }, func() {
				ui.SidebarSection(sidebarSharedFolders, nil, func() {
					ui.For(
						func() []string { d.rev.Get(); return d.sharedFolderNames() },
						func(folder string) string { return folder },
						func(folder string) {
							folderRow(sharedFolderKey(folder), folder).
								Tooltip(func() string {
									d.rev.Get()
									return "Shared Folder " + folder + " — " + d.givenLine(folder)
								})
						},
					)
				})
			})
		}).Style(s.Grow(1), s.Width(s.Fill), s.Background(s.Transparent))
		ui.Row().Style(s.Padding(t.Space(2))).Children(func() {
			glyphButton("new-sandbox", glyphAdd, "New Sandbox").
				Disabled(func() bool { d.rev.Get(); return d.backend.Runtime().ConfigProblem != "" }).
				OnClick(d.create)
		})
	})
}

// cardView is a sandbox's Card: a row of the sidebar with the sandbox's
// name, then the Attention mark while it needs its user, and the glyph
// of its state. The rest it says to whoever rests the pointer on it, in
// the app's own words.
func (d *Dashboard) cardView(k cardKey) {
	t := windowTheme
	item := ui.SidebarItem(k.id, nil, k.name).Key(k.id).
		Style(s.Padding(t.Space(1), t.Space(2)), s.MinHeight(cardGlyph+t.Space(2)))
	item.Children(func() {
		ui.Show(func() bool { d.rev.Get(); return d.cardNeeds(k.id) }, func() {
			attentionMark()
		})
		ui.DynamicOn(func() sandbox.Status { d.rev.Get(); return d.cardStatus(k.id) }, func(st sandbox.Status) {
			stateGlyph(st)
		})
	})
	factsTip(item, func() []fact { d.rev.Get(); return d.cardFacts(k.id) })
}

// folderRow is a Shared Folder's row of the sidebar, which leads with
// the glyph of a folder: the row leaves room for it before the folder's
// name, and paints it there. The toolkit's own place for a row's picture
// takes a vector drawing, and a glyph is a grid.
func folderRow(key, name string) ui.Element {
	t := windowTheme
	lead := t.Space(2)
	return ui.SidebarItem(key, nil, name).Key(key).
		Style(s.Padding(t.Space(1), t.Space(2), t.Space(1), lead+cardGlyph+t.Space(2)), s.MinHeight(cardGlyph+t.Space(2))).
		Draw(func(p *ui.Painter, r ui.Rect) {
			glyphFolder.paint(t.TextMuted, glyphCell)(p, ui.Rect{X: r.X + lead, Y: r.Y, W: cardGlyph, H: r.H})
		})
}

// stateColor is the color a sandbox's state is shown in.
func stateColor(t *ui.Theme, state sandbox.State) s.Color {
	switch state {
	case sandbox.StateGateOpen:
		return t.Success
	case sandbox.StateGateLocked, sandbox.StateError:
		return t.Danger
	case sandbox.StateStarting:
		return t.Warning
	}
	return t.TextMuted
}

// stateGlyph shows a sandbox's status as the glyph of its state, in the
// state's color. Whoever does not see it is told the status in words.
func stateGlyph(st sandbox.Status) ui.Element {
	if st.State == "" {
		st.State = sandbox.StateStopped
	}
	g, ok := stateGlyphs[st.State]
	if !ok {
		g = stateGlyphs[sandbox.StateStopped]
	}
	return g.view(stateColor(windowTheme, st.State), glyphCell).Label(st.String())
}

// factsTip shows facts beside an element while the pointer rests on it:
// what each is, and its value, in two columns.
func factsTip(anchor ui.Element, facts func() []fact) {
	t := windowTheme
	ui.PreviewCardBase(anchor, func(tip ui.Element) {
		tip.Style(
			s.MaxWidth(tipWidth),
			s.Padding(t.Space(2), t.Space(2.5)),
			s.Radius(t.Radius),
			s.Font(chromeFont),
			s.Background(windowTheme.Surface),
			s.BorderWidth(1),
			s.BorderColor(t.Border),
		)
		ui.Column().Style(s.Gap(t.Space(1))).Children(func() {
			ui.Dynamic(func() {
				for _, f := range facts() {
					ui.Row().Style(s.Gap(t.Space(3))).Children(func() {
						ui.Text(f.label).Style(s.FontSize(textSmall), s.TextColor(windowTheme.TextMuted), s.Width(t.Space(24)), s.NoShrink(true))
						ui.Text(f.value).Style(s.FontSize(textSmall), s.TextColor(windowTheme.Text), s.Shrink(1))
					})
				}
			})
		})
	}, ui.PreviewCardOptions{
		Placement:  ui.Placement{Side: ui.SideRight, Align: s.Start, Offset: t.Space(2)},
		Delay:      windowTheme.TooltipDelay,
		CloseDelay: -1,
	})
}

// attentionLabel is what the Attention mark is called for whoever does
// not see it.
const attentionLabel = "Needs attention"

// attentionMark is the Attention mark: a raised hand in the palette's
// Attention color, beside what needs the user.
func attentionMark() ui.Element {
	return glyphHand.view(attention, glyphCell).Label(attentionLabel)
}
