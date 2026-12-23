package dashboard

import (
	_ "embed"
	"sync"
	"time"

	"github.com/egoist/mygo/plugins/terminal"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/palette"
)

// The window's looks, all made of the one palette: the theme of its
// controls, the theme of its panels, and the colors of the Sandbox
// Terminal.

// The type scale: the sizes of text the window uses, and no others.
const (
	textSmall  = 11 // labels of facts, what a Pane says while it shows no session
	textBody   = 13 // everything else
	textTitle  = 15 // a sandbox's name
	textNotice = 16 // what an empty page says
)

// chromeFont is the family of the words around the terminals: names,
// tabs, the labels of a form's parts. It is the terminals' own, so that
// the window reads as one screen of characters.
const chromeFont = "monospace"

// The measures of the window's frame.
const (
	// HeaderHeight is the height of the Header, the bar at the top of a
	// page, under which the window's own title bar hides.
	HeaderHeight = 48
	// sidebarWidth is how wide the sidebar is until its user drags its
	// edge, where the window is wide enough for that, and sidebarShare the
	// largest part of the window's width it takes: a fifth.
	sidebarWidth = 220
	sidebarShare = 1.0 / 5
)

// The least the windows are, and the least a Pane is.
const (
	// MinWindowWidth and MinWindowHeight are the smallest the dashboard
	// window is made, whatever its page shows.
	MinWindowWidth  = 900
	MinWindowHeight = 600
	// DefaultViewportWidth and DefaultViewportHeight are the initial size
	// of the standalone Viewport window, and MinViewportWidth and
	// MinViewportHeight its smallest.
	DefaultViewportWidth  = 1280
	DefaultViewportHeight = 800
	MinViewportWidth      = 640
	MinViewportHeight     = 480
	// paneMin is the least a Pane takes, either way: what a divider
	// leaves either side of itself.
	paneMin = 40
	// splitHandle is the drag-band thickness of the 1 DIP dividers
	// between the sidebar and the page and between Panes.
	splitHandle = 10
)

// memoryFull is how many hundredths of its memory a sandbox has in use
// when its browser's Viewport is not opened any more.
const memoryFull = 85

// The measures of glyphs.
const (
	// glyphCell is the width of a cell of a control's glyph and of a
	// state's, and stateCell that of the glyph of its state that a
	// sandbox shows large while it starts.
	glyphCell = 2
	stateCell = 6
	// cardGlyph is the side of the box for a Shared Folder row's leading
	// glyph, and what the height of a row of the sidebar is measured by:
	// twelve cells of glyphCell.
	cardGlyph = 12 * glyphCell
	// glyphButtonSize is the side of a control that shows a glyph.
	glyphButtonSize = 26
	// sessionGlyph is the side of an Agent Session's glyph in the Header:
	// its agent's twelve cells of glyphCell, with room around them for
	// the Attention mark, whose cells are markCell wide.
	sessionGlyph = 32
	markCell     = 1
	// stripHeight is the height of the strip over a Pane, with its name
	// and its controls, and of the strip of a browser's Browser Tabs.
	stripHeight = 32
)

// The measures of the Setup's form.
const (
	// formWidth is the widest the form grows.
	formWidth = 660
	// fieldNarrow is the width of a control that holds a number or a
	// short word.
	fieldNarrow = 150
	// fieldChoice is the width of a choice among a few.
	fieldChoice = 230
)

// The measures of the Opening, in characters of its grid: a character is
// half as wide as its line is high, and as large as the window lets the
// whole grid be.
const (
	// openingColumns and openingRows are the grid's size.
	openingColumns = 130
	openingRows    = 64
	// openingUnit is how many lines one unit of the cage's own measure
	// takes, in which its T-atoms stand at 0, 1 and 2; a glyph, six lines
	// high, is a little more than half a unit.
	openingUnit = 11
	// openingCageRow is the line of the cage's middle, and openingNameRow
	// the line of the app's name under it.
	openingCageRow = 29
	openingNameRow = 61
	// openingLasts is how long the Opening shows, openingDissolves how
	// long its characters take to come and to go, openingEndBuffer the
	// extra frame past openingLasts before switching to the page, and
	// openingFrameRate how many frames a second it draws.
	openingLasts     = 3600 * time.Millisecond
	openingDissolves = 450 * time.Millisecond
	openingEndBuffer = 16 * time.Millisecond
	openingFrameRate = 30
	// openingMeasureSize is the font size used to measure a monospace
	// character's advance ratio, and openingDefaultAdvance the fallback
	// ratio when shaping yields no advance.
	openingMeasureSize    = 100
	openingDefaultAdvance = 0.6
)

// tipWidth is the widest a Card's facts are shown.
const tipWidth = 380

// windowTheme is the theme of the window: dark, soft, in the palette's
// colors.
var windowTheme = func() *ui.Theme {
	t := ui.DarkTheme()
	t.Background = s.Hex(palette.Background)
	t.Surface = s.Hex(palette.Raised)
	t.SurfaceHover = s.Hex(palette.RaisedHover)
	t.SurfacePressed = s.Hex(palette.RaisedPressed)
	t.Border = s.Hex(palette.Border)
	t.Text = s.Hex(palette.Text)
	t.TextMuted = s.Hex(palette.Muted)
	t.Accent = s.Hex(palette.Accent)
	t.AccentHover = s.Hex(palette.AccentHover)
	t.AccentPressed = s.Hex(palette.AccentPressed)
	t.AccentText = s.Hex(palette.AccentText)
	// An inactive window keeps its colors: it still says what its gates do.
	t.InactiveAccent = t.Accent
	t.Danger = s.Hex(palette.Danger)
	t.Warning = s.Hex(palette.Warning)
	t.Success = s.Hex(palette.Success)
	t.Selection = s.Hex(palette.Selection)
	t.Focus = s.Hex(palette.Accent).Alpha(0.6)
	t.Inverse, t.InverseText = s.Hex(palette.Raised), s.Hex(palette.Text)
	t.Scrollbar = s.Hex(palette.Muted).Alpha(0.35)
	t.Radius = 6
	t.FontSize = textBody
	// What a glyph says is told soon after the pointer rests on it.
	t.TooltipDelay = 350 * time.Millisecond
	return t
}()

// onStatus is the color of text on a status color: on a banner.
var onStatus = s.Hex(palette.OnStatus)

// attention is the color of the Attention mark.
var attention = s.Hex(palette.Attention)

// panelTheme is the theme of what stands beside the Sandbox Terminal:
// the sidebar and the bars. It is the window's on the panel's color, and
// its chosen row is a quiet gray, not the accent: the accent is for what
// can be done, a chosen row is only where one is.
var panelTheme = func() *ui.Theme {
	t := *windowTheme
	t.Background = s.Hex(palette.Panel)
	t.Accent = s.Hex(palette.RaisedHover)
	t.AccentHover = s.Hex(palette.RaisedPressed)
	t.AccentPressed = s.Hex(palette.RaisedPressed)
	t.AccentText = s.Hex(palette.Text)
	t.InactiveAccent = s.Hex(palette.Raised)
	// Every row in the sidebar waits the full tooltip delay before showing
	// its facts, so moving across Cards does not flash tooltips instantly.
	t.TooltipWarm = -1
	return &t
}()

// symbolFont is the font of the symbols agents draw their screens with
// and no font of the system has: the icons of the Nerd Fonts project,
// which terminals ship for the same reason. Its license stands beside it.
//
//go:embed symbolfont/SymbolsNerdFontMono-Regular.ttf
var symbolFont []byte

// symbolFamily is the family symbolFont is registered under.
const symbolFamily = "Symbols Nerd Font Mono"

// terminalFont is the font of a Terminal Session: Menlo, which every Mac
// has, and the symbols' font for what Menlo lacks. The system's own
// monospace is not first: it answers for the symbols' code points with
// a box of its own, and the symbols' font is then never asked.
var terminalFont = terminal.Font{Family: "Menlo, " + symbolFamily + ", monospace"}

// registerSymbolFont makes the symbols' font one the window can draw
// with, once.
var registerSymbolFont = sync.OnceValue(func() error { return ui.RegisterFont(symbolFont, symbolFamily) })

// terminalTheme colors a Terminal Session.
var terminalTheme = func() *terminal.Theme {
	t := &terminal.Theme{
		Foreground: s.Hex(palette.Text),
		Background: s.Hex(palette.Background),
		Cursor:     s.Hex(palette.Accent),
		CursorText: s.Hex(palette.Background),
		Selection:  s.Hex(palette.Selection),
	}
	for i, color := range palette.Terminal {
		t.Palette[i] = s.Hex(color)
	}
	return t
}()
