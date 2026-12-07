package dashboard

import (
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// tabStrip is a strip of tabs over what they choose among: the Browser
// Tabs of a browser that has more than one, over the Viewport that shows
// one of them. It takes another line where its tabs do not fit in one.
// label says what the strip is of, for whoever does not see where it
// stands.
func tabStrip(label string, selected *ui.Signal[int], tabs func() []string) {
	t := ui.Current().Theme()
	ui.Row().Style(
		s.NoShrink(true), s.Width(s.Fill), s.MinHeight(stripHeight),
		s.Align(s.Stretch), s.Font(chromeFont),
		s.Background(panelTheme.Background),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(t.Border),
	).Label(label).Children(func() {
		ui.DynamicOn(func() string {
			return strings.Join(tabs(), "\x00")
		}, func(joined string) {
			if joined == "" {
				return
			}
			titles := strings.Split(joined, "\x00")
			parts := ui.TabsBase(selected)
			parts.List.Style(s.Direction(s.Horizontal), s.Wrap(true), s.Grow(1), s.Shrink(1)).Children(func() {
				for _, one := range titles {
					parts.Tab().Style(
						s.Direction(s.Horizontal), s.Gap(t.Space(2)),
						s.Padding(0, t.Space(3)), s.MinHeight(stripHeight),
						s.Align(s.Center),
						s.BorderWidth(0, 1, 0, 0), s.BorderColor(t.Border),
						s.TextColor(t.TextMuted),
						s.Checked(s.Background(t.Background), s.TextColor(t.Text)),
					).Children(func() {
						ui.Text(one).Style(s.MaxLines(1))
					})
				}
			})
		})
	})
}
