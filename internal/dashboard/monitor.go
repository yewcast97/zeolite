package dashboard

import (
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
)

// terminalView is the Sandbox Terminal, the page of a running sandbox
// under its Header: its Panes, or its MCP calls in their place. While
// the sandbox starts it shows the glyph of its state, and says in a line
// what it waits for.
func (v *sandboxView) terminalView() {
	t := ui.Current().Theme()
	d := v.d
	ui.Show(func() bool { d.rev.Get(); return !running(v.status.State) },
		func() {
			// The page is a live sandbox's: one that does not run yet starts.
			ui.Column().Style(
				s.Grow(1), s.Align(s.Center), s.Justify(s.Center),
				s.Gap(t.Space(4)), s.Font(chromeFont),
			).Children(func() {
				stateGlyphs[sandbox.StateStarting].view(stateColor(t, sandbox.StateStarting), stateCell)
				ui.Row().Style(s.Gap(t.Space(1)), s.Align(s.Center)).Children(func() {
					ui.Text("Starting…").Style(s.TextColor(t.TextMuted))
					info("starting", "Building the image for a new set of Capability Packs can take several minutes.")
				})
			})
		},
		func() {
			ui.Column().Style(
				s.Grow(1), s.Width(s.Fill),
				s.BorderWidth(1, 0, 0, 0), s.BorderColor(t.Border),
			).Children(func() {
				ui.Show(func() bool { d.rev.Get(); return v.showCalls },
					func() { v.mcpCallsView() },
					func() { v.panesView() },
				)
			})
		},
	)
}

type mcpRow struct {
	index int
	call  sandbox.MCPCall
}

// mcpCallsView lists the MCP calls that crossed the sandbox's bridges.
func (v *sandboxView) mcpCallsView() {
	t := ui.Current().Theme()
	d := v.d
	ui.List(
		func() []mcpRow {
			d.rev.Get()
			rows := make([]mcpRow, len(v.mcpCalls))
			for i, call := range v.mcpCalls {
				rows[i] = mcpRow{index: i, call: call}
			}
			return rows
		},
		func(r mcpRow) int { return r.index },
		func(r mcpRow, _ ui.ListRow) {
			call := r.call
			direction := "→ agent"
			if call.FromAgent {
				direction = "agent →"
			}
			what := call.Method
			if what == "" {
				what = "reply"
			}
			ui.Row().Style(s.Gap(t.Space(2.5)), s.Padding(t.Space(1), t.Space(2)), s.Font(chromeFont)).Children(func() {
				ui.Text(call.Time.Local().Format("15:04:05")).Style(s.FontSize(textSmall), s.TextColor(t.TextMuted))
				ui.Text(cleanLine(call.Server)).Style(s.FontSize(textSmall), s.FontWeight(s.Bold), s.MaxLines(1))
				ui.Text(direction).Style(s.FontSize(textSmall), s.TextColor(t.TextMuted))
				ui.Text(cleanLine(what + " " + call.Summary)).Style(s.FontSize(textSmall), s.MaxLines(1))
			})
		},
	).Style(s.Grow(1), s.Width(s.Fill)).Label(mcpCallsLabel)
}

// fact is one line of what a Card says of its sandbox: what it is, and
// its value.
type fact struct{ label, value string }

// facts are what a Card says of its sandbox to whoever rests the pointer
// on it: its state, the agents that run in it, why it needs its user,
// and, while it runs, its gate and its workstation. Every word of it is
// the app's own.
func (v *sandboxView) facts() []fact {
	facts := []fact{{"State", v.status.String()}}
	if agents := v.agentSessions(); len(agents) > 0 {
		titles := make([]string, len(agents))
		for i, s := range agents {
			titles[i] = agentTitle(s.agent)
		}
		facts = append(facts, fact{"Agents", strings.Join(titles, ", ")})
	}
	if needs, why := v.sessionAttention(); needs {
		facts = append(facts, fact{"Needs attention", why})
	}
	if v.status.State == sandbox.StateError && v.status.Error != "" {
		facts = append(facts, fact{"Error", v.status.Error})
	}
	if !running(v.status.State) {
		return facts
	}
	exit := v.gate.ExitAddress
	if exit == "" {
		exit = "no answer"
	}
	// The Interface in use, as the gatekeeper has taken note of it,
	// and what is expected there.
	inUse, expected := v.gate.Interface, "nothing"
	if inUse == "" {
		inUse = "None (no Allowed Interface is up)"
	}
	for _, ifc := range v.running.AllowedInterfaces {
		if ifc.Name == v.gate.Interface {
			expected = expectedAt(ifc, v.gate)
		}
	}
	if v.gate.Held {
		facts = append(facts, fact{"Hold", heldSays})
	}
	facts = append(facts,
		fact{"Interface", inUse},
		fact{"Exit address", exit},
		fact{"Expected", expected},
		fact{"Probe latency", latency(v.gate.ProbeLatency)},
		fact{"Packets", fmt.Sprintf("%d passed, %d rejected", v.gate.PacketsPassed, v.gate.PacketsRejected)},
	)
	clock := "…"
	if parsed, err := time.Parse(time.RFC3339, v.workstation.Clock); err == nil {
		clock = parsed.Format(time.RFC3339)
	}
	facts = append(facts, fact{"Sandbox clock", clock})
	seenPacks := map[string]bool{}
	for _, d := range v.workstation.Daemons {
		if !slices.Contains(v.running.Packs, d.Pack) || seenPacks[d.Pack] {
			continue
		}
		seenPacks[d.Pack] = true
		facts = append(facts, fact{d.Pack, daemonStatus(d)})
	}
	return facts
}

// daemonStatus maps a workstation daemon's reported state strictly to
// app-owned words so untrusted workstation output never reaches a Card.
func daemonStatus(d sandbox.DaemonState) string {
	if d.Ready {
		return "ready"
	}
	switch {
	case d.Error == "it did not start":
		return "it did not start"
	case d.Error == "it exited" || strings.HasPrefix(d.Error, "it exited: "):
		return "it exited"
	case d.Error == "not accepting connections yet":
		return "not accepting connections yet"
	default:
		return "not ready"
	}
}

// expectedAt says what is expected of the exit address at the Interface
// in use: the addresses listed, any, any but physical, or physical,
// with those as the gatekeeper has last taken note of them.
func expectedAt(ifc sandbox.AllowedInterface, gate sandbox.GateTelemetry) string {
	switch {
	case ifc.PhysicalExitAddress && !gate.PhysicalExitKnown:
		return "physical (not known)"
	case ifc.PhysicalExitAddress && len(gate.PhysicalExitAddresses) == 0:
		return "physical (none detected)"
	case ifc.PhysicalExitAddress:
		return "physical (" + strings.Join(gate.PhysicalExitAddresses, ", ") + ")"
	case ifc.AnyExitAddressButPhysical && !gate.PhysicalExitKnown:
		return "any non-physical (not known)"
	case ifc.AnyExitAddressButPhysical && len(gate.PhysicalExitAddresses) == 0:
		return "any non-physical (no physical exit address detected)"
	case ifc.AnyExitAddressButPhysical:
		return "any non-physical (" + strings.Join(gate.PhysicalExitAddresses, ", ") + ")"
	case ifc.AnyExitAddress:
		return "any exit address"
	}
	return strings.Join(ifc.ExpectedExitAddresses, ", ")
}

func latency(d time.Duration) string {
	if d <= 0 {
		return "…"
	}
	return fmt.Sprintf("%.0f ms", float64(d)/float64(time.Millisecond))
}

// streamPacks are the packs the sandbox was started with that have a
// Viewport Stream, which a Pane can show.
func (v *sandboxView) streamPacks() []pack.Manifest {
	var out []pack.Manifest
	for _, name := range v.running.Packs {
		for _, m := range v.d.backend.Packs() {
			if m.Name == name && m.ViewportStream.Type != pack.StreamNone {
				out = append(out, m)
			}
		}
	}
	return out
}

func (v *sandboxView) note(text string) {
	ui.Column().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
		ui.Text(text).Style(s.TextColor(ui.Current().Theme().TextMuted))
	})
}
