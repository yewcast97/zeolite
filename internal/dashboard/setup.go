package dashboard

import (
	"fmt"
	"slices"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
)

// The sections of a sandbox's Setup that the tests name, as the form
// names them; the field that holds its Shared Folder, and what its two
// controls are called for whoever does not see them.
const (
	sectionNetwork      = "Network"
	sectionSharedFolder = "Shared Folder"
	sharedFolderField   = "Folder"
	sharedFolderChoice  = "The sandbox's Shared Folder"
	newSharedFolderName = "New Shared Folder's name"
)

// formRow builds the line of a field: what build makes, then the glyph
// that explains it, at the row's end, where there is something to
// explain. about and help are each a string or func() string.
type formRow func(about, help any, align s.Alignment, build func())

// infoLabel binds about ("string" or "func() string") to "About <about>".
func infoGlyph(about, help any) ui.Element {
	t := windowTheme
	el := ui.Box().Style(s.Width(glyphButtonSize), s.Height(glyphButtonSize), s.NoShrink(true)).
		Focusable().
		Draw(glyphInfo.paint(t.TextMuted, glyphCell))
	switch a := about.(type) {
	case string:
		el.Label("About " + a)
	case func() string:
		el.Label(func() string { return "About " + a() })
	}
	switch h := help.(type) {
	case string:
		el.Tooltip(h)
	case func() string:
		el.Tooltip(h)
	}
	return el
}

func hasHelp(help any) bool {
	switch h := help.(type) {
	case nil:
		return false
	case string:
		return h != ""
	case func() string:
		return h != nil
	}
	return false
}

// setupView is the sandbox's Setup: its name, its network, which Check
// tries, its Shared Folder, and the rest of its configuration. It is a form: a column of labels, a column of
// controls that begin on one line and end on another, and at the end of
// a row the glyph that holds what there is to know of it.
func (v *sandboxView) setupView() {
	c := ui.Current()
	t := windowTheme
	d := v.draft
	if v.d.config(v.id) == nil {
		return
	}
	row := formRow(func(about, help any, align s.Alignment, build func()) {
		ui.Row().Style(s.Gap(t.Space(1.5)), s.Align(align)).Children(func() {
			// What build makes has the row but for the glyph's place: a
			// control that grows ends where the glyphs stand.
			ui.Row().Style(s.Grow(1), s.Shrink(1), s.MinWidth(0), s.Gap(t.Space(1.5)), s.Align(align)).Children(build)
			if hasHelp(help) {
				infoGlyph(about, help)
			} else {
				ui.Box().Style(s.Width(glyphButtonSize), s.NoShrink(true))
			}
		})
	})
	fieldErr := func(f sandbox.Field) func() string {
		return func() string {
			v.d.rev.Get()
			return errorOn(v.errs, f)
		}
	}
	field := func(label string, f sandbox.Field, help string, build func()) {
		ui.Field(label, func() { row(label, help, s.Center, build) }).Error(fieldErr(f))
	}

	ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.Column().Style(
			s.Gap(t.Space(4)),
			s.Padding(t.Space(5), t.Space(4), t.Space(8), t.Space(4)),
			s.MaxWidth(formWidth),
			s.Font(chromeFont),
		).Children(func() {
			ui.Show(func() bool { v.d.rev.Get(); return running(v.status.State) }, func() {
				ui.Text("Sandbox is running. Changes apply on restart (or via Check), which closes open Panes.").
					Style(s.FontSize(textSmall), s.TextColor(t.TextMuted))
			})
			ui.Form(func() {
				field("Name", sandbox.FieldName, "", func() {
					ui.TextInput(d.name).Key("name").Style(s.Grow(1))
				})

				ui.Fieldset(sectionNetwork, func() {
					v.networkCheck(row)
					v.interfacesField(row)
					ui.Field("Probe URLs", func() {
						row("Probe URLs", "Enter one HTTPS URL per line. Each must return the caller’s exit address as plain text. Probes run every two seconds, or every second while overdue. An expected address keeps the gate open. A mismatch locks it.", s.Start, func() {
							ui.TextArea(d.probeURLs).Key("probe").Style(s.Height(t.Space(18)), s.Grow(1))
						})
					}).Error(fieldErr(sandbox.FieldProbeURLs))
					field("Probe pin", sandbox.FieldProbePin, "Optional: the base64 SHA-256 of the public key the probe endpoints must present.", func() {
						ui.TextInput(d.probePin).Placeholder("Optional (base64 SHA-256)").Key("pin").Style(s.Grow(1))
					})
					field("Resolver", sandbox.FieldResolver, "Enter the public IPv4 address of the Resolver. All sandbox DNS lookups go there.", func() {
						ui.TextInput(d.resolver).Placeholder(sandbox.DefaultResolver).Key("resolver").Style(s.Grow(1))
					})
					ui.Field("Hold", func() {
						row("Hold", holdHelp, s.Center, func() {
							ui.Checkbox(d.hold, "Hold open connections when probes time out").Key("hold")
						})
					})
					// The Host Conditions, under a label as short as
					// the others: the form's labels share one column.
					ui.Field("Requires", func() {
						ui.Column().Style(s.Gap(t.Space(2))).Children(func() {
							ui.For(d.conditions, func(h *conditionDraft) int { return h.id }, func(h *conditionDraft) {
								id := fmt.Sprint(h.id)
								num := func() string { return fmt.Sprint(slices.Index(d.conditions.Get(), h) + 1) }
								row("", "", s.Center, func() {
									ui.Select(h.kind, labelsOf(sandbox.HostConditionKinds, conditionLabels)).
										Key("condition-kind-" + id).Style(s.Width(fieldChoice))
									ui.TextInput(h.value).Placeholder("network name").
										Key("condition-value-" + id).
										Label(func() string { return "Host Condition " + num() }).
										Style(s.Grow(1))
									glyphButton("condition-remove-"+id, glyphRemove, func() string { return "Remove Host Condition " + num() }).
										OnClick(func() {
											list := slices.DeleteFunc(slices.Clone(d.conditions.Peek()), func(other *conditionDraft) bool { return other == h })
											d.conditions.Set(list)
										})
								})
							})
							row("Host Conditions", "The gate locks if any Host Condition is unmet or cannot be read.", s.Center, func() {
								glyphButton("condition-add", glyphAdd, "Add Host Condition").OnClick(func() {
									d.addCondition(conditionLabels[sandbox.HostConditionKinds[0]], "")
								})
							})
						})
					}).Error(fieldErr(sandbox.FieldHostConditions))
				})

				ui.Fieldset(sectionSharedFolder, func() {
					v.sharedFolderField(row)
					// Host Tools run in the Shared Folder: they are
					// offered once the sandbox is given one.
					ui.Show(func() bool { return d.sharedFolder() != "" }, func() {
						ui.Field("Host Tools", func() {
							ui.Column().Style(s.Gap(t.Space(1))).Children(func() {
								row("Host Tools", hostToolsHelp, s.Center, func() {
									ui.Checkbox(d.hostTools, "Allow Mac programs in Shared Folder").Key("host-tools")
								})
								ui.Show(d.hostTools, func() {
									row("The GPU", hostGPUHelp, s.Center, func() {
										ui.Checkbox(d.hostGPU, "Allow GPU access").Key("host-tools-gpu")
									})
									row("This Mac's name", hostMacNameHelp, s.Center, func() {
										ui.Checkbox(d.hostMacName, "Allow this Mac's name").Key("host-tools-name")
									})
									v.allowedApplicationRows(row)
								})
							})
						}).Error(fieldErr(sandbox.FieldHostTools))
						// An ACP Bridge's agent works there too. Its
						// command names the agent to start: there is a
						// control for each that speaks the protocol,
						// which is that agent's glyph.
						ui.Field("ACP Bridge", func() {
							ui.Column().Style(s.Gap(t.Space(1))).Children(func() {
								row("ACP Bridge", acpBridgeHelp, s.Center, func() {
									ui.Checkbox(d.acpBridge, acpBridgeLabel).Key("acp-bridge")
								})
								ui.Show(d.acpBridge, func() {
									row("", "", s.Center, func() {
										for _, agent := range sandbox.KnownAgents {
											execName := agent.Executable
											glyphButton("acp-bridge-copy-"+execName, agentGlyphs[execName], copyCommandFor+agent.Title).
												OnClick(func() {
													c.WriteClipboard(v.d.backend.ACPBridgeCommand(v.id, execName))
												})
										}
									})
								})
							})
						}).Error(fieldErr(sandbox.FieldACPBridge))
					})
				})

				ui.Fieldset("Clock Policy", func() {
					field("Timezone", sandbox.FieldTimezone, timezoneHelp, func() {
						ui.Combobox(d.timezone, func() []string { return timezoneChoices(d.timezone.Get()) }).
							Key("timezone").Style(s.Grow(1))
					})
					ui.Show(func() bool { return d.timezone.Get() == timezoneOfExit }, func() {
						field("Timezone probe", sandbox.FieldTimezoneProbeURL, "An HTTPS endpoint that answers with the IANA timezone of the caller's address.", func() {
							ui.TextInput(d.timezoneProbeURL).Placeholder("https://").
								Key("timezone-probe").Label("Timezone probe URL").Style(s.Grow(1))
						})
					})
				})

				ui.Fieldset("Resources", func() {
					field("CPUs", sandbox.FieldCPUs, "", func() {
						resourceInput("cpus", d.cpus, 1, 64)
					})
					field("Memory (GB)", sandbox.FieldMemory, "Includes /dev/shm. Home (/workspace) uses the VM’s disk, has no separate size limit and survives stops. /tmp also uses disk and clears on stop.", func() {
						resourceInput("memory", d.memoryGB, 1, 256)
					})
					field("/dev/shm (GB)", sandbox.FieldShm, shmHelp, func() {
						resourceInput("shm", d.shmGB, sandbox.MinShmMB/mbPerGB, 64)
					})
				})

				if len(d.packs) > 0 {
					ui.Fieldset("Capability Packs", func() {
						ui.Field("Enabled", func() {
							ui.Column().Style(s.Gap(t.Space(1))).Children(func() {
								for _, p := range d.packs {
									row(p.manifest.Title, packNote(p.manifest), s.Center, func() {
										ui.Checkbox(p.enabled, p.manifest.Title).Key("pack-" + p.manifest.Name)
									})
								}
							})
						}).Error(fieldErr(sandbox.FieldPacks))
					})
				}

				ui.Field("", func() {
					ui.Row().Style(s.Gap(t.Space(2.5)), s.Align(s.Center)).Children(func() {
						ui.PrimaryButton("Save").Key("save").OnClick(func() { v.save() })
						ui.Dynamic(func() {
							v.d.rev.Get()
							switch {
							case len(v.errs) > 0:
								ui.Text("Not saved: see the fields marked above.").Style(s.TextColor(t.Danger))
							case v.saved && v.d.saveProblem == "" && running(v.status.State):
								ui.Text("Saved. Restart or click Check to apply.").Style(s.TextColor(t.TextMuted))
							case v.saved && v.d.saveProblem == "":
								ui.Text("Saved.").Style(s.TextColor(t.TextMuted))
							}
						})
					})
				})
			})
		})
	})
}

// checkLine is the first line of a part that the app can try: a tick
// once it holds and a ring until then, what the app has to say of it,
// and after it what controls builds.
func checkLine(row formRow, holds func() bool, says func() string, controls func()) {
	t := windowTheme
	ui.Field("", func() {
		row("", "", s.Center, func() {
			ui.Show(holds,
				func() { glyphCheck.view(t.Success, glyphCell).Label("Gate open") },
				func() { stateGlyphs[sandbox.StateStopped].view(t.TextMuted, glyphCell).Label("Not verified") },
			)
			ui.Text(says).Key("gate-status").Style(s.FontSize(textSmall), s.TextColor(t.TextMuted), s.Grow(1), s.Shrink(1))
			controls()
		})
	})
}

// networkCheck is the first line of the network: what the sandbox's gate
// says of it now, in the app's own words, and Check, which saves the
// Setup and starts the sandbox to find out, with the Setup still shown.
func (v *sandboxView) networkCheck(row formRow) {
	t := windowTheme
	checkLine(row,
		func() bool {
			v.d.rev.Get()
			holds, _ := v.networkLine()
			return holds
		},
		func() string {
			v.d.rev.Get()
			_, says := v.networkLine()
			return says
		},
		func() {
			tip := "Save Setup and start sandbox to test its gate"
			glyphButtonIn("check", glyphCheck, "Check", tip, t.Accent).
				Disabled(func() bool { v.d.rev.Get(); return v.busy }).
				OnClick(func() { v.d.check(v.id) })
		},
	)
}

// heldSays is what the app says of a gate that is locked while its Hold
// lasts.
const heldSays = "holding existing connections · outbound sends waiting · new connections blocked"

// networkLine is whether the sandbox's network is as required now, and
// what the app says of it: what its gate does.
func (v *sandboxView) networkLine() (holds bool, says string) {
	switch v.status.State {
	case sandbox.StateStarting:
		return false, "Starting…"
	case sandbox.StateGateOpen:
		says = v.status.String()
		if v.gate.Interface != "" {
			says += " · Interface " + v.gate.Interface
		}
		return true, says
	case sandbox.StateGateLocked:
		says = v.status.String()
		if v.gate.Held {
			says += " · " + heldSays
		}
		return false, says
	}
	return false, "Not checked yet. Click Check to start the sandbox and verify the gate."
}
