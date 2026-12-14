package dashboard

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
)

// What the form calls the choices of a config. The core's own names are
// identifiers; these are for reading.
var conditionLabels = map[sandbox.HostConditionKind]string{
	sandbox.WiFiSSID: "Wi-Fi network is",
}

// timezoneOfExit is what the form calls the timezone that is taken from
// the exit address, the first of the timezones it offers.
const timezoneOfExit = "Match exit address"

// timezoneChoices are the timezones the form offers a sandbox that holds
// this one: that of the exit address, the core's, and the one held where
// it is none of them, so that it shows as what it is.
func timezoneChoices(held string) []string {
	choices := append([]string{timezoneOfExit}, sandbox.Timezones...)
	if held != "" && !slices.Contains(choices, held) {
		choices = append(choices, held)
	}
	return choices
}

// What a row of the Allowed Interfaces offers to expect of the exit
// address there, in the order it offers them.
const (
	expectListed         = "Listed addresses"
	expectAny            = "Any exit address"
	expectAnyButPhysical = "Any non-physical"
	expectPhysical       = "Physical only"
)

var expectations = []string{expectListed, expectAny, expectAnyButPhysical, expectPhysical}

const mbPerGB = 1024

// draft is a config as the form edits it: the text of each field, kept
// as typed until Save makes a config of it.
type draft struct {
	name *ui.Signal[string]

	// interfaces are the rows of the Allowed Interfaces, most preferred
	// first, and nextInterface the ID the next row gets.
	interfaces    *ui.Signal[[]*interfaceDraft]
	nextInterface int
	probeURLs     *ui.Signal[string] // one per line
	probePin      *ui.Signal[string]
	resolver      *ui.Signal[string]
	// hold is whether the sandbox's gate keeps a Hold.
	hold          *ui.Signal[bool]
	conditions    *ui.Signal[[]*conditionDraft]
	nextCondition int

	// timezone is the timezone chosen, as the form offers it.
	timezone         *ui.Signal[string]
	timezoneProbeURL *ui.Signal[string]

	cpus, memoryGB, shmGB *ui.Signal[float64]

	packs []*packDraft
	// folderChoice is what the choice of the sandbox's Shared Folder
	// shows: a folder's name, or that it is given none, or that a new
	// one is named; and newFolder the name typed for a new one.
	folderChoice, newFolder *ui.Signal[string]
	// hostTools is whether the sandbox is given Host Tools, and hostGPU
	// and hostMacName what is added to their Wall. They are kept as set
	// while the sandbox is given no Shared Folder, and so has none.
	hostTools, hostGPU, hostMacName *ui.Signal[bool]
	// applications are the rows of the sandbox's Allowed Applications,
	// kept in the same way.
	applications    *ui.Signal[[]*applicationDraft]
	nextApplication int
	// acpBridge is whether the sandbox is given an ACP Bridge, kept in
	// the same way: its agent works in the Shared Folder.
	acpBridge *ui.Signal[bool]
}

// interfaceDraft is one row of the Allowed Interfaces. Its ID is its
// own for as long as the form lives: a row that is moved keeps what was
// typed in it.
type interfaceDraft struct {
	id   int
	name *ui.Signal[string]
	// choice is what the row's choice among this Mac's Interfaces shows:
	// the label of the one named.
	choice *ui.Signal[string]
	// expect is which of the expectations the row has.
	expect *ui.Signal[string]
	// exits are the expected exit addresses, apart by commas or spaces.
	// They are kept as typed whatever the row expects, and are the
	// Interface's only while it expects these addresses.
	exits *ui.Signal[string]
	// standIns is whether names are answered with stand-in addresses
	// there.
	standIns *ui.Signal[bool]
}

func makeInterfaceDraft(id int, ifc sandbox.AllowedInterface) *interfaceDraft {
	expect := expectListed
	switch {
	case ifc.PhysicalExitAddress:
		expect = expectPhysical
	case ifc.AnyExitAddressButPhysical:
		expect = expectAnyButPhysical
	case ifc.AnyExitAddress:
		expect = expectAny
	}
	return &interfaceDraft{
		id:       id,
		name:     ui.NewSignal(ifc.Name),
		choice:   ui.NewSignal(chooseInterface),
		expect:   ui.NewSignal(expect),
		exits:    ui.NewSignal(strings.Join(ifc.ExpectedExitAddresses, ", ")),
		standIns: ui.NewSignal(ifc.StandInAddresses),
	}
}

// addInterface adds a row to the Allowed Interfaces, the least preferred.
func (d *draft) addInterface(ifc sandbox.AllowedInterface) {
	d.nextInterface++
	row := makeInterfaceDraft(d.nextInterface, ifc)
	d.interfaces.Set(append(slices.Clone(d.interfaces.Peek()), row))
}

type conditionDraft struct {
	id    int
	kind  *ui.Signal[string]
	value *ui.Signal[string]
}

func makeConditionDraft(id int, kind, value string) *conditionDraft {
	return &conditionDraft{
		id:    id,
		kind:  ui.NewSignal(kind),
		value: ui.NewSignal(value),
	}
}

func (d *draft) addCondition(kind, value string) {
	d.nextCondition++
	row := makeConditionDraft(d.nextCondition, kind, value)
	d.conditions.Set(append(slices.Clone(d.conditions.Peek()), row))
}

// applicationDraft is one row of the Allowed Applications: the name of
// a folder of /Applications.
type applicationDraft struct {
	id   int
	name *ui.Signal[string]
}

func makeApplicationDraft(id int, name string) *applicationDraft {
	return &applicationDraft{
		id:   id,
		name: ui.NewSignal(name),
	}
}

func (d *draft) addApplication(name string) {
	d.nextApplication++
	row := makeApplicationDraft(d.nextApplication, name)
	d.applications.Set(append(slices.Clone(d.applications.Peek()), row))
}

type packDraft struct {
	manifest pack.Manifest
	enabled  *ui.Signal[bool]
}

func newDraft(cfg sandbox.Config, packs []pack.Manifest) *draft {
	tz := cfg.Clock.Timezone
	if tz == sandbox.TimezoneAuto {
		tz = timezoneOfExit
	}
	folder := cfg.SharedFolder
	if folder == "" {
		folder = sharedFolderNone
	}
	var ifcs []*interfaceDraft
	for _, ifc := range cfg.AllowedInterfaces {
		ifcs = append(ifcs, makeInterfaceDraft(len(ifcs)+1, ifc))
	}
	// A sandbox with none yet has a row to choose the first one in.
	if len(ifcs) == 0 {
		ifcs = append(ifcs, makeInterfaceDraft(1, sandbox.AllowedInterface{}))
	}
	var conds []*conditionDraft
	for _, h := range cfg.HostConditions {
		conds = append(conds, makeConditionDraft(len(conds)+1, conditionLabels[h.Kind], h.Value))
	}
	var apps []*applicationDraft
	for _, name := range cfg.HostTools.Applications {
		apps = append(apps, makeApplicationDraft(len(apps)+1, name))
	}
	d := &draft{
		name:             ui.NewSignal(cfg.Name),
		interfaces:       ui.NewSignalFunc(ifcs, slices.Equal),
		nextInterface:    len(ifcs),
		probeURLs:        ui.NewSignal(strings.Join(cfg.Gate.ProbeURLs, "\n")),
		probePin:         ui.NewSignal(cfg.Gate.ProbePin),
		resolver:         ui.NewSignal(cfg.Gate.Resolver),
		hold:             ui.NewSignal(cfg.Gate.Hold),
		conditions:       ui.NewSignalFunc(conds, slices.Equal),
		nextCondition:    len(conds),
		timezone:         ui.NewSignal(tz),
		timezoneProbeURL: ui.NewSignal(cfg.Clock.TimezoneProbeURL),
		cpus:             ui.NewSignal(cfg.Resources.CPUs),
		memoryGB:         ui.NewSignal(float64(cfg.Resources.MemoryMB) / mbPerGB),
		shmGB:            ui.NewSignal(float64(cfg.Resources.ShmMB) / mbPerGB),
		folderChoice:     ui.NewSignal(folder),
		newFolder:        ui.NewSignal(""),
		hostTools:        ui.NewSignal(cfg.HostTools.Enabled),
		hostGPU:          ui.NewSignal(cfg.HostTools.GPU),
		hostMacName:      ui.NewSignal(cfg.HostTools.MacName),
		applications:     ui.NewSignalFunc(apps, slices.Equal),
		nextApplication:  len(apps),
		acpBridge:        ui.NewSignal(cfg.ACPBridge),
	}
	enabled := map[string]bool{}
	for _, name := range cfg.Packs {
		enabled[name] = true
	}
	known := make(map[string]bool, len(packs))
	for _, m := range packs {
		known[m.Name] = true
		d.packs = append(d.packs, &packDraft{manifest: m, enabled: ui.NewSignal(enabled[m.Name])})
	}
	for _, name := range cfg.Packs {
		if name == "" || known[name] {
			continue
		}
		known[name] = true
		d.packs = append(d.packs, &packDraft{manifest: pack.Manifest{Name: name, Title: name}, enabled: ui.NewSignal(true)})
	}
	return d
}

// lines splits a field of one value per line.
func lines(s string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// labelsOf lists the labels of choices, in the order the core lists the
// choices.
func labelsOf[K comparable](keys []K, labels map[K]string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = labels[k]
	}
	return out
}

// keyOf finds the key a label stands for.
func keyOf[K comparable](labels map[K]string, label string) K {
	for k, l := range labels {
		if l == label {
			return k
		}
	}
	var zero K
	return zero
}

// config makes a config of the draft, keeping the identity of base. It
// returns what could not be read as typed; the config's own validation
// comes after.
func (d *draft) config(base sandbox.Config) (sandbox.Config, []sandbox.FieldError) {
	var errs []sandbox.FieldError
	cfg := base
	cfg.Name = strings.TrimSpace(d.name.Peek())
	cfg.AllowedInterfaces = nil
	for _, row := range d.interfaces.Peek() {
		ifc := sandbox.AllowedInterface{Name: strings.TrimSpace(row.name.Peek())}
		switch row.expect.Peek() {
		case expectAny:
			ifc.AnyExitAddress = true
		case expectAnyButPhysical:
			ifc.AnyExitAddressButPhysical = true
		case expectPhysical:
			ifc.PhysicalExitAddress = true
		default:
			ifc.ExpectedExitAddresses = exitsOf(row.exits.Peek())
		}
		// A row nothing was typed in is no Interface.
		if ifc.Name == "" && ifc.Expectations() == 0 {
			continue
		}
		ifc.StandInAddresses = row.standIns.Peek()
		cfg.AllowedInterfaces = append(cfg.AllowedInterfaces, ifc)
	}
	cfg.Gate = sandbox.GateConfig{
		ProbeURLs: lines(d.probeURLs.Peek()),
		ProbePin:  strings.TrimSpace(d.probePin.Peek()),
		Resolver:  strings.TrimSpace(d.resolver.Peek()),
		Hold:      d.hold.Peek(),
	}
	cfg.HostConditions = nil
	for _, h := range d.conditions.Peek() {
		cfg.HostConditions = append(cfg.HostConditions, sandbox.HostCondition{
			Kind:  keyOf(conditionLabels, h.kind.Peek()),
			Value: strings.TrimSpace(h.value.Peek()),
		})
	}

	tz := d.timezone.Peek()
	cfg.Clock = sandbox.ClockPolicy{Timezone: tz, TimezoneProbeURL: strings.TrimSpace(d.timezoneProbeURL.Peek())}
	if tz == timezoneOfExit {
		cfg.Clock.Timezone = sandbox.TimezoneAuto
	}

	cfg.Resources = sandbox.Resources{
		CPUs:     d.cpus.Peek(),
		MemoryMB: int(math.Round(d.memoryGB.Peek() * mbPerGB)),
		ShmMB:    int(math.Round(d.shmGB.Peek() * mbPerGB)),
	}
	cfg.Packs = nil
	for _, p := range d.packs {
		if p.enabled.Peek() {
			cfg.Packs = append(cfg.Packs, p.manifest.Name)
		}
	}
	cfg.SharedFolder = d.sharedFolderPeek()
	if d.folderChoice.Peek() == sharedFolderNew && cfg.SharedFolder == "" {
		errs = append(errs, sandbox.FieldError{Field: sandbox.FieldSharedFolder, Message: "Name the new Shared Folder, or choose " + sharedFolderNone})
	}
	// Host Tools run in the Shared Folder: a sandbox that is given none
	// has no Host Tools, and what is added to their Wall is added only
	// where there are some.
	cfg.HostTools = sandbox.HostTools{}
	if cfg.SharedFolder != "" && d.hostTools.Peek() {
		cfg.HostTools = sandbox.HostTools{Enabled: true, GPU: d.hostGPU.Peek(), MacName: d.hostMacName.Peek()}
		for _, application := range d.applications.Peek() {
			cfg.HostTools.Applications = append(cfg.HostTools.Applications, application.name.Peek())
		}
	}
	// An ACP Bridge's agent works in the Shared Folder too.
	cfg.ACPBridge = cfg.SharedFolder != "" && d.acpBridge.Peek()
	return cfg, errs
}

// errorOn joins the errors on a field, for the field to show.
func errorOn(errs []sandbox.FieldError, field sandbox.Field) string {
	var messages []string
	for _, e := range errs {
		if e.Field == field {
			messages = append(messages, e.Message)
		}
	}
	return strings.Join(messages, " ")
}

// save makes a config of the draft and, when nothing is wrong with it,
// replaces the sandbox's saved config. It says whether it did.
func (v *sandboxView) save() bool {
	cfg := v.d.config(v.id)
	if cfg == nil {
		return false
	}
	next, errs := v.draft.config(*cfg)
	if len(errs) == 0 {
		errs = append(v.d.backend.Validate(next), v.d.nameErrors(next)...)
		if v.draft.folderChoice.Peek() == sharedFolderNew && next.SharedFolder != "" &&
			slices.ContainsFunc(v.d.sharedFolderNames(), func(name string) bool { return strings.EqualFold(name, next.SharedFolder) }) {
			errs = append(errs, sandbox.FieldError{
				Field:   sandbox.FieldSharedFolder,
				Message: fmt.Sprintf("Shared Folder %q already exists. Select it from the list to share it.", next.SharedFolder),
			})
		}
	}
	v.errs, v.saved, v.pendingSave = errs, false, 0
	if len(errs) > 0 {
		v.d.touch()
		return false
	}
	*cfg = next
	// A new folder that was saved is one of those there are from here on.
	if v.draft.folderChoice.Peek() == sharedFolderNew {
		v.draft.folderChoice.Set(next.SharedFolder)
		v.draft.newFolder.Set("")
	}
	v.pendingSave = v.d.save()
	v.d.touch()
	return true
}

// chooseInterface is what an Interface row shows before one is chosen.
const chooseInterface = "Choose…"

// interfaceLabel is how the form names one of this Mac's Interfaces:
// what the system calls it, where it has a title, then its name. Its
// address on its own network says nothing of where it leads, and is not
// shown.
func interfaceLabel(ifc Interface) string {
	if ifc.Title == "" {
		return ifc.Name
	}
	return ifc.Title + " · " + ifc.Name
}

// interfaceOptions returns the select labels, label-to-name map, and the
// label of currentName (empty when currentName is empty).
func interfaceOptions(offered []Interface, currentName string) (labels []string, names map[string]string, held string) {
	names = make(map[string]string, len(offered)+1)
	labels = make([]string, 0, len(offered)+1)
	for _, opt := range offered {
		label := interfaceLabel(opt)
		names[label] = opt.Name
		labels = append(labels, label)
		if opt.Name == currentName {
			held = label
		}
	}
	if held == "" && currentName != "" {
		held = currentName + " (offline)"
		names[held] = currentName
		labels = append(labels, held)
	}
	return labels, names, held
}

// interfacesField edits the Allowed Interfaces in priority order.
func (v *sandboxView) interfacesField(row formRow) {
	t := windowTheme
	d := v.draft
	ui.Field("Interfaces", func() {
		ui.Column().Style(s.Gap(t.Space(2))).Children(func() {
			ui.For(d.interfaces, func(ifc *interfaceDraft) int { return ifc.id }, func(ifc *interfaceDraft) {
				id := fmt.Sprint(ifc.id)
				index := func() int { return slices.Index(d.interfaces.Get(), ifc) }
				num := func() string { return fmt.Sprint(index() + 1) }

				// Keep the displayed label (ifc.choice) and underlying
				// interface name (ifc.name) in sync as either changes or as
				// this Mac's interfaces change.
				type syncKey struct {
					name   string
					choice string
					rev    uint64
				}
				initialized := false
				ui.Watch(func() syncKey {
					return syncKey{name: ifc.name.Get(), choice: ifc.choice.Get(), rev: v.d.rev.Get()}
				}, func(now, prev syncKey) {
					_, names, held := interfaceOptions(v.d.backend.Interfaces(), now.name)
					if initialized && now.choice != prev.choice {
						if name, ok := names[now.choice]; ok && name != now.name {
							ifc.name.Set(name)
							return
						}
					}
					initialized = true
					want := held
					if want == "" {
						want = chooseInterface
					}
					if now.choice != want {
						ifc.choice.Set(want)
					}
				})

				ui.Column().Key("interface-" + id).Style(s.Gap(t.Space(1.5))).Children(func() {
					row("", "", s.Center, func() {
						ui.Select(ifc.choice, func() []string {
							labels, _, _ := interfaceOptions(v.d.backend.Interfaces(), ifc.name.Peek())
							return labels
						}).Key("interface-name-" + id).
							Label(func() string { return "Interface " + num() }).
							Style(s.Grow(1), s.Shrink(1))
						glyphButton("interface-up-"+id, glyphUp, func() string { return "Move Interface " + num() + " up" }).
							Disabled(func() bool { return index() <= 0 }).
							OnClick(func() {
								list := slices.Clone(d.interfaces.Peek())
								if i := slices.Index(list, ifc); i > 0 {
									list[i-1], list[i] = list[i], list[i-1]
									d.interfaces.Set(list)
								}
							})
						glyphButton("interface-remove-"+id, glyphRemove, func() string { return "Remove Interface " + num() }).
							OnClick(func() {
								list := slices.DeleteFunc(slices.Clone(d.interfaces.Peek()), func(other *interfaceDraft) bool { return other == ifc })
								d.interfaces.Set(list)
							})
					})
					// What is expected of the exit address there, and the
					// addresses where addresses are. What was typed is kept
					// while the row expects something else, and is not
					// shown then.
					row("", "", s.Center, func() {
						ui.Select(ifc.expect, expectations).Key("interface-expect-" + id).
							Label(func() string { return "Expected exit address for Interface " + num() }).
							Style(s.Dynamic(func() s.Attr {
								if ifc.expect.Get() != expectListed {
									return s.Grow(1)
								}
								return s.Of(s.Width(fieldChoice), s.NoShrink(true))
							}))
						ui.Show(func() bool { return ifc.expect.Get() == expectListed }, func() {
							v.exitsField(ifc, "interface-exits-"+id, func() string {
								return "Expected exit addresses for Interface " + num()
							})
						})
					})
					// Whether names are answered with stand-in addresses
					// there: what it means is behind the row's glyph.
					row(func() string { return standInsAbout + " for Interface " + num() }, standInsHelp, s.Center, func() {
						ui.Checkbox(ifc.standIns, standInsLabel).Key("interface-stand-ins-" + id).
							Label(func() string { return standInsAbout + " for Interface " + num() })
					})
				})
			})
			row("Interfaces", interfacesHelp, s.Center, func() {
				glyphButton("interface-add", glyphAdd, "Add Interface").OnClick(func() {
					d.addInterface(sandbox.AllowedInterface{})
				})
			})
		})
	}).Error(func() string { v.d.rev.Get(); return errorOn(v.errs, sandbox.FieldAllowedInterfaces) })
}

// exitSeparator is whether a character stands between two of the exit
// addresses typed in a row.
func exitSeparator(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }

// exitsOf are the exit addresses typed in a row, apart by commas or
// spaces.
func exitsOf(typed string) []string { return strings.FieldsFunc(typed, exitSeparator) }

func splitExits(typed string, typing bool) (listed []string, partial string) {
	listed = exitsOf(typed)
	if n := len(listed); typing && n > 0 && !exitSeparator(rune(typed[len(typed)-1])) {
		listed, partial = listed[:n-1], listed[n-1]
	}
	return listed, partial
}

// maxSeenExits is how many of the exit addresses seen at one Interface
// are kept to offer: the latest.
const maxSeenExits = 8

// sawExit takes note of an exit address the sandbox's gate saw at an
// Interface, for the Setup to offer among the addresses expected there:
// what its probe answered, expected or not. Only what a config may
// expect is kept, a public IPv4 address.
func (v *sandboxView) sawExit(iface, address string) {
	if iface == "" {
		return
	}
	if _, err := sandbox.ParsePublicIPv4(address); err != nil {
		return
	}
	seen := slices.DeleteFunc(v.seenExits[iface], func(a string) bool { return a == address })
	seen = slices.Insert(seen, 0, address)
	v.seenExits[iface] = seen[:min(len(seen), maxSeenExits)]
}

// seenByGate is what stands over the exit addresses a row offers.
const seenByGate = "Recently seen by this gate"

func (v *sandboxView) offeredExits(ifcName, typed string, typing bool) (listed, offered []string) {
	var partial string
	listed, partial = splitExits(typed, typing)
	for _, address := range v.seenExits[ifcName] {
		if !slices.Contains(listed, address) && address != partial && strings.HasPrefix(address, partial) {
			offered = append(offered, address)
		}
	}
	return listed, offered
}

// exitsField is the field of the exit addresses expected at an
// Interface: they are typed there, and the ones the sandbox's own gate
// saw at that Interface are offered under it, to take instead. A click
// in the field shows those not yet listed; while an address is typed,
// those that begin as it does.
func (v *sandboxView) exitsField(ifc *interfaceDraft, key string, label func() string) {
	t := windowTheme
	cb := ui.ComboboxBase(ifc.exits)
	var took bool
	ui.Watch(ifc.exits.Get, func(string, string) {
		if took {
			took = false
			cb.Close()
		}
	})
	cb.Input.Placeholder("e.g. 203.0.113.7").
		OnSubmit(func() {
			if !cb.Open() || !cb.Filtering() {
				return
			}
			listed, offered := v.offeredExits(ifc.name.Peek(), ifc.exits.Peek(), true)
			if len(offered) == 0 {
				return
			}
			full := strings.Join(append(slices.Clone(listed), offered[0]), ", ")
			took = true
			cb.Input.ReplaceText(0, math.MaxInt, full)
		}).
		Key(key).
		Label(label).
		Style(
			s.Padding(t.Space(1.5), t.Space(2.5)),
			s.Radius(t.Radius),
			s.Background(t.Surface),
			s.BorderWidth(1), s.BorderColor(t.Border),
			s.Focused(s.BorderColor(t.Accent)),
			s.Grow(1),
		)
	cb.Popup(func(panel ui.Element) {
		panel.Style(
			s.Margin(t.Space(1), 0, 0, 0),
			s.Padding(t.Space(1)),
			s.Radius(t.Radius+2),
			s.Background(t.Background),
			s.BorderWidth(1), s.BorderColor(t.Border),
		)
		ui.Dynamic(func() {
			v.d.rev.Get()
			listed, offered := v.offeredExits(ifc.name.Get(), ifc.exits.Get(), cb.Filtering())
			if len(offered) == 0 {
				return
			}
			ui.Text(seenByGate).Style(s.FontSize(textSmall), s.TextColor(t.TextMuted), s.Padding(t.Space(1), t.Space(2.5)))
			for _, address := range offered {
				full := strings.Join(append(slices.Clone(listed), address), ", ")
				cb.Item(full).Style(
					s.Padding(t.Space(1.5), t.Space(2.5)),
					s.Radius(t.Radius),
					s.Checked(s.Background(t.Accent), s.TextColor(t.AccentText)),
				).Children(func() {
					ui.Text(address).Style(s.SingleLine(true))
				})
			}
		})
	})
}

// interfacesHelp explains priority and exit address matching.
const interfacesHelp = "List Allowed Interfaces in priority order. The sandbox uses the first Interface that is up with an address. Its gate opens only if the probe matches. Choose listed public IPv4 addresses, any exit address, any non-physical exit address, or physical only. The last two rules also probe Wi-Fi and Ethernet and lock the gate while physical exit addresses are unknown. The menu lists Interfaces that are up."

// What an Interface row says of stand-in addresses: the words beside
// its switch, what the switch and its glyph are called for whoever does
// not see them, and what there is to know of it.
const (
	standInsLabel = "Allow stand-in addresses (198.18.0.0/15)"
	standInsAbout = "Stand-in addresses"
	standInsHelp  = "For tunnels that answer DNS with 198.18.0.0/15 stand-in addresses. Sandboxes normally reach only public addresses. This allows stand-ins only while using this Interface. This Mac’s own address in the range stays blocked. The tunnel routes by hostname, so names mapped to this Mac or your LAN can reach them."
)

// holdHelp is what there is to know of a Hold.
var holdHelp = fmt.Sprintf("Without Hold, the gate locks %g seconds after the last probe with an expected answer was sent and cuts connections. With Hold, the lease can expire sooner (about two seconds after an answer with three probe URLs). Connections survive up to %g seconds from that probe. Incoming data arrives, outbound sends wait, and new connections and DNS lookups are blocked. TCP acknowledgments can expose a changed exit address. An unexpected exit address or any other lock reason ends Hold immediately.", sandbox.LeaseDuration.Seconds(), sandbox.HoldDuration.Seconds())

// timezoneHelp is what there is to know of a sandbox's clock.
const timezoneHelp = "The sandbox uses this Mac’s clock. Type a city to find its timezone. Match exit address sets the timezone at startup and keeps it if the Interface changes."

// shmHelp is what there is to know of a workstation's /dev/shm.
var shmHelp = fmt.Sprintf("Chromium and 3D engines use shared memory for pages and frames and can crash with less than %d GB. It counts against the sandbox's memory and clears when the sandbox stops. Allow at least 512 MB more memory than /dev/shm.", sandbox.MinShmMB/mbPerGB)

// resourceInput edits a numeric resource bound between lo and hi, stepped
// by 1 with Up/Down or −/+, while preserving fractional values until changed.
func resourceInput(key string, value *ui.Signal[float64], lo, hi float64) {
	t := windowTheme
	format := func(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }
	clamp := func(v float64) float64 { return min(max(v, lo), hi) }
	shown := value.Peek()
	text := ui.NewSignal(format(shown))
	stepBy := func(delta float64) {
		v := clamp(value.Peek() + delta)
		shown = v
		value.Set(v)
		text.Set(format(v))
	}
	ui.Row().Key(key).Style(s.Gap(t.Space(1)), s.Align(s.Center), s.NoShrink(true)).
		OnKey(func(k ui.KeyEvent) bool {
			switch {
			case k.Key == ui.KeyUp && k.Mods == 0:
				stepBy(1)
			case k.Key == ui.KeyDown && k.Mods == 0:
				stepBy(-1)
			default:
				return false
			}
			return true
		}).
		Children(func() {
			ui.TextInput(text).Style(s.Width(fieldNarrow), s.MinWidth(0)).
				OnFocus(func(in bool) {
					if !in {
						text.Set(format(value.Peek()))
					}
				})
			ui.Watch(text.Get, func(raw, _ string) {
				raw = strings.TrimSpace(raw)
				if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= lo && v <= hi {
					if v != value.Peek() {
						shown = v
						value.Set(v)
					}
				}
			})
			ui.Watch(value.Get, func(v, _ float64) {
				if v != shown {
					shown = v
					text.Set(format(v))
				}
			})
			ui.Button("−").Label("Decrease").Style(s.Padding(t.Space(1), t.Space(2))).
				Disabled(func() bool { return value.Get() <= lo }).
				OnClick(func() { stepBy(-1) })
			ui.Button("+").Label("Increase").Style(s.Padding(t.Space(1), t.Space(2))).
				Disabled(func() bool { return value.Get() >= hi }).
				OnClick(func() { stepBy(1) })
		})
}

// What the choice of a sandbox's Shared Folder offers besides the
// folders there are. Neither is a folder's name: a name has no capital
// and no space.
const (
	sharedFolderNone = "None"
	sharedFolderNew  = "New folder…"
)

// sharedFolder is the name of the Shared Folder the draft gives the
// sandbox, empty for none: the one chosen, or the one typed for a new
// one. Calling it inside a reactive binding subscribes to folderChoice
// and newFolder.
func (d *draft) sharedFolder() string {
	switch choice := d.folderChoice.Get(); choice {
	case sharedFolderNone:
		return ""
	case sharedFolderNew:
		return strings.TrimSpace(d.newFolder.Get())
	default:
		return choice
	}
}

func (d *draft) sharedFolderPeek() string {
	switch choice := d.folderChoice.Peek(); choice {
	case sharedFolderNone:
		return ""
	case sharedFolderNew:
		return strings.TrimSpace(d.newFolder.Peek())
	default:
		return choice
	}
}

// sharedFolderField is the choice of the sandbox's Shared Folder: none,
// one of those there are, or a new one, whose name is then asked under
// the choice.
func (v *sandboxView) sharedFolderField(row formRow) {
	t := windowTheme
	d := v.draft
	ui.Field(sharedFolderField, func() {
		ui.Column().Style(s.Gap(t.Space(1.5))).Children(func() {
			row(sharedFolderField, func() string {
				v.d.rev.Get()
				return sharedFolderHelp(v.d.backend.Runtime().SharedFolderRoot)
			}, s.Center, func() {
				ui.Select(d.folderChoice, func() []string {
					names := v.d.sharedFolderNames()
					choices := append([]string{sharedFolderNone}, names...)
					// The one the draft holds is offered though it is there no longer.
					choice := d.folderChoice.Peek()
					if d.sharedFolderPeek() != "" && choice != sharedFolderNew && !slices.Contains(names, choice) {
						choices = append(choices, choice)
					}
					return append(choices, sharedFolderNew)
				}).Key("shared-folder").Label(sharedFolderChoice).Style(s.Grow(1))
			})
			ui.Show(func() bool { return d.folderChoice.Get() == sharedFolderNew }, func() {
				row("", "", s.Center, func() {
					ui.TextInput(d.newFolder).Placeholder("research").
						Key("shared-folder-new").Label(newSharedFolderName).AutoFocus().Style(s.Grow(1))
				})
			})
		})
	}).Error(func() string { v.d.rev.Get(); return errorOn(v.errs, sandbox.FieldSharedFolder) })
}

// allowedApplicationRows are the sandbox's Allowed Applications: what
// they are, with the control that adds a row while a folder of this
// Mac's /Applications is left to name; and under it a row for each, a
// choice among the folders that no other row holds, with the one it
// holds though it is there no longer.
func (v *sandboxView) allowedApplicationRows(row formRow) {
	d := v.draft
	v.d.maybeListApplications()
	held := func(apps []*applicationDraft, name string, but *applicationDraft, track bool) bool {
		for _, application := range apps {
			if application == but {
				continue
			}
			cur := application.name.Peek()
			if track {
				cur = application.name.Get()
			}
			if cur == name {
				return true
			}
		}
		return false
	}
	nextOffer := func(track bool) string {
		var offered []string
		var apps []*applicationDraft
		if track {
			offered = v.d.applications.Get()
			apps = d.applications.Get()
		} else {
			offered = v.d.applications.Peek()
			apps = d.applications.Peek()
		}
		for _, name := range offered {
			if !held(apps, name, nil, track) {
				return name
			}
		}
		return ""
	}
	row("Allowed Applications", allowedApplicationsHelp, s.Center, func() {
		ui.Text("Allowed Applications").Style(s.Grow(1))
		ui.Show(func() bool { return nextOffer(true) != "" }, func() {
			glyphButton("host-tools-application-add", glyphAdd, "Add Allowed Application").OnClick(func() {
				if next := nextOffer(false); next != "" {
					d.addApplication(next)
				}
			})
		})
	})
	ui.For(d.applications, func(application *applicationDraft) int { return application.id }, func(application *applicationDraft) {
		id := fmt.Sprint(application.id)
		num := func() string { return fmt.Sprint(slices.Index(d.applications.Get(), application) + 1) }
		row("", "", s.Center, func() {
			ui.Select(application.name, func() []string {
				offered := v.d.applications.Peek()
				apps := d.applications.Peek()
				choices := []string{}
				for _, name := range offered {
					if !held(apps, name, application, false) {
						choices = append(choices, name)
					}
				}
				cur := application.name.Peek()
				if !slices.Contains(choices, cur) {
					choices = append(choices, cur)
				}
				return choices
			}).Key("host-tools-application-" + id).
				Label(func() string { return "Allowed Application " + num() }).
				Style(s.Grow(1))
			glyphButton("host-tools-application-remove-"+id, glyphRemove, func() string { return "Remove Allowed Application " + num() }).
				OnClick(func() {
					list := slices.DeleteFunc(slices.Clone(d.applications.Peek()), func(other *applicationDraft) bool { return other == application })
					d.applications.Set(list)
				})
		})
	})
}

// sharedFolderHelp says what a Shared Folder is, where it lives and how
// sandboxes share it.
func sharedFolderHelp(root string) string {
	return "Select an existing Shared Folder or choose " + sharedFolderNew + " and enter a name. At startup the sandbox mounts " + root + "/<name> at " + sandbox.SharedFolderPath + ", beside its own Home at " + sandbox.HomePath + ". Sandboxes using this folder can read and write all its files. Host Tools run here. The folder stays until you delete it on its page."
}

// What there is to know of Host Tools, and of what a Setup adds to their
// Wall.
const (
	hostToolsHelp           = "Agents can run Mac programs with the macos MCP server’s run tool. Under the Host Tool Wall, programs read system software, Homebrew and Allowed Applications. They can write only in the Shared Folder and Host Tool Scratch. They have no access to personal files, network, other programs or windows. Agents can see installed Homebrew packages and the Mac model and chip. Writes can fill the disk. Inspect outputs before using them and avoid running them as programs."
	hostGPUHelp             = "Grants Host Tools access to the GPU, shader compiler and hardware video encoding and decoding through Metal and VideoToolbox. Blender requires this access. Other tools can use the CPU."
	allowedApplicationsHelp = "Select folders in /Applications that Host Tools may read and run. The Host Tool Wall hides unlisted applications, including whether they are installed. Xcode is optional. The command line tools work without it. Symlinks in /Applications are excluded."
	hostMacNameHelp         = "Lets Host Tools read this Mac’s name. uname, Python’s platform module, numpy, Blender and Swift need it. This Mac’s name often contains your name. You can change it in System Settings → Sharing."
)

// What the Setup says of a sandbox's ACP Bridge: the words beside its
// switch, what a control that copies its command is called, before the
// agent's name, and what there is to know of it.
const (
	acpBridgeLabel = "Allow ACP clients to run agents in this sandbox"
	copyCommandFor = "Copy Command for "
	acpBridgeHelp  = "ACP clients such as Zed can run agents in this Shared Folder. Install the agent and log in using a Terminal Session first. Claude Code and Codex also need claude-agent-acp and codex-acp respectively. Copy a command below and use it to start the agent from the client. Sessions outside this folder are refused. Agents cannot access client files, Mac terminals, client MCP servers or Mac paths outside the folder. No Pane shows these agents. Anything the client fetches or opens uses your Mac’s network directly. This folder contains agent-written files, including editor settings."
)

// packNote is the explanation behind a pack's info glyph.
func packNote(m pack.Manifest) string {
	return strings.TrimSpace(m.Description)
}
