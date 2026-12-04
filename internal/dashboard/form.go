package dashboard

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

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
	name string

	// interfaces are the rows of the Allowed Interfaces, most preferred
	// first, and nextInterface the ID the next row gets.
	interfaces    []*interfaceDraft
	nextInterface int
	probeURLs     string // one per line
	probePin      string
	resolver      string
	// hold is whether the sandbox's gate keeps a Hold.
	hold          bool
	conditions    []*conditionDraft
	nextCondition int

	// timezone is the timezone chosen, as the form offers it.
	timezone         string
	timezoneProbeURL string

	cpus, memoryGB, shmGB float64

	packs []*packDraft
	// folderChoice is what the choice of the sandbox's Shared Folder
	// shows: a folder's name, or that it is given none, or that a new
	// one is named; and newFolder the name typed for a new one.
	folderChoice, newFolder string
	// hostTools is whether the sandbox is given Host Tools, and hostGPU
	// and hostMacName what is added to their Wall. They are kept as set
	// while the sandbox is given no Shared Folder, and so has none.
	hostTools, hostGPU, hostMacName bool
	// applications are the rows of the sandbox's Allowed Applications,
	// kept in the same way.
	applications    []*applicationDraft
	nextApplication int
	// acpBridge is whether the sandbox is given an ACP Bridge, kept in
	// the same way: its agent works in the Shared Folder.
	acpBridge bool
}

// interfaceDraft is one row of the Allowed Interfaces. Its ID is its
// own for as long as the form lives: a row that is moved keeps what was
// typed in it.
type interfaceDraft struct {
	id   int
	name string
	// choice is what the row's choice among this Mac's Interfaces shows:
	// the label of the one named, as the form last built it.
	choice string
	// expect is which of the expectations the row has.
	expect string
	// exits are the expected exit addresses, apart by commas or spaces.
	// They are kept as typed whatever the row expects, and are the
	// Interface's only while it expects these addresses.
	exits string
	// typingExit is whether the last of them was being typed when the
	// form was last built: one that is taken then stands in its place.
	// exitTaken is whether one was taken then: the caret goes after it.
	typingExit, exitTaken bool
	// standIns is whether names are answered with stand-in addresses
	// there.
	standIns bool
}

// addInterface adds a row to the Allowed Interfaces, the least preferred.
func (d *draft) addInterface(ifc sandbox.AllowedInterface) {
	d.nextInterface++
	expect := expectListed
	switch {
	case ifc.PhysicalExitAddress:
		expect = expectPhysical
	case ifc.AnyExitAddressButPhysical:
		expect = expectAnyButPhysical
	case ifc.AnyExitAddress:
		expect = expectAny
	}
	d.interfaces = append(d.interfaces, &interfaceDraft{
		id:       d.nextInterface,
		name:     ifc.Name,
		expect:   expect,
		exits:    strings.Join(ifc.ExpectedExitAddresses, ", "),
		standIns: ifc.StandInAddresses,
	})
}

type conditionDraft struct {
	id    int
	kind  string
	value string
}

func (d *draft) addCondition(kind, value string) {
	d.nextCondition++
	d.conditions = append(d.conditions, &conditionDraft{id: d.nextCondition, kind: kind, value: value})
}

// applicationDraft is one row of the Allowed Applications: the name of
// a folder of /Applications.
type applicationDraft struct {
	id   int
	name string
}

func (d *draft) addApplication(name string) {
	d.nextApplication++
	d.applications = append(d.applications, &applicationDraft{id: d.nextApplication, name: name})
}

type packDraft struct {
	manifest pack.Manifest
	enabled  bool
}

func newDraft(cfg sandbox.Config, packs []pack.Manifest) *draft {
	d := &draft{
		name:             cfg.Name,
		probeURLs:        strings.Join(cfg.Gate.ProbeURLs, "\n"),
		probePin:         cfg.Gate.ProbePin,
		resolver:         cfg.Gate.Resolver,
		hold:             cfg.Gate.Hold,
		timezone:         cfg.Clock.Timezone,
		timezoneProbeURL: cfg.Clock.TimezoneProbeURL,
		cpus:             cfg.Resources.CPUs,
		memoryGB:         float64(cfg.Resources.MemoryMB) / mbPerGB,
		shmGB:            float64(cfg.Resources.ShmMB) / mbPerGB,
		folderChoice:     cfg.SharedFolder,
		hostTools:        cfg.HostTools.Enabled,
		hostGPU:          cfg.HostTools.GPU,
		hostMacName:      cfg.HostTools.MacName,
		acpBridge:        cfg.ACPBridge,
	}
	if cfg.Clock.Timezone == sandbox.TimezoneAuto {
		d.timezone = timezoneOfExit
	}
	if cfg.SharedFolder == "" {
		d.folderChoice = sharedFolderNone
	}
	for _, ifc := range cfg.AllowedInterfaces {
		d.addInterface(ifc)
	}
	// A sandbox with none yet has a row to choose the first one in.
	if len(d.interfaces) == 0 {
		d.addInterface(sandbox.AllowedInterface{})
	}
	for _, h := range cfg.HostConditions {
		d.addCondition(conditionLabels[h.Kind], h.Value)
	}
	for _, name := range cfg.HostTools.Applications {
		d.addApplication(name)
	}
	enabled := map[string]bool{}
	for _, name := range cfg.Packs {
		enabled[name] = true
	}
	for _, m := range packs {
		d.packs = append(d.packs, &packDraft{manifest: m, enabled: enabled[m.Name]})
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
	cfg.Name = strings.TrimSpace(d.name)
	cfg.AllowedInterfaces = nil
	for _, row := range d.interfaces {
		ifc := sandbox.AllowedInterface{Name: strings.TrimSpace(row.name)}
		switch row.expect {
		case expectAny:
			ifc.AnyExitAddress = true
		case expectAnyButPhysical:
			ifc.AnyExitAddressButPhysical = true
		case expectPhysical:
			ifc.PhysicalExitAddress = true
		default:
			ifc.ExpectedExitAddresses = exitsOf(row.exits)
		}
		// A row nothing was typed in is no Interface.
		if ifc.Name == "" && ifc.Expectations() == 0 {
			continue
		}
		ifc.StandInAddresses = row.standIns
		cfg.AllowedInterfaces = append(cfg.AllowedInterfaces, ifc)
	}
	cfg.Gate = sandbox.GateConfig{
		ProbeURLs: lines(d.probeURLs),
		ProbePin:  strings.TrimSpace(d.probePin),
		Resolver:  strings.TrimSpace(d.resolver),
		Hold:      d.hold,
	}
	cfg.HostConditions = nil
	for _, h := range d.conditions {
		cfg.HostConditions = append(cfg.HostConditions, sandbox.HostCondition{
			Kind:  keyOf(conditionLabels, h.kind),
			Value: strings.TrimSpace(h.value),
		})
	}

	cfg.Clock = sandbox.ClockPolicy{Timezone: d.timezone, TimezoneProbeURL: strings.TrimSpace(d.timezoneProbeURL)}
	if d.timezone == timezoneOfExit {
		cfg.Clock.Timezone = sandbox.TimezoneAuto
	}

	cfg.Resources = sandbox.Resources{CPUs: d.cpus, MemoryMB: int(math.Round(d.memoryGB * mbPerGB)), ShmMB: int(math.Round(d.shmGB * mbPerGB))}
	cfg.Packs = nil
	for _, p := range d.packs {
		if p.enabled {
			cfg.Packs = append(cfg.Packs, p.manifest.Name)
		}
	}
	cfg.SharedFolder = d.sharedFolder()
	if d.folderChoice == sharedFolderNew && cfg.SharedFolder == "" {
		errs = append(errs, sandbox.FieldError{Field: sandbox.FieldSharedFolder, Message: "Name the new Shared Folder, or choose " + sharedFolderNone})
	}
	// Host Tools run in the Shared Folder: a sandbox that is given none
	// has no Host Tools, and what is added to their Wall is added only
	// where there are some.
	cfg.HostTools = sandbox.HostTools{}
	if cfg.SharedFolder != "" && d.hostTools {
		cfg.HostTools = sandbox.HostTools{Enabled: true, GPU: d.hostGPU, MacName: d.hostMacName}
		for _, application := range d.applications {
			cfg.HostTools.Applications = append(cfg.HostTools.Applications, application.name)
		}
	}
	// An ACP Bridge's agent works in the Shared Folder too.
	cfg.ACPBridge = cfg.SharedFolder != "" && d.acpBridge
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
		if v.draft.folderChoice == sharedFolderNew && next.SharedFolder != "" &&
			slices.ContainsFunc(v.d.sharedFolderNames(), func(name string) bool { return strings.EqualFold(name, next.SharedFolder) }) {
			errs = append(errs, sandbox.FieldError{
				Field:   sandbox.FieldSharedFolder,
				Message: fmt.Sprintf("Shared Folder %q already exists. Select it from the list to share it.", next.SharedFolder),
			})
		}
	}
	v.errs, v.saved = errs, false
	if len(errs) > 0 {
		return false
	}
	*cfg = next
	v.saved = true
	// A new folder that was saved is one of those there are from here on.
	if v.draft.folderChoice == sharedFolderNew {
		v.draft.folderChoice, v.draft.newFolder = next.SharedFolder, ""
	}
	v.d.save()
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

// interfacesField edits the Allowed Interfaces in priority order.
func (v *sandboxView) interfacesField(c *ui.Context, row formRow) {
	t := c.Theme()
	d := v.draft
	offered := v.d.backend.Interfaces()
	ui.Field(c, "Interfaces", func() {
		ui.Column(c).Gap(t.Space(2)).Children(func() {
			for i, ifc := range d.interfaces {
				id, n := fmt.Sprint(ifc.id), fmt.Sprint(i+1)
				// What is offered: this Mac's Interfaces as they are now,
				// and the one this row holds where it is not among them.
				names, labels := map[string]string{}, make([]string, 0, len(offered)+1)
				held := ""
				for _, opt := range offered {
					label := interfaceLabel(opt)
					names[label], labels = opt.Name, append(labels, label)
					if opt.Name == ifc.name {
						held = label
					}
				}
				if held == "" && ifc.name != "" {
					held = ifc.name + " (offline)"
					names[held], labels = ifc.name, append(labels, held)
				}
				// What was chosen is the row's; before anything is, and
				// when its label changed, as when it came up or the system
				// gave its title, the row says what it holds.
				if name, chosen := names[ifc.choice]; chosen {
					ifc.name = name
				} else if ifc.choice = held; held == "" {
					ifc.choice = chooseInterface
				}
				ui.Column(c.Key("interface-" + id)).Gap(t.Space(1.5)).Children(func() {
					row("", "", ui.Center, func() {
						c.Key("interface-name-" + id)
						ui.Select(c, &ifc.choice, labels).Label("Interface " + n).Grow(1).Shrink(1)
						if glyphButton(c, "interface-up-"+id, glyphUp, "Move Interface "+n+" up").Disabled(i == 0).Clicked() {
							d.interfaces[i-1], d.interfaces[i] = d.interfaces[i], d.interfaces[i-1]
						}
						if glyphButton(c, "interface-remove-"+id, glyphRemove, "Remove Interface "+n).Clicked() {
							d.interfaces = append(d.interfaces[:i:i], d.interfaces[i+1:]...)
						}
					})
					// What is expected of the exit address there, and the
					// addresses where addresses are. What was typed is kept
					// while the row expects something else, and is not
					// shown then.
					row("", "", ui.Center, func() {
						c.Key("interface-expect-" + id)
						expect := ui.Select(c, &ifc.expect, expectations).Label("Expected exit address for Interface " + n)
						if ifc.expect != expectListed {
							expect.Grow(1)
							return
						}
						expect.Width(fieldChoice).Shrink(0)
						c.Key("interface-exits-" + id)
						v.exitsField(c, ifc, "Expected exit addresses for Interface "+n)
					})
					// Whether names are answered with stand-in addresses
					// there: what it means is behind the row's glyph.
					row(standInsAbout+" for Interface "+n, standInsHelp, ui.Center, func() {
						c.Key("interface-stand-ins-" + id)
						ui.Checkbox(c, &ifc.standIns, standInsLabel).Label(standInsAbout + " for Interface " + n)
					})
				})
			}
			row("Interfaces", interfacesHelp, ui.Center, func() {
				if glyphButton(c, "interface-add", glyphAdd, "Add Interface").Clicked() {
					d.addInterface(sandbox.AllowedInterface{})
				}
			})
		})
	}).Error(errorOn(v.errs, sandbox.FieldAllowedInterfaces))
}

// exitSeparator is whether a character stands between two of the exit
// addresses typed in a row.
func exitSeparator(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }

// exitsOf are the exit addresses typed in a row, apart by commas or
// spaces.
func exitsOf(typed string) []string { return strings.FieldsFunc(typed, exitSeparator) }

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

// exitsField is the field of the exit addresses expected at an
// Interface: they are typed there, and the ones the sandbox's own gate
// saw at that Interface are offered under it, to take instead. A click
// in the field shows those not yet listed; while an address is typed,
// those that begin as it does.
func (v *sandboxView) exitsField(c *ui.Context, ifc *interfaceDraft, label string) {
	t := c.Theme()
	cb := ui.ComboboxBase(c, &ifc.exits)
	in := cb.Input.Padding(t.Space(1.5), t.Space(2.5)).Radius(t.Radius).Background(t.Surface).Border(1, t.Border).
		Placeholder("e.g. 203.0.113.7").Label(label).Grow(1)
	if in.Focused() {
		in.Border(1, t.Accent)
	}
	// What is typed next stands after an address that was taken: the
	// field has the row's new text only now, a build later.
	if ifc.exitTaken {
		end := utf8.RuneCountInString(ifc.exits)
		in.SetTextSelection(end, end)
		ifc.exitTaken = false
	}
	// What is listed already, and what is being typed: the last of the
	// addresses, while nothing stands after it.
	split := func(typing bool) (listed []string, partial string) {
		listed = exitsOf(ifc.exits)
		if n := len(listed); typing && n > 0 && !exitSeparator(rune(ifc.exits[len(ifc.exits)-1])) {
			listed, partial = listed[:n-1], listed[n-1]
		}
		return listed, partial
	}
	listed, partial := split(cb.Filtering())
	var offered []string
	for _, address := range v.seenExits[ifc.name] {
		if !slices.Contains(listed, address) && address != partial && strings.HasPrefix(address, partial) {
			offered = append(offered, address)
		}
	}
	cb.Popup(func(panel ui.Element) {
		panel.Margin(t.Space(1), 0, 0, 0).Padding(t.Space(1)).Radius(t.Radius+2).Background(t.Background).Border(1, t.Border)
		if len(offered) == 0 {
			return
		}
		ui.Text(c, seenByGate).FontSize(textSmall).TextColor(t.TextMuted).Padding(t.Space(1), t.Space(2.5))
		for _, address := range offered {
			item := cb.Item(address).Padding(t.Space(1.5), t.Space(2.5)).Radius(t.Radius)
			if item.Highlighted() {
				item.Background(t.Accent).TextColor(t.AccentText)
			}
			item.Children(func() { ui.Text(c, address).SingleLine() })
		}
	})
	// One that is taken stands in the place of what was being typed, or
	// after the ones listed. Taking it ended the typing, so whether an
	// address was being typed is what the build before this one left.
	if taken, chosen := cb.Chosen(); chosen {
		listed, _ := split(ifc.typingExit)
		ifc.exits, ifc.exitTaken = strings.Join(append(slices.Clone(listed), taken), ", "), true
	}
	ifc.typingExit = cb.Filtering()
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

// What the choice of a sandbox's Shared Folder offers besides the
// folders there are. Neither is a folder's name: a name has no capital
// and no space.
const (
	sharedFolderNone = "None"
	sharedFolderNew  = "New folder…"
)

// sharedFolder is the name of the Shared Folder the draft gives the
// sandbox, empty for none: the one chosen, or the one typed for a new
// one.
func (d *draft) sharedFolder() string {
	switch d.folderChoice {
	case sharedFolderNone:
		return ""
	case sharedFolderNew:
		return strings.TrimSpace(d.newFolder)
	}
	return d.folderChoice
}

// sharedFolderField is the choice of the sandbox's Shared Folder: none,
// one of those there are, or a new one, whose name is then asked under
// the choice.
func (v *sandboxView) sharedFolderField(c *ui.Context, row formRow) {
	t := c.Theme()
	d := v.draft
	names := v.d.sharedFolderNames()
	choices := append([]string{sharedFolderNone}, names...)
	// The one the draft holds is offered though it is there no longer.
	if d.sharedFolder() != "" && d.folderChoice != sharedFolderNew && !slices.Contains(names, d.folderChoice) {
		choices = append(choices, d.folderChoice)
	}
	choices = append(choices, sharedFolderNew)
	ui.Field(c, sharedFolderField, func() {
		ui.Column(c).Gap(t.Space(1.5)).Children(func() {
			row(sharedFolderField, sharedFolderHelp(v.d.backend.Runtime().SharedFolderRoot), ui.Center, func() {
				c.Key("shared-folder")
				ui.Select(c, &d.folderChoice, choices).Label(sharedFolderChoice).Grow(1)
			})
			if d.folderChoice == sharedFolderNew {
				row("", "", ui.Center, func() {
					c.Key("shared-folder-new")
					ui.TextInput(c, &d.newFolder).Placeholder("research").Label(newSharedFolderName).AutoFocus().Grow(1)
				})
			}
		})
	}).Error(errorOn(v.errs, sandbox.FieldSharedFolder))
}

// allowedApplicationRows are the sandbox's Allowed Applications: what
// they are, with the control that adds a row while a folder of this
// Mac's /Applications is left to name; and under it a row for each, a
// choice among the folders that no other row holds, with the one it
// holds though it is there no longer.
func (v *sandboxView) allowedApplicationRows(c *ui.Context, row formRow) {
	d := v.draft
	if v.d.applicationsAt.IsZero() || time.Since(v.d.applicationsAt) >= applicationsEvery {
		v.d.listApplications()
	}
	offered := v.d.applications
	held := func(name string, but int) bool {
		for i, application := range d.applications {
			if i != but && application.name == name {
				return true
			}
		}
		return false
	}
	next := ""
	for _, name := range offered {
		if !held(name, -1) {
			next = name
			break
		}
	}
	row("Allowed Applications", allowedApplicationsHelp, ui.Center, func() {
		ui.Text(c, "Allowed Applications").Grow(1)
		if next != "" && glyphButton(c, "host-tools-application-add", glyphAdd, "Add Allowed Application").Clicked() {
			d.addApplication(next)
		}
	})
	for i, application := range d.applications {
		if application.id == 0 {
			d.nextApplication++
			application.id = d.nextApplication
		}
		id, n := fmt.Sprint(application.id), fmt.Sprint(i+1)
		choices := []string{}
		for _, name := range offered {
			if !held(name, i) {
				choices = append(choices, name)
			}
		}
		if !slices.Contains(choices, application.name) {
			choices = append(choices, application.name)
		}
		row("", "", ui.Center, func() {
			c.Key("host-tools-application-" + id)
			ui.Select(c, &application.name, choices).Label("Allowed Application " + n).Grow(1)
			if glyphButton(c, "host-tools-application-remove-"+id, glyphRemove, "Remove Allowed Application "+n).Clicked() {
				d.applications = append(d.applications[:i:i], d.applications[i+1:]...)
			}
		})
	}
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
