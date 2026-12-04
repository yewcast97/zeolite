package sandbox

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Field names a part of a Config, so that whoever shows a FieldError can
// put it beside the right control.
type Field string

const (
	FieldID                Field = "id"
	FieldName              Field = "name"
	FieldAllowedInterfaces Field = "allowedInterfaces"
	FieldProbeURLs         Field = "gate.probeURLs"
	FieldProbePin          Field = "gate.probePin"
	FieldResolver          Field = "gate.resolver"
	FieldHostConditions    Field = "hostConditions"
	FieldTimezone          Field = "clock.timezone"
	FieldTimezoneProbeURL  Field = "clock.timezoneProbeURL"
	FieldCPUs              Field = "resources.cpus"
	FieldMemory            Field = "resources.memoryMB"
	FieldShm               Field = "resources.shmMB"
	FieldPacks             Field = "packs"
	FieldSharedFolder      Field = "sharedFolder"
	FieldHostTools         Field = "hostTools"
	FieldACPBridge         Field = "acpBridge"
)

// FieldError says what is wrong with one field, in words for the user.
type FieldError struct {
	Field   Field
	Message string
}

func (e FieldError) Error() string { return string(e.Field) + ": " + e.Message }

var (
	idPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	interfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
)

// ValidID reports whether id can be a sandbox's ID: it names containers
// and folders, so it is a short word with nothing in it that a path or
// a command line reads.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// ValidInterfaceName reports whether name can be the name of an
// Interface of this Mac.
func ValidInterfaceName(name string) bool { return interfacePattern.MatchString(name) }

// ValidSharedFolderName reports whether name can name a Shared Folder.
// It names a folder of the Mac, so it has the shape of a sandbox's ID.
func ValidSharedFolderName(name string) bool { return idPattern.MatchString(name) }

// ValidApplicationName reports whether name can name an Allowed
// Application: one entry of a folder, and nothing that leads out of it.
func ValidApplicationName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

// Validate returns what is wrong with the config, in the order of its
// fields, or nil.
func (c Config) Validate() []FieldError {
	var errs []FieldError
	add := func(f Field, format string, args ...any) {
		errs = append(errs, FieldError{f, fmt.Sprintf(format, args...)})
	}

	if !ValidID(c.ID) {
		add(FieldID, "The ID must be 1 to 32 lower-case letters, digits or hyphens")
	}
	if name := strings.TrimSpace(c.Name); name == "" {
		add(FieldName, "Give the sandbox a name")
	} else if strings.ContainsFunc(c.Name, unicode.IsControl) {
		add(FieldName, "The name cannot hold control characters")
	} else if utf8.RuneCountInString(name) > 64 {
		add(FieldName, "The name is longer than 64 characters")
	}

	if len(c.AllowedInterfaces) == 0 {
		add(FieldAllowedInterfaces, "Select an Interface")
	}
	named := map[string]bool{}
	for _, ifc := range c.AllowedInterfaces {
		switch {
		case ifc.Name == "":
			add(FieldAllowedInterfaces, "Select an Interface")
			continue
		case !ValidInterfaceName(ifc.Name):
			add(FieldAllowedInterfaces, "%q is not a name such as en0 or utun4", ifc.Name)
			continue
		case named[ifc.Name]:
			add(FieldAllowedInterfaces, "%s is listed twice", ifc.Name)
		}
		named[ifc.Name] = true
		switch n := ifc.Expectations(); {
		case n > 1:
			add(FieldAllowedInterfaces, "%s: select only one exit address expectation", ifc.Name)
		case n == 0:
			add(FieldAllowedInterfaces, "%s: enter an expected exit address, or select another exit address expectation", ifc.Name)
		}
		for _, a := range ifc.ExpectedExitAddresses {
			if _, err := ParsePublicIPv4(a); err != nil {
				add(FieldAllowedInterfaces, "%s: %q: %s", ifc.Name, a, err)
			}
		}
	}
	if len(c.Gate.ProbeURLs) == 0 {
		add(FieldProbeURLs, "Enter a probe URL")
	}
	for _, u := range c.Gate.ProbeURLs {
		if err := CheckProbeURL(u); err != nil {
			add(FieldProbeURLs, "%q: %s", u, err)
		}
	}
	if c.Gate.ProbePin != "" {
		if raw, err := base64.StdEncoding.DecodeString(c.Gate.ProbePin); err != nil || len(raw) != sha256.Size {
			add(FieldProbePin, "The pin must be the base64 SHA-256 of a public key")
		}
	}
	if _, err := ParsePublicIPv4(c.Gate.Resolver); err != nil {
		add(FieldResolver, "Enter the Resolver as a public IPv4 address such as %s", DefaultResolver)
	}

	for _, h := range c.HostConditions {
		switch h.Kind {
		case WiFiSSID:
			if h.Value == "" {
				add(FieldHostConditions, "Enter a Wi-Fi network name")
			} else if len(h.Value) > 32 {
				add(FieldHostConditions, "Wi-Fi network name must be 32 bytes or fewer")
			}
		default:
			add(FieldHostConditions, "Unknown Host Condition %q", h.Kind)
		}
	}

	switch c.Clock.Timezone {
	case "":
		add(FieldTimezone, "Choose a timezone")
	case TimezoneAuto:
		if err := CheckProbeURL(c.Clock.TimezoneProbeURL); err != nil {
			add(FieldTimezoneProbeURL, "Invalid timezone probe URL: %s", err)
		}
	default:
		if !ValidTimezone(c.Clock.Timezone) {
			add(FieldTimezone, "%q is not an IANA timezone name", c.Clock.Timezone)
		}
	}

	if !(c.Resources.CPUs >= 0.25 && c.Resources.CPUs <= 64) {
		add(FieldCPUs, "CPUs must be between 0.25 and 64")
	}
	if c.Resources.ShmMB < MinShmMB {
		add(FieldShm, "/dev/shm must be at least %d MB", MinShmMB)
	}
	// /dev/shm is charged to the memory limit. The Home and /tmp are on
	// the VM's disk, and are not.
	if c.Resources.MemoryMB < c.Resources.ShmMB+512 {
		add(FieldMemory, "Memory must exceed /dev/shm (which counts toward memory) by at least 512 MB")
	}

	seen := map[string]bool{}
	for _, p := range c.Packs {
		if p == "" {
			add(FieldPacks, "A Capability Pack has no name")
		} else if seen[p] {
			add(FieldPacks, "Capability Pack %q is listed twice", p)
		}
		seen[p] = true
	}

	if c.SharedFolder != "" && !ValidSharedFolderName(c.SharedFolder) {
		add(FieldSharedFolder, "A Shared Folder's name is 1 to 32 lower-case letters, digits or hyphens, such as research")
	}

	// A Host Tool runs in the sandbox's Shared Folder, and what is added
	// to its Wall is added for Host Tools the sandbox has.
	switch {
	case c.HostTools.Enabled && c.SharedFolder == "":
		add(FieldHostTools, "Host Tools run in the sandbox's Shared Folder: give the sandbox one")
	case !c.HostTools.Enabled && (c.HostTools.GPU || c.HostTools.MacName || len(c.HostTools.Applications) > 0):
		add(FieldHostTools, "The GPU, this Mac's name and its Allowed Applications are given to Host Tools, which the sandbox does not have")
	}
	applications := map[string]bool{}
	for _, name := range c.HostTools.Applications {
		switch {
		case !ValidApplicationName(name):
			add(FieldHostTools, "An Allowed Application is the name of one folder of /Applications, such as Blender.app: %q is not", name)
		case applications[name]:
			add(FieldHostTools, "%s is an Allowed Application twice", name)
		}
		applications[name] = true
	}

	// An agent started by an ACP Bridge works in the sandbox's Shared
	// Folder, which is the one folder its client and it both have.
	if c.ACPBridge && c.SharedFolder == "" {
		add(FieldACPBridge, "An ACP Bridge's agent works in the sandbox's Shared Folder: give the sandbox one")
	}
	return errs
}

// ParseExitAddress reads an exit address as a probe answers it: one IPv4
// or IPv6 address, nothing else.
func ParseExitAddress(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, errors.New("not an IP address")
	}
	if a.Zone() != "" {
		return netip.Addr{}, errors.New("an exit address has no zone")
	}
	return a.Unmap(), nil
}

// ParsePublicIPv4 reads one public IPv4 address: what an expected exit
// address and a resolver are, since IPv4 is all that leaves a sandbox.
func ParsePublicIPv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, errors.New("not an IP address")
	}
	if !a.Is4() {
		return netip.Addr{}, errors.New("not an IPv4 address")
	}
	if !PublicAddress(a) {
		return netip.Addr{}, errors.New("not a public address")
	}
	return a, nil
}

// ProbePort is the one port a probe URL may name: the gatekeeper's probe
// reaches nothing else.
const ProbePort = "443"

// CheckProbeURL checks a URL a probe fetches, a probe URL or the
// timezone probe URL: HTTPS on port 443 without credentials, at a public
// IPv4 address or at a name that could be a public one.
func CheckProbeURL(raw string) error {
	if raw == "" {
		return errors.New("enter an https:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a URL")
	}
	if u.Scheme != "https" {
		return errors.New("the URL must start with https://")
	}
	if u.User != nil {
		return errors.New("the URL must not carry credentials")
	}
	if port := u.Port(); port != "" && port != ProbePort {
		return errors.New("the URL must use port " + ProbePort)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return errors.New("the URL has no host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		if _, err := ParsePublicIPv4(host); err != nil {
			return errors.New("the URL's address is " + err.Error())
		}
		return nil
	}
	if !strings.Contains(host, ".") || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return errors.New("the URL's host must be a public name")
	}
	return nil
}

// ValidTimezone reports whether name is a canonical IANA timezone name
// with exact casing, rejecting wrong-case names on case-insensitive
// filesystems and special non-zone files such as Local, Factory and
// posixrules.
func ValidTimezone(name string) bool {
	switch name {
	case "", "Local", "Factory", "posixrules", "localtime":
		return false
	case "UTC":
		return true
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//") || strings.Contains(name, "..") || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	if strings.HasPrefix(name, "posix/") || strings.HasPrefix(name, "right/") {
		return false
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	if _, err := time.LoadLocation(name); err != nil {
		return false
	}
	return exactZoneEntry(name)
}

var (
	zoneDirs     = []string{"/usr/share/zoneinfo", "/usr/share/lib/zoneinfo", "/usr/lib/locale/TZ"}
	zoneDirMu    sync.Mutex
	zoneDirCache = map[string]map[string]bool{}
)

func exactZoneEntry(name string) bool {
	if z := os.Getenv("ZONEINFO"); z != "" {
		info, err := os.Stat(z)
		if err != nil {
			return false
		}
		if !info.IsDir() {
			// A zoneinfo zip archive is already case-sensitive.
			return true
		}
		return exactDirEntry(z, name, false)
	}
	for _, root := range zoneDirs {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err == nil {
			return exactDirEntry(root, name, true)
		}
	}
	// Loaded from a case-sensitive fallback (such as zoneinfo.zip or embedded tzdata).
	return true
}

func exactDirEntry(root, name string, cache bool) bool {
	dir := root
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		entries := readZoneDir(dir, cache)
		if !entries[part] {
			return false
		}
		if i < len(parts)-1 {
			dir = filepath.Join(dir, part)
		}
	}
	return true
}

func readZoneDir(dir string, cache bool) map[string]bool {
	if cache {
		zoneDirMu.Lock()
		entries := zoneDirCache[dir]
		zoneDirMu.Unlock()
		if entries != nil {
			return entries
		}
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	entries := make(map[string]bool, len(list))
	for _, e := range list {
		entries[e.Name()] = true
	}
	if cache {
		zoneDirMu.Lock()
		zoneDirCache[dir] = entries
		zoneDirMu.Unlock()
	}
	return entries
}
