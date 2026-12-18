package dashboard

import (
	"fmt"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
)

// sharedFolderKeyPrefix begins the key by which the sidebar chooses a
// Shared Folder. A sandbox's ID holds no slash, so no sandbox has such a
// key.
const sharedFolderKeyPrefix = "shared-folder/"

// sharedFolderKey is the key by which the sidebar chooses a Shared Folder.
func sharedFolderKey(name string) string { return sharedFolderKeyPrefix + name }

// sharedFolderOf reads the name of a Shared Folder out of its key.
func sharedFolderOf(key string) (name string, ok bool) {
	return strings.CutPrefix(key, sharedFolderKeyPrefix)
}

// sharedFolderNames are the Shared Folders there are, in order: the ones
// on this Mac's disk, and the ones a sandbox is given, which the app
// makes when that sandbox starts.
func (d *Dashboard) sharedFolderNames() []string {
	names := append([]string(nil), d.folders...)
	for _, cfg := range d.configs {
		if cfg.SharedFolder != "" {
			names = append(names, cfg.SharedFolder)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// listSharedFolders asks the backend which Shared Folders are on this
// Mac's disk, off the main thread.
func (d *Dashboard) listSharedFolders() {
	go func() {
		names, err := d.backend.SharedFolders()
		d.update(func() { d.listedSharedFolders(names, err) })
	}()
}

func (d *Dashboard) listedSharedFolders(names []string, err error) {
	if err != nil {
		d.foldersProblem = "The Shared Folders could not be listed: " + err.Error()
		return
	}
	d.foldersProblem = ""
	d.folders = names
}

// sharedFolderView is what the dashboard shows and holds for one Shared
// Folder.
type sharedFolderView struct {
	d    *Dashboard
	name string

	// confirmDelete is whether the alert that asks before the folder is
	// deleted is open, and deleting whether it is being deleted.
	confirmDelete *ui.Signal[bool]
	deleting      bool
	// problem is why the folder was not deleted or shown in the Finder.
	problem string
}

// folderView returns the view of a Shared Folder, making it when it has
// none yet.
func (d *Dashboard) folderView(name string) *sharedFolderView {
	v := d.folderViews[name]
	if v == nil {
		v = &sharedFolderView{d: d, name: name, confirmDelete: ui.NewSignal(false)}
		d.folderViews[name] = v
	}
	return v
}

// given are the sandboxes given this Shared Folder.
func (v *sharedFolderView) given() []sandbox.Config { return v.d.givenFolder(v.name) }

// givenFolder are the sandboxes given a Shared Folder.
func (d *Dashboard) givenFolder(name string) []sandbox.Config {
	var out []sandbox.Config
	for _, cfg := range d.configs {
		if cfg.SharedFolder == name {
			out = append(out, cfg)
		}
	}
	return out
}

// givenLine says, in a line, which sandboxes are given a Shared Folder.
func (d *Dashboard) givenLine(name string) string {
	given := d.givenFolder(name)
	if len(given) == 0 {
		return "unused"
	}
	names := make([]string, len(given))
	for i, cfg := range given {
		names[i] = cfg.Name
	}
	return "used by " + strings.Join(names, ", ")
}

// delete deletes the folder from this Mac's disk. The backend refuses
// while a running sandbox mounts it.
func (v *sharedFolderView) delete() {
	d := v.d
	v.deleting, v.problem = true, ""
	d.touch()
	go func() {
		err := d.backend.RemoveSharedFolder(v.name)
		names, listErr := d.backend.SharedFolders()
		d.update(func() {
			v.deleting = false
			d.listedSharedFolders(names, listErr)
			if err != nil {
				v.problem = "The Shared Folder was not deleted: " + err.Error()
				return
			}
			if listErr != nil {
				d.folders = slices.DeleteFunc(d.folders, func(other string) bool { return other == v.name })
			}
			// A folder no sandbox is given is gone from the sidebar too.
			if !slices.Contains(d.sharedFolderNames(), v.name) {
				delete(d.folderViews, v.name)
			}
		})
	}()
}

// show reveals the Shared Folder in the Finder and reports any failure.
func (v *sharedFolderView) show() {
	d := v.d
	v.problem = ""
	d.touch()
	go func() {
		err := d.backend.ShowSharedFolder(v.name)
		if err == nil {
			return
		}
		d.update(func() {
			v.problem = "The Shared Folder could not be shown in Finder: " + err.Error()
		})
	}()
}

func (v *sharedFolderView) view() {
	c := ui.Current()
	t := windowTheme
	d := v.d
	path := func() string {
		d.rev.Get()
		return d.backend.Runtime().SharedFolderRoot + "/" + v.name
	}
	onDisk := func() bool {
		d.rev.Get()
		return slices.Contains(d.folders, v.name)
	}
	ui.Column().Key(sharedFolderKey(v.name)).Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		// The header is the window's title bar here: it drags the window.
		ui.Row().Style(
			s.Height(HeaderHeight), s.NoShrink(true),
			s.Gap(t.Space(2.5)), s.Padding(0, t.Space(3), 0, t.Space(4)),
			s.Align(s.Center), s.Font(chromeFont), s.Background(panelTheme.Background),
		).DragWindow().Children(func() {
			glyphFolder.view(t.TextMuted, glyphCell).Label("Shared Folder")
			ui.Text(v.name).Style(s.FontSize(textTitle), s.FontWeight(s.Bold), s.MaxLines(1), s.Shrink(1))
			ui.Spacer()
			glyphButton("delete-shared-folder", glyphTrash, "Delete").
				Disabled(func() bool { d.rev.Get(); return v.deleting || !slices.Contains(d.folders, v.name) }).
				OnClick(func() { v.confirmDelete.Set(true) })
		})
		ui.Show(func() bool { d.rev.Get(); return v.problem != "" }, func() {
			banner(func() string { d.rev.Get(); return v.problem })
		})
		d.runtimeBanner()

		ui.Column().Style(s.NoShrink(true), s.Gap(t.Space(2.5)), s.Padding(t.Space(3), t.Space(4)), s.Font(chromeFont)).Children(func() {
			// Where it is on this Mac, and who works in it.
			ui.Row().Style(s.Gap(t.Space(1.5)), s.Align(s.Center)).Children(func() {
				ui.Text(path).Style(s.MaxLines(1), s.Shrink(1))
				glyphButton("copy-path", glyphCopy, "Copy Path").OnClick(func() {
					c.WriteClipboard(d.backend.Runtime().SharedFolderRoot + "/" + v.name)
				})
				glyphButton("show-in-finder", glyphReveal, "Show in Finder").
					Disabled(func() bool { return !onDisk() }).
					OnClick(v.show)
				info("this Shared Folder", func() string {
					about := "Each sandbox using this Shared Folder mounts it at " + sandbox.SharedFolderPath + " and reads and writes all of it. Treat files written by agents as downloads."
					if !onDisk() {
						about = "This folder will be created when a sandbox using it starts. " + about
					}
					return about
				})
			})
			// The sandboxes given the folder.
			ui.Row().Style(s.Wrap(true), s.Gap(t.Space(4)), s.Align(s.Center)).Children(func() {
				ui.Dynamic(func() {
					d.rev.Get()
					for _, cfg := range v.given() {
						status := sandbox.Status{State: sandbox.StateStopped}
						if sv := d.views[cfg.ID]; sv != nil {
							status = sv.status
						}
						ui.Row().Key("given-" + cfg.ID).Style(s.Gap(t.Space(1.5)), s.Align(s.Center)).Children(func() {
							stateGlyph(status)
							ui.Text(cfg.Name).Style(s.MaxLines(1))
						})
					}
				})
			})
			ui.Show(func() bool { d.rev.Get(); return len(v.given()) == 0 }, func() {
				ui.Text("No sandbox uses this Shared Folder. Select it in a sandbox's Setup.").Style(s.FontSize(textSmall), s.TextColor(t.TextMuted))
			})
		})
	})

	question := fmt.Sprintf("Delete the Shared Folder “%s”?", v.name)
	consequence := func() string {
		d.rev.Get()
		msg := "Permanently deletes all files in this Shared Folder."
		if len(v.given()) > 0 {
			msg += " Sandboxes using it will get a fresh empty folder on next start."
		}
		return msg
	}
	ui.AlertDialog(v.confirmDelete, question, consequence,
		ui.AlertButton{Label: "Cancel"},
		ui.AlertButton{Label: "Delete", Destructive: true, OnClick: v.delete},
	)
}
