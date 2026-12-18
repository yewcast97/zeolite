package dashboard

import (
	"slices"
	"strings"

	"github.com/egoist/mygo/transfer"

	"zeolite/internal/sandbox"
)

var preferredPasteImages = []transfer.Format{
	transfer.PNG,
	"image/jpeg",
	"image/gif",
	"image/webp",
	"image/bmp",
	"image/tiff",
	"image/avif",
	"image/heic",
	"image/x-icon",
}

// onPaste intercepts clipboard pastes into a Terminal Session on the
// main thread and owns every outbound representation so raw macOS
// pasteboard flavors (such as host FileList URIs, text/html, text/rtf, or
// preview images) never leak through Kitty clipboard paste-events mode
// (mode 5522). Copied image files and raw clipboard images are staged into
// the sandbox's workstation off the main thread; plain text is pasted as
// text/plain alone; non-image files and unsupported payloads are consumed
// without sending host paths to the terminal.
func (s *session) onPaste(d transfer.Data) bool {
	if s.over || s.term == nil {
		return false
	}
	formats := d.Formats()
	if slices.Contains(formats, transfer.FileList) {
		if files, err := d.Files(); err == nil {
			var imageFiles []string
			for _, f := range files {
				if sandbox.IsPasteImagePath(f) {
					imageFiles = append(imageFiles, f)
				}
			}
			if len(imageFiles) > 0 {
				s.stageImageFiles(imageFiles)
			}
		}
		return true
	}
	if text, err := d.Read(transfer.Text); err == nil && len(text) > 0 {
		s.term.Paste(string(text))
		return true
	}
	format, ok := d.Preferred(preferredPasteImages...)
	if !ok {
		for _, f := range formats {
			if strings.HasPrefix(string(f), "image/") {
				format, ok = f, true
				break
			}
		}
	}
	if !ok {
		return true
	}
	raw, err := d.Read(format)
	if err != nil || len(raw) == 0 {
		return true
	}
	if _, _, ok := sandbox.DetectPasteImage(raw); !ok {
		return true
	}
	backend, sandboxID := s.sv.d.backend, s.sv.id
	s.enqueuePaste(func() []PastedImage {
		img, err := backend.PasteImage(sandboxID, raw)
		if err != nil || img.Path == "" {
			return nil
		}
		return []PastedImage{img}
	})
	return true
}

// onDrop intercepts files dropped onto a Terminal Session. It always
// returns true so host Mac paths never leak into a sandbox's terminal;
// dropped image files are staged into the workstation and pasted as
// workstation paths.
func (s *session) onDrop(paths []string) bool {
	if s.over || s.term == nil || len(paths) == 0 {
		return true
	}
	var imageFiles []string
	for _, p := range paths {
		if sandbox.IsPasteImagePath(p) {
			imageFiles = append(imageFiles, p)
		}
	}
	if len(imageFiles) > 0 {
		s.stageImageFiles(imageFiles)
	}
	return true
}

func (s *session) stageImageFiles(paths []string) {
	files := slices.Clone(paths)
	backend, sandboxID := s.sv.d.backend, s.sv.id
	s.enqueuePaste(func() []PastedImage {
		var staged []PastedImage
		for _, p := range files {
			img, err := backend.PasteImageFile(sandboxID, p)
			if err == nil && img.Path != "" {
				staged = append(staged, img)
			}
		}
		return staged
	})
}

func (s *session) enqueuePaste(job func() []PastedImage) {
	v := s.sv
	d := v.d
	lived := v.lived
	s.pasteMu.Lock()
	s.pasteQueue = append(s.pasteQueue, job)
	start := !s.pasteRunning
	if start {
		s.pasteRunning = true
	}
	s.pasteMu.Unlock()
	if !start {
		return
	}
	go func() {
		for {
			s.pasteMu.Lock()
			if len(s.pasteQueue) == 0 {
				s.pasteRunning = false
				s.pasteMu.Unlock()
				return
			}
			next := s.pasteQueue[0]
			s.pasteQueue = s.pasteQueue[1:]
			s.pasteMu.Unlock()

			staged := next()
			if len(staged) == 0 {
				continue
			}
			td := pastedTransferData(staged)
			d.update(func() {
				if v.lived != lived || s.over || s.term == nil || !slices.Contains(v.sessions, s) {
					return
				}
				s.term.PasteData(td)
			})
		}
	}()
}

func (s *session) clearPasteQueue() {
	s.pasteMu.Lock()
	s.pasteQueue = nil
	s.pasteMu.Unlock()
}

func pastedTransferData(staged []PastedImage) transfer.Data {
	words := make([]string, len(staged))
	paths := make([]string, len(staged))
	for i, img := range staged {
		paths[i] = img.Path
		words[i] = sandbox.ShellWord(img.Path)
	}
	text := transfer.Bytes(transfer.Text, []byte(strings.Join(words, " ")))
	fileData, err := transfer.FileData(paths...)
	if err != nil {
		var reps []transfer.Representation
		if staged[0].MIME != "" && len(staged[0].Data) > 0 {
			reps = append(reps, transfer.Bytes(transfer.Format(staged[0].MIME), staged[0].Data))
		}
		reps = append(reps, text)
		return transfer.New(transfer.NewItem(reps...))
	}
	items := fileData.Items()
	firstURI, _ := items[0].Read(transfer.FileList)
	var firstReps []transfer.Representation
	if staged[0].MIME != "" && len(staged[0].Data) > 0 {
		firstReps = append(firstReps, transfer.Bytes(transfer.Format(staged[0].MIME), staged[0].Data))
	}
	firstReps = append(firstReps,
		transfer.Bytes(transfer.FileList, firstURI),
		transfer.Bytes(transfer.URIList, firstURI),
		text,
	)
	items[0] = transfer.NewItem(firstReps...)
	for i := 1; i < len(items); i++ {
		if staged[i].MIME != "" && len(staged[i].Data) > 0 {
			uri, _ := items[i].Read(transfer.FileList)
			items[i] = transfer.NewItem(
				transfer.Bytes(transfer.Format(staged[i].MIME), staged[i].Data),
				transfer.Bytes(transfer.FileList, uri),
				transfer.Bytes(transfer.URIList, uri),
			)
		}
	}
	return transfer.New(items...)
}
