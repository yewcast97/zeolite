package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"zeolite/internal/sandbox"
)

// pasteDir is where supervisor paste stores images transferred into a
// workstation from this Mac. Tests override it to a temporary folder.
var pasteDir = sandbox.PasteDir

// pasteImage reads image bytes from in, strips embedded metadata from
// complete PNG/JPEG/WebP containers, writes the bytes to a unique file
// under pasteDir with canonical extension ext, and prints the file's
// path on out. Empty or oversized inputs fail and leave no file behind.
func pasteImage(ext string, in io.Reader, out io.Writer) error {
	if !sandbox.ValidPasteImageExt(ext) {
		return fmt.Errorf("unsupported image extension %q", ext)
	}
	data, err := io.ReadAll(io.LimitReader(in, sandbox.MaxPasteImageBytes+1))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("image input is empty")
	}
	if len(data) > sandbox.MaxPasteImageBytes {
		return fmt.Errorf("image exceeds %d bytes", sandbox.MaxPasteImageBytes)
	}
	data = sandbox.StripPasteImageMetadata(data)
	if err := os.MkdirAll(pasteDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(pasteDir, "image-*"+ext)
	if err != nil {
		return err
	}
	name := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(name)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	cleanup = false
	_, err = fmt.Fprintln(out, name)
	return err
}
