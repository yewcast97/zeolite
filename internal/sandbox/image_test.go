package sandbox

import "testing"

func TestDetectPasteImage(t *testing.T) {
	valid := []struct {
		name     string
		data     []byte
		wantMIME string
		wantExt  string
	}{
		{"png", []byte("\x89PNG\r\n\x1a\nrest"), "image/png", ".png"},
		{"jpeg", []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}, "image/jpeg", ".jpg"},
		{"gif87a", []byte("GIF87a..."), "image/gif", ".gif"},
		{"gif89a", []byte("GIF89a..."), "image/gif", ".gif"},
		{"webp", []byte("RIFF\x24\x00\x00\x00WEBPVP8 "), "image/webp", ".webp"},
		{"bmp", []byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), "image/bmp", ".bmp"},
		{"tiff-le", []byte{'I', 'I', '*', 0, 8, 0, 0, 0}, "image/tiff", ".tiff"},
		{"tiff-be", []byte{'M', 'M', 0, '*', 0, 0, 0, 8}, "image/tiff", ".tiff"},
		{"ico", []byte{0, 0, 1, 0, 1, 0}, "image/x-icon", ".ico"},
		{"avif", []byte("\x00\x00\x00\x1cftypavif"), "image/avif", ".avif"},
		{"avis", []byte("\x00\x00\x00\x1cftypavis"), "image/avif", ".avif"},
		{"heic", []byte("\x00\x00\x00\x18ftypheic"), "image/heic", ".heic"},
		{"mif1", []byte("\x00\x00\x00\x18ftypmif1"), "image/heic", ".heic"},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			mime, ext, ok := DetectPasteImage(tc.data)
			if !ok || mime != tc.wantMIME || ext != tc.wantExt {
				t.Errorf("DetectPasteImage(%s) = (%q, %q, %v), want (%q, %q, true)", tc.name, mime, ext, ok, tc.wantMIME, tc.wantExt)
			}
			if !ValidPasteImageExt(ext) {
				t.Errorf("ValidPasteImageExt(%q) = false", ext)
			}
		})
	}

	invalid := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short png", []byte("\x89PNG\r\n")},
		{"short bmp", []byte("BM12345")},
		{"riff non-webp", []byte("RIFF\x24\x00\x00\x00WAVEfmt ")},
		{"mp4 ftyp", []byte("\x00\x00\x00\x18ftypisom")},
		{"ssh key", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n")},
		{"shell script", []byte("#!/bin/sh\necho hi\n")},
		{"html", []byte("<html><body>hello</body></html>")},
		{"svg", []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")},
		{"pdf", []byte("%PDF-1.7\n")},
	}
	for _, tc := range invalid {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			if mime, ext, ok := DetectPasteImage(tc.data); ok {
				t.Errorf("DetectPasteImage(%s) unexpectedly accepted (%q, %q)", tc.name, mime, ext)
			}
		})
	}

	oversized := make([]byte, MaxPasteImageBytes+1)
	copy(oversized, []byte("\x89PNG\r\n\x1a\n"))
	if _, _, ok := DetectPasteImage(oversized); ok {
		t.Error("DetectPasteImage accepted payload exceeding MaxPasteImageBytes")
	}
}

func TestPasteImageExtAndPath(t *testing.T) {
	for _, ext := range []string{".png", ".jpg", ".gif", ".webp", ".bmp", ".tiff", ".ico", ".avif", ".heic"} {
		if !ValidPasteImageExt(ext) {
			t.Errorf("ValidPasteImageExt(%q) = false", ext)
		}
	}
	for _, bad := range []string{"", "png", ".PNG", ".jpeg", ".tif", ".heif", ".svg", ".txt", "../.png", ".png/x"} {
		if ValidPasteImageExt(bad) {
			t.Errorf("ValidPasteImageExt(%q) = true", bad)
		}
	}

	for _, good := range []string{
		"/Users/alice/Desktop/Screenshot 2026-12-18 at 11.46.13\u202fAM.png",
		"/tmp/PHOTO.JPG",
		"/tmp/photo.JPEG",
		"/tmp/anim.gif",
		"/tmp/pic.webp",
		"/tmp/pic.bmp",
		"/tmp/scan.tif",
		"/tmp/scan.TIFF",
		"/tmp/fav.ico",
		"/tmp/phone.HEIC",
		"/tmp/phone.heif",
		"/tmp/hero.avif",
	} {
		if !IsPasteImagePath(good) {
			t.Errorf("IsPasteImagePath(%q) = false", good)
		}
	}
	for _, bad := range []string{
		"",
		"/Users/alice/Desktop/notes.txt",
		"/Users/alice/Desktop/vector.svg",
		"/Users/alice/Desktop/noext",
		"/Users/alice/Desktop/bad\x00.png",
		"/Users/alice/.ssh/id_ed25519",
	} {
		if IsPasteImagePath(bad) {
			t.Errorf("IsPasteImagePath(%q) = true", bad)
		}
	}
}
