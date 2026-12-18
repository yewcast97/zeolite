package sandbox

import (
	"bytes"
	"path/filepath"
	"strings"
)

// PasteDir is where a workstation keeps images pasted or dropped from
// this Mac into a Terminal Session: under /tmp, so /workspace stays
// clean and pasted files are removed automatically when the sandbox stops.
const PasteDir = SupervisorDir + "/paste"

// MaxPasteImageBytes is the largest image accepted for paste or drop into
// a workstation, matching the terminal's image storage limit.
const MaxPasteImageBytes = 32 << 20

// DetectPasteImage reports the canonical MIME type and file extension for
// a supported raster image identified by its magic bytes. Empty data,
// oversized payloads, and non-image bytes are rejected.
func DetectPasteImage(data []byte) (mime, ext string, ok bool) {
	if len(data) == 0 || len(data) > MaxPasteImageBytes {
		return "", "", false
	}
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png", ".png", true
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg", ".jpg", true
	case len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a"):
		return "image/gif", ".gif", true
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp", ".webp", true
	case len(data) >= 14 && data[0] == 'B' && data[1] == 'M':
		return "image/bmp", ".bmp", true
	case len(data) >= 4 && (bytes.Equal(data[:4], []byte{'I', 'I', '*', 0}) || bytes.Equal(data[:4], []byte{'M', 'M', 0, '*'})):
		return "image/tiff", ".tiff", true
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 1, 0}):
		return "image/x-icon", ".ico", true
	case len(data) >= 12 && string(data[4:8]) == "ftyp":
		switch string(data[8:12]) {
		case "avif", "avis":
			return "image/avif", ".avif", true
		case "heic", "heix", "hevc", "hevx", "mif1", "msf1":
			return "image/heic", ".heic", true
		}
	}
	return "", "", false
}

// ValidPasteImageExt reports whether ext is one of the canonical image
// extensions written by supervisor paste.
func ValidPasteImageExt(ext string) bool {
	switch ext {
	case ".png", ".jpg", ".gif", ".webp", ".bmp", ".tiff", ".ico", ".avif", ".heic":
		return true
	default:
		return false
	}
}

// IsPasteImagePath reports whether name ends with a recognized raster
// image file extension.
func IsPasteImagePath(name string) bool {
	if name == "" || strings.ContainsRune(name, 0) {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico", ".avif", ".heic", ".heif":
		return true
	default:
		return false
	}
}
