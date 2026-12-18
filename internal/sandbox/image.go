package sandbox

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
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

// StripPasteImageMetadata removes embedded container metadata chunks
// (EXIF GPS coordinates, timezone offsets, XMP, IPTC, ICC display profile
// names, timestamps, and text comments) from complete PNG, JPEG, and WebP
// images without re-encoding pixels. Incomplete or unrecognized inputs are
// returned unchanged.
func StripPasteImageMetadata(data []byte) []byte {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return stripPNGMetadata(data)
	case len(data) >= 4 && data[0] == 0xff && data[1] == 0xd8:
		return stripJPEGMetadata(data)
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return stripWebPMetadata(data)
	default:
		return data
	}
}

func stripPNGMetadata(data []byte) []byte {
	const sigLen = 8
	pos := sigLen
	sawIHDR := false
	sawIEND := false
	var keep [][2]int
	stripped := false
	for pos < len(data) {
		if len(data)-pos < 12 {
			return data
		}
		chunkLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		if chunkLen < 0 || chunkLen > len(data)-pos-12 {
			return data
		}
		chunkType := string(data[pos+4 : pos+8])
		end := pos + 12 + chunkLen
		if pos == sigLen {
			if chunkType != "IHDR" {
				return data
			}
			sawIHDR = true
		}
		switch chunkType {
		case "eXIf", "tEXt", "zTXt", "iTXt", "tIME", "iCCP":
			stripped = true
		default:
			keep = append(keep, [2]int{pos, end})
		}
		pos = end
		if chunkType == "IEND" {
			sawIEND = true
			break
		}
	}
	if !sawIHDR || !sawIEND || pos != len(data) || !stripped {
		return data
	}
	out := make([]byte, 0, len(data))
	out = append(out, data[:sigLen]...)
	for _, span := range keep {
		out = append(out, data[span[0]:span[1]]...)
	}
	return out
}

func stripJPEGMetadata(data []byte) []byte {
	pos := 2
	var keep [][2]int
	stripped := false
	reachedScan := false
	for pos < len(data) {
		if data[pos] != 0xff {
			return data
		}
		start := pos
		for pos < len(data) && data[pos] == 0xff {
			pos++
		}
		if pos >= len(data) {
			return data
		}
		marker := data[pos]
		pos++
		if marker == 0x00 {
			return data
		}
		// Standalone markers without length prefix.
		if marker == 0xd9 { // EOI
			keep = append(keep, [2]int{start, pos})
			reachedScan = true
			break
		}
		if marker == 0xd8 || marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7) {
			keep = append(keep, [2]int{start, pos})
			continue
		}
		if len(data)-pos < 2 {
			return data
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || segLen > len(data)-pos {
			return data
		}
		end := pos + segLen
		if marker == 0xda { // SOS: scan data continues to EOF
			keep = append(keep, [2]int{start, len(data)})
			reachedScan = true
			break
		}
		switch marker {
		case 0xe1, 0xe2, 0xed, 0xfe: // APP1 (EXIF/XMP), APP2 (ICC), APP13 (IPTC), COM
			stripped = true
		default:
			keep = append(keep, [2]int{start, end})
		}
		pos = end
	}
	if !reachedScan || !stripped {
		return data
	}
	out := make([]byte, 0, len(data))
	out = append(out, data[:2]...)
	for _, span := range keep {
		out = append(out, data[span[0]:span[1]]...)
	}
	return out
}

func stripWebPMetadata(data []byte) []byte {
	riffSize := int(binary.LittleEndian.Uint32(data[4:8]))
	total := riffSize + 8
	if riffSize < 4 || total > len(data) {
		return data
	}
	pos := 12
	type chunk struct {
		fourCC string
		start  int
		end    int
	}
	var kept []chunk
	stripped := false
	for pos < total {
		if total-pos < 8 {
			return data
		}
		fourCC := string(data[pos : pos+4])
		size := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		padded := size + (size & 1)
		if size < 0 || padded > total-pos-8 {
			return data
		}
		end := pos + 8 + padded
		switch fourCC {
		case "EXIF", "XMP ", "ICCP":
			stripped = true
		default:
			kept = append(kept, chunk{fourCC: fourCC, start: pos, end: end})
		}
		pos = end
	}
	if pos != total || !stripped {
		return data
	}
	bodySize := 4 // "WEBP"
	for _, ch := range kept {
		bodySize += ch.end - ch.start
	}
	out := make([]byte, 12, 8+bodySize)
	copy(out[:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(bodySize))
	copy(out[8:12], "WEBP")
	for _, ch := range kept {
		off := len(out)
		out = append(out, data[ch.start:ch.end]...)
		if ch.fourCC == "VP8X" && ch.end-ch.start >= 18 {
			// Clear ICCP (bit 5 = 0x20), EXIF (bit 3 = 0x08), XMP (bit 2 = 0x04).
			out[off+8] &^= 0x20 | 0x08 | 0x04
		}
	}
	return out
}

// StripBase64PasteImageMetadata decodes a base64-encoded image up to
// MaxPasteImageBytes, strips embedded metadata when it is a complete
// PNG, JPEG, or WebP image, and returns the stripped base64 string (or
// encoded unchanged when not applicable).
func StripBase64PasteImageMetadata(encoded string) string {
	// Bound decoded size check before allocating huge buffers.
	if base64.StdEncoding.DecodedLen(len(encoded)) > MaxPasteImageBytes+4 {
		return encoded
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) > MaxPasteImageBytes {
		return encoded
	}
	stripped := StripPasteImageMetadata(raw)
	if bytes.Equal(stripped, raw) {
		return encoded
	}
	return base64.StdEncoding.EncodeToString(stripped)
}
