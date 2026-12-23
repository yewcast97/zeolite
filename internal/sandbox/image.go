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

// StripPasteImageMetadata removes embedded container metadata
// (EXIF GPS coordinates, timezone offsets, XMP, IPTC, ICC display profile
// names, timestamps, and text comments) from complete PNG, JPEG, WebP,
// GIF, TIFF, AVIF, and HEIC images without re-encoding pixels. Incomplete
// or unrecognized inputs are returned unchanged.
func StripPasteImageMetadata(data []byte) []byte {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return stripPNGMetadata(data)
	case len(data) >= 4 && data[0] == 0xff && data[1] == 0xd8:
		return stripJPEGMetadata(data)
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return stripWebPMetadata(data)
	case len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a"):
		return stripGIFMetadata(data)
	case len(data) >= 8 && (bytes.Equal(data[:4], []byte{'I', 'I', '*', 0}) || bytes.Equal(data[:4], []byte{'M', 'M', 0, '*'})):
		return stripTIFFMetadata(data)
	case len(data) >= 12 && string(data[4:8]) == "ftyp":
		if _, ext, ok := DetectPasteImage(data); ok && (ext == ".avif" || ext == ".heic") {
			return stripISOBMFFMetadata(data)
		}
		return data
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

func skipGIFSubBlocks(data []byte, pos int) (int, bool) {
	for {
		if pos >= len(data) {
			return 0, false
		}
		n := int(data[pos])
		pos++
		if n == 0 {
			return pos, true
		}
		if pos+n > len(data) {
			return 0, false
		}
		pos += n
	}
}

func stripGIFMetadata(data []byte) []byte {
	if len(data) < 14 {
		return data
	}
	pos := 13
	if data[10]&0x80 != 0 {
		pos += 3 * (1 << ((data[10] & 0x07) + 1))
	}
	if pos > len(data) {
		return data
	}
	keep := [][2]int{{0, pos}}
	stripped := false
	sawTrailer := false
	for pos < len(data) {
		switch data[pos] {
		case 0x3b:
			if pos+1 != len(data) {
				return data
			}
			keep = append(keep, [2]int{pos, pos + 1})
			sawTrailer = true
			pos++
		case 0x2c:
			if pos+10 > len(data) {
				return data
			}
			end := pos + 10
			if data[pos+9]&0x80 != 0 {
				end += 3 * (1 << ((data[pos+9] & 0x07) + 1))
			}
			if end >= len(data) {
				return data
			}
			var ok bool
			end, ok = skipGIFSubBlocks(data, end+1)
			if !ok {
				return data
			}
			keep = append(keep, [2]int{pos, end})
			pos = end
		case 0x21:
			if pos+2 > len(data) {
				return data
			}
			label := data[pos+1]
			end, ok := skipGIFSubBlocks(data, pos+2)
			if !ok {
				return data
			}
			drop := false
			switch label {
			case 0xfe: // Comment Extension
				drop = true
			case 0xff: // Application Extension (keep animation loop extensions only)
				anim := pos+14 <= len(data) && data[pos+2] == 11 &&
					(string(data[pos+3:pos+14]) == "NETSCAPE2.0" || string(data[pos+3:pos+14]) == "ANIMEXTS1.0")
				drop = !anim
			}
			if drop {
				stripped = true
			} else {
				keep = append(keep, [2]int{pos, end})
			}
			pos = end
		default:
			return data
		}
	}
	if !sawTrailer || !stripped {
		return data
	}
	out := make([]byte, 0, len(data))
	for _, span := range keep {
		out = append(out, data[span[0]:span[1]]...)
	}
	return out
}

func tiffTypeWidth(typ uint16) int {
	switch typ {
	case 1, 2, 6, 7:
		return 1
	case 3, 8:
		return 2
	case 4, 9, 11, 13:
		return 4
	case 5, 10, 12:
		return 8
	default:
		return 0
	}
}

func isTIFFSubIFDTag(tag uint16) bool {
	switch tag {
	case 0x8769, 0x8825, 0xa005: // ExifIFD, GPSInfoIFD, InteroperabilityIFD
		return true
	default:
		return false
	}
}

func isTIFFMetadataTag(tag uint16) bool {
	switch tag {
	case 0x010e, 0x010f, 0x0110, 0x0131, 0x0132, 0x013b, 0x013c,
		0x02bc, 0x8298, 0x83bb, 0x8649, 0x8773,
		0x9c9b, 0x9c9c, 0x9c9d, 0x9c9e, 0x9c9f:
		return true
	default:
		return isTIFFSubIFDTag(tag)
	}
}

func stripTIFFMetadata(data []byte) []byte {
	if len(data) < 14 {
		return data
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if data[0] == 'M' {
		bo = binary.BigEndian
	}
	firstIFD := bo.Uint32(data[4:8])
	if firstIFD < 8 || uint64(firstIFD)+6 > uint64(len(data)) {
		return data
	}
	out := bytes.Clone(data)

	var zeroSubIFD func(off uint32, depth int)
	zeroSubIFD = func(off uint32, depth int) {
		if depth > 4 || off < 8 || uint64(off)+2 > uint64(len(out)) {
			return
		}
		count := int(bo.Uint16(out[off : off+2]))
		tableEnd := uint64(off) + 2 + uint64(count)*12 + 4
		if tableEnd > uint64(len(out)) {
			return
		}
		for i := range count {
			ent := out[int(off)+2+i*12 : int(off)+2+(i+1)*12]
			tag := bo.Uint16(ent[0:2])
			typ := bo.Uint16(ent[2:4])
			cnt := uint64(bo.Uint32(ent[4:8]))
			valOff := bo.Uint32(ent[8:12])
			if isTIFFSubIFDTag(tag) && cnt == 1 {
				zeroSubIFD(valOff, depth+1)
			}
			w := uint64(tiffTypeWidth(typ))
			if total := w * cnt; total > 4 && uint64(valOff)+total <= uint64(len(out)) && valOff >= 8 {
				clear(out[valOff : uint64(valOff)+total])
			}
		}
		clear(out[off:tableEnd])
	}

	stripped := false
	visited := map[uint32]bool{}
	ifdOff := firstIFD
	for ifdOff != 0 {
		if visited[ifdOff] || len(visited) >= 32 {
			return data
		}
		visited[ifdOff] = true
		if ifdOff < 8 || uint64(ifdOff)+2 > uint64(len(out)) {
			return data
		}
		count := int(bo.Uint16(out[ifdOff : ifdOff+2]))
		tableEnd := uint64(ifdOff) + 2 + uint64(count)*12 + 4
		if tableEnd > uint64(len(out)) {
			return data
		}
		nextIFD := bo.Uint32(out[tableEnd-4 : tableEnd])
		var kept [][]byte
		droppedHere := false
		for i := range count {
			entOff := int(ifdOff) + 2 + i*12
			ent := bytes.Clone(out[entOff : entOff+12])
			tag := bo.Uint16(ent[0:2])
			if !isTIFFMetadataTag(tag) {
				kept = append(kept, ent)
				continue
			}
			droppedHere = true
			stripped = true
			typ := bo.Uint16(ent[2:4])
			cnt := uint64(bo.Uint32(ent[4:8]))
			valOff := bo.Uint32(ent[8:12])
			if isTIFFSubIFDTag(tag) {
				if cnt == 1 {
					zeroSubIFD(valOff, 1)
				} else if cnt > 1 && uint64(valOff)+cnt*4 <= uint64(len(out)) && valOff >= 8 {
					for j := range int(cnt) {
						sub := bo.Uint32(out[int(valOff)+j*4 : int(valOff)+(j+1)*4])
						zeroSubIFD(sub, 1)
					}
					clear(out[valOff : uint64(valOff)+cnt*4])
				}
				continue
			}
			w := uint64(tiffTypeWidth(typ))
			if total := w * cnt; total > 4 && uint64(valOff)+total <= uint64(len(out)) && valOff >= 8 {
				clear(out[valOff : uint64(valOff)+total])
			}
		}
		if droppedHere {
			bo.PutUint16(out[ifdOff:ifdOff+2], uint16(len(kept)))
			pos := int(ifdOff) + 2
			for _, ent := range kept {
				copy(out[pos:pos+12], ent)
				pos += 12
			}
			bo.PutUint32(out[pos:pos+4], nextIFD)
			clear(out[pos+4 : tableEnd])
		}
		ifdOff = nextIFD
	}
	if !stripped {
		return data
	}
	return out
}

func nextISOBox(buf []byte, pos, limit int) (typ string, bodyStart, boxEnd int, ok bool) {
	if pos+8 > limit {
		return "", 0, 0, false
	}
	size := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
	typ = string(buf[pos+4 : pos+8])
	hdr := 8
	switch size {
	case 0:
		boxEnd = limit
	case 1:
		if pos+16 > limit {
			return "", 0, 0, false
		}
		size = binary.BigEndian.Uint64(buf[pos+8 : pos+16])
		hdr = 16
		if size < 16 || uint64(pos)+size > uint64(limit) {
			return "", 0, 0, false
		}
		boxEnd = pos + int(size)
	default:
		if size < 8 || uint64(pos)+size > uint64(limit) {
			return "", 0, 0, false
		}
		boxEnd = pos + int(size)
	}
	return typ, pos + hdr, boxEnd, true
}

func readISOUint(buf []byte, pos, limit, width int) (uint64, int, bool) {
	switch width {
	case 0:
		return 0, pos, true
	case 4:
		if pos+4 > limit {
			return 0, 0, false
		}
		return uint64(binary.BigEndian.Uint32(buf[pos : pos+4])), pos + 4, true
	case 8:
		if pos+8 > limit {
			return 0, 0, false
		}
		return binary.BigEndian.Uint64(buf[pos : pos+8]), pos + 8, true
	default:
		return 0, 0, false
	}
}

func stripISOBMFFMetadata(data []byte) []byte {
	// Validate top-level box framing first so short test stubs return unchanged.
	metaBody, metaEnd := -1, -1
	for pos := 0; pos < len(data); {
		typ, body, end, ok := nextISOBox(data, pos, len(data))
		if !ok {
			return data
		}
		if typ == "meta" {
			metaBody, metaEnd = body, end
		}
		pos = end
	}
	if metaBody < 0 || metaBody+4 > metaEnd || data[metaBody] != 0 {
		return data
	}

	out := bytes.Clone(data)
	stripped := false
	metaItems := map[uint32]bool{}
	iinfBody, iinfEnd := -1, -1
	ilocBody, ilocEnd := -1, -1
	irefBody, irefEnd := -1, -1
	idatBody, idatEnd := -1, -1
	iprpBody, iprpEnd := -1, -1

	for pos := metaBody + 4; pos < metaEnd; {
		typ, body, end, ok := nextISOBox(out, pos, metaEnd)
		if !ok {
			return data
		}
		switch typ {
		case "iinf":
			iinfBody, iinfEnd = body, end
		case "iloc":
			ilocBody, ilocEnd = body, end
		case "iref":
			irefBody, irefEnd = body, end
		case "idat":
			idatBody, idatEnd = body, end
		case "iprp":
			iprpBody, iprpEnd = body, end
		}
		pos = end
	}

	// 1. Scan iinf -> infe boxes for Exif and mime (XMP/IPTC) item IDs.
	if iinfBody >= 0 && iinfBody+4 <= iinfEnd {
		ver := out[iinfBody]
		cur := iinfBody + 4
		var entryCount int
		if ver == 0 {
			if cur+2 > iinfEnd {
				return data
			}
			entryCount = int(binary.BigEndian.Uint16(out[cur : cur+2]))
			cur += 2
		} else {
			if cur+4 > iinfEnd {
				return data
			}
			entryCount = int(binary.BigEndian.Uint32(out[cur : cur+4]))
			cur += 4
		}
		for i := 0; i < entryCount && cur < iinfEnd; i++ {
			typ, body, end, ok := nextISOBox(out, cur, iinfEnd)
			if !ok {
				return data
			}
			if typ == "infe" && body+4 <= end {
				iver := out[body]
				p := body + 4
				var itemID uint32
				valid := false
				if iver == 2 && p+8 <= end {
					itemID = uint32(binary.BigEndian.Uint16(out[p : p+2]))
					p += 4 // item_ID (2) + protection_index (2)
					valid = true
				} else if iver == 3 && p+10 <= end {
					itemID = binary.BigEndian.Uint32(out[p : p+4])
					p += 6 // item_ID (4) + protection_index (2)
					valid = true
				}
				if valid {
					itemType := string(out[p : p+4])
					if itemType == "Exif" || itemType == "mime" {
						metaItems[itemID] = true
						copy(out[p:p+4], "free")
						clear(out[p+4 : end])
						stripped = true
					}
				}
			}
			cur = end
		}
	}

	// 2. Zero every byte extent belonging to stripped metadata items in iloc.
	if len(metaItems) > 0 && ilocBody >= 0 && ilocBody+6 <= ilocEnd {
		ver := out[ilocBody]
		if ver <= 2 {
			offsetSize := int(out[ilocBody+4] >> 4)
			lengthSize := int(out[ilocBody+4] & 0x0f)
			baseOffsetSize := int(out[ilocBody+5] >> 4)
			indexSize := 0
			if ver == 1 || ver == 2 {
				indexSize = int(out[ilocBody+5] & 0x0f)
			}
			cur := ilocBody + 6
			var itemCount int
			if ver < 2 {
				if cur+2 > ilocEnd {
					return data
				}
				itemCount = int(binary.BigEndian.Uint16(out[cur : cur+2]))
				cur += 2
			} else {
				if cur+4 > ilocEnd {
					return data
				}
				itemCount = int(binary.BigEndian.Uint32(out[cur : cur+4]))
				cur += 4
			}
			for range itemCount {
				var itemID uint32
				if ver < 2 {
					if cur+2 > ilocEnd {
						return data
					}
					itemID = uint32(binary.BigEndian.Uint16(out[cur : cur+2]))
					cur += 2
				} else {
					if cur+4 > ilocEnd {
						return data
					}
					itemID = binary.BigEndian.Uint32(out[cur : cur+4])
					cur += 4
				}
				method := 0
				if ver == 1 || ver == 2 {
					if cur+2 > ilocEnd {
						return data
					}
					method = int(out[cur+1] & 0x0f)
					cur += 2
				}
				if cur+2 > ilocEnd {
					return data
				}
				cur += 2 // data_reference_index
				baseOff, next, ok := readISOUint(out, cur, ilocEnd, baseOffsetSize)
				if !ok || next+2 > ilocEnd {
					return data
				}
				extCount := int(binary.BigEndian.Uint16(out[next : next+2]))
				cur = next + 2
				for range extCount {
					_, next, ok = readISOUint(out, cur, ilocEnd, indexSize)
					if !ok {
						return data
					}
					extOff, next2, ok2 := readISOUint(out, next, ilocEnd, offsetSize)
					if !ok2 {
						return data
					}
					extLen, next3, ok3 := readISOUint(out, next2, ilocEnd, lengthSize)
					if !ok3 {
						return data
					}
					cur = next3
					if !metaItems[itemID] || extLen == 0 {
						continue
					}
					start := baseOff + extOff
					switch method {
					case 0:
						if start+extLen <= uint64(len(out)) {
							clear(out[start : start+extLen])
						}
					case 1:
						if idatBody >= 0 && uint64(idatBody)+start+extLen <= uint64(idatEnd) {
							s := uint64(idatBody) + start
							clear(out[s : s+extLen])
						}
					}
				}
			}
		}
	}

	// 3. Neutralize cdsc item-reference boxes pointing from stripped metadata items.
	if len(metaItems) > 0 && irefBody >= 0 && irefBody+4 <= irefEnd {
		ver := out[irefBody]
		for pos := irefBody + 4; pos < irefEnd; {
			typ, body, end, ok := nextISOBox(out, pos, irefEnd)
			if !ok {
				break
			}
			if typ == "cdsc" {
				var fromID uint32
				if ver == 0 && body+2 <= end {
					fromID = uint32(binary.BigEndian.Uint16(out[body : body+2]))
				} else if ver == 1 && body+4 <= end {
					fromID = binary.BigEndian.Uint32(out[body : body+4])
				}
				if metaItems[fromID] {
					copy(out[pos+4:pos+8], "free")
				}
			}
			pos = end
		}
	}

	// 4. Strip embedded ICC display profiles (colr "prof" / "rICC") inside iprp -> ipco.
	if iprpBody >= 0 {
		for pos := iprpBody; pos < iprpEnd; {
			typ, body, end, ok := nextISOBox(out, pos, iprpEnd)
			if !ok {
				break
			}
			if typ == "ipco" {
				for cpos := body; cpos < end; {
					ctyp, cbody, cend, cok := nextISOBox(out, cpos, end)
					if !cok {
						break
					}
					if ctyp == "colr" && cbody+4 <= cend {
						colourType := string(out[cbody : cbody+4])
						if colourType == "prof" || colourType == "rICC" {
							copy(out[cpos+4:cpos+8], "free")
							clear(out[cbody:cend])
							stripped = true
						}
					}
					cpos = cend
				}
			}
			pos = end
		}
	}

	if !stripped {
		return data
	}
	return out
}

// StripBase64PasteImageMetadata decodes a base64-encoded image up to
// MaxPasteImageBytes, strips embedded metadata when it is a complete
// PNG, JPEG, WebP, GIF, TIFF, AVIF, or HEIC image, and returns the
// stripped base64 string (or encoded unchanged when not applicable).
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
