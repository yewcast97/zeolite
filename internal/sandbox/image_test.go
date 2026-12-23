package sandbox

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"testing"
)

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

func makePNGChunk(typ string, payload []byte) []byte {
	var out bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	out.Write(lenBuf[:])
	out.WriteString(typ)
	out.Write(payload)
	crc := crc32.NewIEEE()
	crc.Write([]byte(typ))
	crc.Write(payload)
	binary.BigEndian.PutUint32(lenBuf[:], crc.Sum32())
	out.Write(lenBuf[:])
	return out.Bytes()
}

func TestStripPasteImageMetadata(t *testing.T) {
	// 1. Complete PNG with eXIf, tEXt, iTXt, zTXt, tIME, and iCCP chunks:
	//    all metadata chunks are stripped while decoded pixels stay exact.
	img := image.NewNRGBA(image.Rect(0, 0, 2, 2))
	img.SetNRGBA(0, 0, color.NRGBA{R: 12, G: 34, B: 56, A: 255})
	var basePNG bytes.Buffer
	if err := png.Encode(&basePNG, img); err != nil {
		t.Fatal(err)
	}
	rawPNG := basePNG.Bytes()
	// Insert metadata chunks right before the final 12-byte IEND chunk.
	iendOff := len(rawPNG) - 12
	var withMeta bytes.Buffer
	withMeta.Write(rawPNG[:iendOff])
	withMeta.Write(makePNGChunk("eXIf", []byte("GPS:37.7749,-122.4194")))
	withMeta.Write(makePNGChunk("tEXt", []byte("Author\x00alice")))
	withMeta.Write(makePNGChunk("iTXt", []byte("XML:com.adobe.xmp\x00\x00\x00\x00\x00+11:00")))
	withMeta.Write(makePNGChunk("zTXt", []byte("Software\x00\x00compressed")))
	withMeta.Write(makePNGChunk("tIME", []byte{0x07, 0xea, 12, 18, 17, 0, 0}))
	withMeta.Write(makePNGChunk("iCCP", []byte("Studio Display\x00\x00profile")))
	withMeta.Write(rawPNG[iendOff:])

	strippedPNG := StripPasteImageMetadata(withMeta.Bytes())
	for _, secret := range []string{"GPS:37.7749", "alice", "+11:00", "Studio Display", "eXIf", "tEXt", "iTXt", "zTXt", "tIME", "iCCP"} {
		if bytes.Contains(strippedPNG, []byte(secret)) {
			t.Errorf("stripped PNG still contains %q", secret)
		}
	}
	decoded, err := png.Decode(bytes.NewReader(strippedPNG))
	if err != nil {
		t.Fatalf("decoding stripped PNG: %v", err)
	}
	if got := color.NRGBAModel.Convert(decoded.At(0, 0)).(color.NRGBA); got != (color.NRGBA{R: 12, G: 34, B: 56, A: 255}) {
		t.Errorf("stripped PNG pixel (0,0) = %+v, want {12 34 56 255}", got)
	}

	// 2. Complete JPEG with APP0 (kept) + APP1 EXIF/XMP + APP2 ICC + APP13 IPTC + COM (stripped) + SOS scan.
	seg := func(marker byte, body []byte) []byte {
		var b bytes.Buffer
		b.Write([]byte{0xff, marker})
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(body)+2))
		b.Write(l[:])
		b.Write(body)
		return b.Bytes()
	}
	var jpegBuf bytes.Buffer
	jpegBuf.Write([]byte{0xff, 0xd8})
	jpegBuf.Write(seg(0xe0, []byte("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")))
	jpegBuf.Write(seg(0xe1, []byte("Exif\x00\x00GPS:37.7749 OffsetTime:+11:00")))
	jpegBuf.Write(seg(0xe2, []byte("ICC_PROFILE\x00Built-in Retina Display")))
	jpegBuf.Write(seg(0xed, []byte("Photoshop 3.0\x00alice")))
	jpegBuf.Write(seg(0xfe, []byte("secret comment")))
	jpegBuf.Write(seg(0xda, []byte{0x01, 0x01, 0x00, 0x00, 0x3f, 0x00}))
	jpegBuf.Write([]byte{0x11, 0x22, 0x33, 0xff, 0xd9})

	strippedJPEG := StripPasteImageMetadata(jpegBuf.Bytes())
	for _, secret := range []string{"GPS:37.7749", "OffsetTime", "Retina Display", "Photoshop", "secret comment"} {
		if bytes.Contains(strippedJPEG, []byte(secret)) {
			t.Errorf("stripped JPEG still contains %q", secret)
		}
	}
	if !bytes.Contains(strippedJPEG, []byte("JFIF")) || !bytes.HasSuffix(strippedJPEG, []byte{0x11, 0x22, 0x33, 0xff, 0xd9}) {
		t.Errorf("stripped JPEG damaged APP0 or scan payload")
	}

	// 3. Complete WebP with VP8X + VP8 + EXIF + XMP + ICCP.
	riffChunk := func(fourCC string, payload []byte) []byte {
		var b bytes.Buffer
		b.WriteString(fourCC)
		var l [4]byte
		binary.LittleEndian.PutUint32(l[:], uint32(len(payload)))
		b.Write(l[:])
		b.Write(payload)
		if len(payload)%2 == 1 {
			b.WriteByte(0)
		}
		return b.Bytes()
	}
	vp8xPayload := []byte{0x20 | 0x08 | 0x04 | 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0} // ICCP+EXIF+XMP+Alpha
	var webpBody bytes.Buffer
	webpBody.WriteString("WEBP")
	webpBody.Write(riffChunk("VP8X", vp8xPayload))
	webpBody.Write(riffChunk("VP8 ", []byte{1, 2, 3, 4}))
	webpBody.Write(riffChunk("EXIF", []byte("GPS:37.7749")))
	webpBody.Write(riffChunk("XMP ", []byte("Author:alice")))
	webpBody.Write(riffChunk("ICCP", []byte("DisplayP3")))
	var webpBuf bytes.Buffer
	webpBuf.WriteString("RIFF")
	var riffLen [4]byte
	binary.LittleEndian.PutUint32(riffLen[:], uint32(webpBody.Len()))
	webpBuf.Write(riffLen[:])
	webpBuf.Write(webpBody.Bytes())

	strippedWebP := StripPasteImageMetadata(webpBuf.Bytes())
	for _, secret := range []string{"GPS:37.7749", "Author:alice", "DisplayP3", "EXIF", "XMP ", "ICCP"} {
		if bytes.Contains(strippedWebP, []byte(secret)) {
			t.Errorf("stripped WebP still contains %q", secret)
		}
	}
	if int(binary.LittleEndian.Uint32(strippedWebP[4:8]))+8 != len(strippedWebP) {
		t.Errorf("stripped WebP RIFF length mismatch: header=%d total=%d", binary.LittleEndian.Uint32(strippedWebP[4:8]), len(strippedWebP))
	}
	// VP8X flags should retain Alpha (0x10) and clear ICCP|EXIF|XMP (0x2c).
	if got := strippedWebP[20]; got != 0x10 {
		t.Errorf("stripped WebP VP8X flags = %#x, want 0x10", got)
	}

	// 4. Synthetic short test stubs are returned unchanged.
	stubPNG := []byte("\x89PNG\r\n\x1a\nimage-bytes")
	if !bytes.Equal(StripPasteImageMetadata(stubPNG), stubPNG) {
		t.Errorf("synthetic PNG stub was altered")
	}
	stubJPEG := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}
	if !bytes.Equal(StripPasteImageMetadata(stubJPEG), stubJPEG) {
		t.Errorf("synthetic JPEG stub was altered")
	}

	// 5. Complete GIF89a with NETSCAPE2.0 animation loop (kept), Comment
	//    Extension (stripped), and XMP Application Extension (stripped).
	var gifBuf bytes.Buffer
	gifBuf.WriteString("GIF89a")
	gifBuf.Write([]byte{1, 0, 1, 0, 0x80, 0, 0}) // 1x1 with 2-entry GCT
	gifBuf.Write([]byte{0, 0, 0, 255, 255, 255}) // GCT
	// NETSCAPE2.0 animation loop extension (kept)
	gifBuf.Write([]byte{0x21, 0xff, 11})
	gifBuf.WriteString("NETSCAPE2.0")
	gifBuf.Write([]byte{3, 1, 0, 0, 0})
	// Comment extension (stripped)
	comment := []byte("GPS:37.7749 Author:alice")
	gifBuf.Write([]byte{0x21, 0xfe, byte(len(comment))})
	gifBuf.Write(comment)
	gifBuf.WriteByte(0)
	// XMP Application extension (stripped)
	gifBuf.Write([]byte{0x21, 0xff, 11})
	gifBuf.WriteString("XMP DataXMP")
	xmpPayload := []byte("+11:00 Melbourne")
	gifBuf.WriteByte(byte(len(xmpPayload)))
	gifBuf.Write(xmpPayload)
	gifBuf.WriteByte(0)
	// 1x1 image descriptor + minimal LZW sub-block
	gifBuf.Write([]byte{0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0})
	gifBuf.WriteByte(0x3b)

	strippedGIF := StripPasteImageMetadata(gifBuf.Bytes())
	for _, secret := range []string{"GPS:37.7749", "alice", "XMP DataXMP", "Melbourne"} {
		if bytes.Contains(strippedGIF, []byte(secret)) {
			t.Errorf("stripped GIF still contains %q", secret)
		}
	}
	if !bytes.Contains(strippedGIF, []byte("NETSCAPE2.0")) {
		t.Errorf("stripped GIF dropped NETSCAPE2.0 animation loop")
	}

	// 6. Complete little-endian TIFF with ImageWidth/Height (kept) + Make +
	//    HostComputer + GPSInfoIFD sub-IFD (all removed and their external
	//    payloads zeroed).
	var tiffBuf bytes.Buffer
	putU16 := func(v uint16) { var b [2]byte; binary.LittleEndian.PutUint16(b[:], v); tiffBuf.Write(b[:]) }
	putU32 := func(v uint32) { var b [4]byte; binary.LittleEndian.PutUint32(b[:], v); tiffBuf.Write(b[:]) }
	tiffBuf.Write([]byte{'I', 'I', '*', 0})
	putU32(8) // IFD0 at offset 8
	// IFD0: 5 entries => 2 + 5*12 + 4 = 66 bytes (offsets 8..74)
	// External data layout:
	//   74..90 (16B): HostComputer = "Alice-MacBookPro"
	//   90..112 (22B): GPS sub-IFD (1 entry: 2 + 12 + 4 = 18B, padded to 22B)
	//   112..136 (24B): GPSLatitude 3 RATIONALs ("37.7749N- Melbourne-GPS!")
	//   136..140 (4B): pixel data
	putU16(5)
	writeEntry := func(tag, typ uint16, cnt, val uint32) {
		putU16(tag)
		putU16(typ)
		putU32(cnt)
		putU32(val)
	}
	writeEntry(0x0100, 4, 1, 1)   // ImageWidth = 1 (kept)
	writeEntry(0x0101, 4, 1, 1)   // ImageLength = 1 (kept)
	writeEntry(0x013c, 2, 16, 74) // HostComputer -> offset 74 (stripped + zeroed)
	writeEntry(0x8825, 4, 1, 90)  // GPSInfoIFD -> offset 90 (stripped + sub-IFD zeroed)
	writeEntry(0x0111, 4, 1, 136) // StripOffsets -> offset 136 (kept untouched!)
	putU32(0)                     // nextIFD = 0
	tiffBuf.WriteString("Alice-MacBookPro")
	// Offset 90: GPS sub-IFD with 1 entry pointing to offset 112 (3 RATIONALs = 24B)
	putU16(1)
	writeEntry(0x0002, 5, 3, 112)
	putU32(0)
	tiffBuf.Write([]byte{0, 0, 0, 0}) // pad 108..112
	tiffBuf.WriteString("37.7749N- Melbourne-GPS!")
	tiffBuf.Write([]byte{0xde, 0xad, 0xbe, 0xef}) // pixel bytes at 136..140

	strippedTIFF := StripPasteImageMetadata(tiffBuf.Bytes())
	for _, secret := range []string{"Alice-MacBookPro", "37.7749N", "Melbourne-GPS"} {
		if bytes.Contains(strippedTIFF, []byte(secret)) {
			t.Errorf("stripped TIFF still contains %q", secret)
		}
	}
	if gotCount := binary.LittleEndian.Uint16(strippedTIFF[8:10]); gotCount != 3 {
		t.Errorf("stripped TIFF IFD0 entry count = %d, want 3", gotCount)
	}
	if !bytes.Equal(strippedTIFF[136:140], []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("stripped TIFF altered pixel bytes at StripOffsets 136")
	}

	// 7. Complete HEIC (ISOBMFF) with Exif item + mime XMP item in mdat and
	//    colr "prof" ICC display profile in iprp->ipco: all metadata extents
	//    are zeroed and box/item types neutralized while image item bytes stay.
	isoBox := func(typ string, body []byte) []byte {
		var b bytes.Buffer
		var sz [4]byte
		binary.BigEndian.PutUint32(sz[:], uint32(8+len(body)))
		b.Write(sz[:])
		b.WriteString(typ)
		b.Write(body)
		return b.Bytes()
	}
	fullBox := func(typ string, ver byte, body []byte) []byte {
		var fb bytes.Buffer
		fb.Write([]byte{ver, 0, 0, 0})
		fb.Write(body)
		return isoBox(typ, fb.Bytes())
	}
	ftyp := isoBox("ftyp", []byte("heic\x00\x00\x00\x00mif1heic"))
	infe := func(id uint16, itemType, extra string) []byte {
		var b bytes.Buffer
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], id)
		b.Write(hdr[:])
		b.WriteString(itemType)
		b.WriteString(extra)
		return fullBox("infe", 2, b.Bytes())
	}
	var iinfBody bytes.Buffer
	iinfBody.Write([]byte{0, 3}) // 3 entries
	iinfBody.Write(infe(1, "hvc1", ""))
	iinfBody.Write(infe(2, "Exif", ""))
	iinfBody.Write(infe(3, "mime", "application/rdf+xml\x00"))
	iinf := fullBox("iinf", 0, iinfBody.Bytes())

	colrProf := isoBox("colr", append([]byte("prof"), []byte("Apple Studio Display ICC")...))
	iprp := isoBox("iprp", isoBox("ipco", colrProf))

	// Build iloc (v0, offset_size=4, length_size=4, base_offset_size=0) with placeholder offsets,
	// compute final mdat start, then fill exact file offsets.
	makeIloc := func(off1, len1, off2, len2, off3, len3 uint32) []byte {
		var b bytes.Buffer
		b.Write([]byte{0x44, 0x00, 0, 3}) // offset=4,len=4,base=0, count=3
		addItem := func(id uint16, off, ln uint32) {
			var tmp [14]byte
			binary.BigEndian.PutUint16(tmp[0:2], id)
			// data_ref=0 (2..4), extent_count=1 (4..6)
			binary.BigEndian.PutUint16(tmp[4:6], 1)
			binary.BigEndian.PutUint32(tmp[6:10], off)
			binary.BigEndian.PutUint32(tmp[10:14], ln)
			b.Write(tmp[:])
		}
		addItem(1, off1, len1)
		addItem(2, off2, len2)
		addItem(3, off3, len3)
		return fullBox("iloc", 0, b.Bytes())
	}
	hevcPixels := []byte("HEVC_FRAME_PIXELS_KEEP")
	exifBytes := []byte("\x00\x00\x00\x06Exif\x00\x00GPS:37.7749,144.9631")
	xmpBytes := []byte("<x:xmpmeta>Melbourne +11:00</x:xmpmeta>")
	placeholderMeta := fullBox("meta", 0, bytes.Join([][]byte{iinf, makeIloc(0, 0, 0, 0, 0, 0), iprp}, nil))
	mdatPayloadStart := uint32(len(ftyp) + len(placeholderMeta) + 8)
	off1 := mdatPayloadStart
	off2 := off1 + uint32(len(hevcPixels))
	off3 := off2 + uint32(len(exifBytes))
	realMeta := fullBox("meta", 0, bytes.Join([][]byte{
		iinf,
		makeIloc(off1, uint32(len(hevcPixels)), off2, uint32(len(exifBytes)), off3, uint32(len(xmpBytes))),
		iprp,
	}, nil))
	mdat := isoBox("mdat", bytes.Join([][]byte{hevcPixels, exifBytes, xmpBytes}, nil))
	heicData := bytes.Join([][]byte{ftyp, realMeta, mdat}, nil)

	strippedHEIC := StripPasteImageMetadata(heicData)
	for _, secret := range []string{"GPS:37.7749", "144.9631", "Melbourne", "Studio Display", "application/rdf+xml"} {
		if bytes.Contains(strippedHEIC, []byte(secret)) {
			t.Errorf("stripped HEIC still contains %q", secret)
		}
	}
	if !bytes.Contains(strippedHEIC, hevcPixels) {
		t.Errorf("stripped HEIC damaged primary HEVC image payload")
	}
	if _, ext, ok := DetectPasteImage(strippedHEIC); !ok || ext != ".heic" {
		t.Errorf("DetectPasteImage on stripped HEIC = (%q, %v), want (.heic, true)", ext, ok)
	}
}
