package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/wyiu/veyport/hub/internal/model"
	"github.com/wyiu/veyport/proto/fileview"
	pb "github.com/wyiu/veyport/proto/veyport/v1"
	"google.golang.org/protobuf/proto"
)

func previewJPEGFixture(t *testing.T, width, height int) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := jpeg.Encode(&out, image.NewGray(image.Rect(0, 0, width, height)), nil); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func previewJPEGSegment(marker byte, payload []byte) []byte {
	sz := len(payload) + 2
	return append([]byte{0xff, marker, byte(sz >> 8), byte(sz)}, payload...)
}

type mpoFixture struct {
	data    []byte
	tiff    []byte
	entries []byte
}

const mpoFixtureIFD = 12

func previewMPOFixture(order binary.ByteOrder, primary []byte, metadata []byte, extras ...[]byte) mpoFixture {
	return previewMPOFixtureWithOptionalFields(order, primary, metadata, false, extras...)
}

// Deliberately leave space before the IFD and the out-of-line entry array.
// The first JPEG has a different offset convention from the other frames.
func previewMPOFixtureWithOptionalFields(order binary.ByteOrder, primary []byte, metadata []byte, optional bool, extras ...[]byte) mpoFixture {
	n := 1 + len(extras)
	tagCount := 3
	if optional {
		tagCount = 5
	}
	entryArray := mpoFixtureIFD + 2 + tagCount*12 + 8
	uidList := entryArray + n*16
	tiffSize := uidList
	if optional {
		tiffSize += n*33 + 18 // ImageUIDList and a one-field attribute IFD.
	}
	tiff := make([]byte, tiffSize)
	order.PutUint16(tiff, 0x4949)
	if order == binary.BigEndian {
		order.PutUint16(tiff, 0x4d4d)
	}
	order.PutUint16(tiff[2:], 42)
	order.PutUint32(tiff[4:], mpoFixtureIFD)
	order.PutUint16(tiff[mpoFixtureIFD:], uint16(tagCount))
	setTag := func(field []byte, tag, typ uint16, count, value uint32) {
		order.PutUint16(field, tag)
		order.PutUint16(field[2:], typ)
		order.PutUint32(field[4:], count)
		order.PutUint32(field[8:], value)
	}
	setTag(mpoFixtureTag(tiff, 0), 0xb000, 7, 4, 0)
	copy(mpoFixtureTag(tiff, 0)[8:], "0100")
	setTag(mpoFixtureTag(tiff, 1), 0xb001, 4, 1, uint32(n))
	setTag(mpoFixtureTag(tiff, 2), 0xb002, 7, uint32(n*16), uint32(entryArray))
	if optional {
		setTag(mpoFixtureTag(tiff, 3), 0xb003, 7, uint32(n*33), uint32(uidList))
		setTag(mpoFixtureTag(tiff, 4), 0xb004, 4, 1, uint32(n))
		attrIFD := uidList + n*33
		order.PutUint32(tiff[mpoFixtureIFD+2+tagCount*12:], uint32(attrIFD))
		order.PutUint16(tiff[attrIFD:], 1)
		setTag(tiff[attrIFD+2:], 0xb101, 4, 1, 1)
	}

	indexStart := 2 + len(metadata)
	tiffStart := indexStart + 8
	primarySize := len(primary) + len(metadata) + len(tiff) + 8
	entries := tiff[entryArray:uidList]
	order.PutUint32(entries, 0x20030000)
	order.PutUint32(entries[4:], uint32(primarySize))
	frameStart := primarySize
	for i, extra := range extras {
		entry := entries[16*(i+1):]
		order.PutUint32(entry[4:], uint32(len(extra)))
		order.PutUint32(entry[8:], uint32(frameStart-tiffStart))
		frameStart += len(extra)
	}
	data := append(append([]byte(nil), primary[:2]...), metadata...)
	data = append(data, previewJPEGSegment(0xe2, append([]byte("MPF\x00"), tiff...))...)
	data = append(data, primary[2:]...)
	for _, extra := range extras {
		data = append(data, extra...)
	}
	return mpoFixture{data, data[tiffStart : tiffStart+len(tiff)], data[tiffStart+entryArray : tiffStart+uidList]}
}

func mpoFixtureTag(tiff []byte, index int) []byte {
	start := mpoFixtureIFD + 2 + index*12
	return tiff[start : start+12]
}

const testPreviewRanges = "X-Veyport-Preview-Ranges"

func TestPreviewHTTPMultipicturePreservesDownloadAndAudits(t *testing.T) {
	primary := previewJPEGFixture(t, 19, 11)
	aux := previewJPEGFixture(t, 3, 2)
	// A little-endian EXIF IFD with orientation 6.
	exif := previewJPEGSegment(0xe1, []byte("Exif\x00\x00II\x2a\x00\x08\x00\x00\x00\x01\x00\x12\x01\x03\x00\x01\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00"))
	profile := previewJPEGSegment(0xe2, []byte("ICC_PROFILE\x00\x01\x01test ICC bytes"))
	xmp := previewJPEGSegment(0xe1, []byte("http://ns.adobe.com/xap/1.0/\x00hdrgm:Version"))
	hdr := previewJPEGSegment(0xe2, []byte("urn:iso:std:iso:ts:21496:-1\x00"))
	app10 := previewJPEGSegment(0xea, []byte("opaque APP10"))
	metadata := bytes.Join([][]byte{exif, xmp, profile, hdr, app10}, nil)
	for _, tc := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"primary photo.MPO", binary.LittleEndian},
		{"primary photo.JPEG", binary.BigEndian},
		{"primary photo.jpg", binary.BigEndian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, token, node := testServerWithAgent(t)
			path := "/photos/" + tc.name
			fixture := previewMPOFixture(tc.order, primary, metadata, aux)
			stream := registerPreviewReply(s, node, fixture.data, int64(len(fixture.data)))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/servers/"+node+"/files/image?path="+url.QueryEscape(path), nil)
			req.Header.Set("Authorization", testBearerPrefix+token)
			rec := httptest.NewRecorder()
			s.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			for header, want := range map[string]string{
				"Content-Type":                 "image/jpeg",
				"Content-Length":               strconv.Itoa(len(fixture.data)),
				"Content-Disposition":          fmt.Sprintf("attachment; filename=%q", tc.name),
				"Cross-Origin-Resource-Policy": "same-origin",
			} {
				if got := rec.Header().Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
			if !bytes.Equal(rec.Body.Bytes(), fixture.data) {
				t.Fatal("response body differs from original MPO")
			}
			select {
			case read := <-stream.requests:
				if read.GetPath() != path || read.GetMode() != pb.FileReadMode_FILE_READ_MODE_IMAGE || len(stream.requests) != 0 {
					t.Fatalf("expected one image read of the original, got %v", read)
				}
			default:
				t.Fatal("photo read did not reach the agent")
			}
			preview := applyTestPreviewRanges(t, rec.Body.Bytes(), rec.Header().Get(testPreviewRanges))
			wantPreview := bytes.Join([][]byte{primary[:2], exif, profile, primary[2:]}, nil)
			if !bytes.Equal(preview, wantPreview) {
				t.Fatal("preview did not retain just the original primary raster and its EXIF and ICC metadata")
			}
			img, err := jpeg.Decode(bytes.NewReader(preview))
			if err != nil || img.Bounds().Size() != image.Pt(19, 11) {
				t.Fatalf("preview did not decode as the primary image: %v, %v", img, err)
			}
			audit, _, err := s.store.ListAuditLogs(model.AuditFilter{Action: proto.String(model.AuditFileRead)})
			if err != nil || len(audit) != 1 || audit[0].Target == nil || *audit[0].Target != node || audit[0].Detail == nil || *audit[0].Detail != path {
				t.Fatalf("expected one file read audit entry for %s on %s, got %#v, %v", path, node, audit, err)
			}
		})
	}
}

func applyTestPreviewRanges(t *testing.T, data []byte, value string) []byte {
	t.Helper()
	spans := strings.Split(value, ",")
	if value == "" || len(spans) > 64 {
		t.Fatalf("invalid preview ranges %q", value)
	}
	previous := 0
	var preview []byte
	for _, span := range spans {
		startText, endText, ok := strings.Cut(span, ":")
		start, startErr := strconv.Atoi(startText)
		end, endErr := strconv.Atoi(endText)
		if !ok || startErr != nil || endErr != nil || start < previous || end <= start || end > len(data) {
			t.Fatalf("invalid preview ranges %q", value)
		}
		preview = append(preview, data[start:end]...)
		previous = end
	}
	return preview
}

func TestPreviewMultipictureRejectsIncompleteOrInvalidIndex(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	aux := previewJPEGFixture(t, 2, 3)
	order := binary.LittleEndian
	for _, tc := range []struct {
		name   string
		damage func(mpoFixture) []byte
	}{
		{"unindexed extra image", func(f mpoFixture) []byte { return append(append([]byte(nil), primary...), aux...) }},
		{"unindexed trailing byte", func(f mpoFixture) []byte { return append(f.data, 0) }},
		{"missing trailer", func(f mpoFixture) []byte { return f.data[:len(f.data)-1] }},
		{"invalid TIFF order", func(f mpoFixture) []byte { f.tiff[0] = 0; return f.data }},
		{"IFD points beyond APP2", func(f mpoFixture) []byte { order.PutUint32(f.tiff[4:], uint32(len(f.tiff))); return f.data }},
		{"MP entries point into IFD", func(f mpoFixture) []byte { order.PutUint32(mpoFixtureTag(f.tiff, 2)[8:], 12); return f.data }},
		{"MP entries extend beyond APP2", func(f mpoFixture) []byte {
			order.PutUint32(mpoFixtureTag(f.tiff, 2)[8:], uint32(len(f.tiff)-1))
			return f.data
		}},
		{"wrong MP entry array count", func(f mpoFixture) []byte { order.PutUint32(mpoFixtureTag(f.tiff, 2)[4:], 16); return f.data }},
		{"primary size disagrees with EOI", func(f mpoFixture) []byte { f.entries[4]--; return f.data }},
		{"primary offset nonzero", func(f mpoFixture) []byte { f.entries[8] = 1; return f.data }},
		{"auxiliary offset overlaps primary", func(f mpoFixture) []byte { f.entries[24]--; return f.data }},
		{"auxiliary offset skips bytes", func(f mpoFixture) []byte { f.entries[24]++; return f.data }},
		{"auxiliary offset overflows", func(f mpoFixture) []byte { order.PutUint32(f.entries[24:], ^uint32(0)); return f.data }},
		{"auxiliary size overflows", func(f mpoFixture) []byte { order.PutUint32(f.entries[20:], ^uint32(0)); return f.data }},
		{"unsupported auxiliary data format", func(f mpoFixture) []byte { f.entries[19] = 1; return f.data }},
		{"broken auxiliary codestream", func(f mpoFixture) []byte { f.data[len(f.data)-len(aux)+1] = 0; return f.data }},
		{"broken unneeded attribute IFD offset", func(f mpoFixture) []byte { order.PutUint32(f.tiff[50:], ^uint32(0)); return f.data }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := previewMPOFixture(order, primary, nil, aux)
			if validImage(t.Context(), tc.damage(f), "image/jpeg") {
				t.Fatal("invalid multipicture JPEG was accepted")
			}
		})
	}
}

func TestPreviewMultipictureOptionalIndexFields(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	aux := previewJPEGFixture(t, 2, 3)
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		complete := previewMPOFixtureWithOptionalFields(order, primary, nil, true, aux)
		if !validImage(t.Context(), complete.data, "image/jpeg") {
			t.Fatalf("well-formed %s ImageUIDList, TotalFrames, or attribute IFD was rejected", order)
		}
	}

	order := binary.LittleEndian
	for _, tc := range []struct {
		name   string
		damage func(f mpoFixture, attrs []byte)
	}{
		{"ImageUIDList wrong field type", func(f mpoFixture, attrs []byte) {
			order.PutUint16(mpoFixtureTag(f.tiff, 3)[2:], 1) // BYTE has the same width as UNDEFINED.
		}},
		{"ImageUIDList wrong count", func(f mpoFixture, attrs []byte) {
			order.PutUint32(mpoFixtureTag(f.tiff, 3)[4:], 65)
		}},
		{"ImageUIDList truncated within APP2", func(f mpoFixture, attrs []byte) {
			order.PutUint32(mpoFixtureTag(f.tiff, 3)[8:], uint32(len(f.tiff)-1))
		}},
		{"TotalFrames wrong field type", func(f mpoFixture, attrs []byte) {
			order.PutUint16(mpoFixtureTag(f.tiff, 4)[2:], 7)
		}},
		{"TotalFrames wrong count", func(f mpoFixture, attrs []byte) {
			order.PutUint32(mpoFixtureTag(f.tiff, 4)[4:], 0)
		}},
		{"attribute tag misplaced in index", func(f mpoFixture, attrs []byte) {
			order.PutUint16(mpoFixtureTag(f.tiff, 4), 0xb201)
			order.PutUint32(mpoFixtureTag(f.tiff, 4)[8:], 0x00030001)
		}},
		{"index tags out of order", func(f mpoFixture, attrs []byte) {
			first, second := mpoFixtureTag(f.tiff, 0), mpoFixtureTag(f.tiff, 1)
			saved := bytes.Clone(first)
			copy(first, second)
			copy(second, saved)
		}},
		{"secondary index after primary index", func(f mpoFixture, attrs []byte) {
			order.PutUint16(attrs[2:], 0xb001)
		}},
		{"attribute value crosses APP2 boundary", func(f mpoFixture, attrs []byte) {
			order.PutUint16(attrs[4:], 5) // RATIONAL values require eight bytes.
			order.PutUint32(attrs[10:], uint32(len(f.tiff)-1))
		}},
		{"attribute IFD chain loops", func(f mpoFixture, attrs []byte) {
			order.PutUint32(attrs[14:], uint32(len(f.tiff)-len(attrs)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := previewMPOFixtureWithOptionalFields(order, primary, nil, true, aux)
			attrsOffset := order.Uint32(f.tiff[mpoFixtureIFD+2+5*12:])
			tc.damage(f, f.tiff[attrsOffset:])
			if validImage(t.Context(), f.data, "image/jpeg") {
				t.Fatal("invalid optional MPF metadata was accepted")
			}
		})
	}
}

func TestPreviewMultipictureCaptureCountDiffersFromStoredFrames(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	aux := previewJPEGFixture(t, 2, 3)
	for _, captured := range []uint32{1, 23} {
		t.Run(strconv.FormatUint(uint64(captured), 10), func(t *testing.T) {
			order := binary.BigEndian
			f := previewMPOFixtureWithOptionalFields(order, primary, nil, true, aux)
			order.PutUint32(mpoFixtureTag(f.tiff, 4)[8:], captured)
			if !validImage(t.Context(), f.data, "image/jpeg") {
				t.Fatalf("capture count %d is valid with two stored JPEGs", captured)
			}
		})
	}
}

func TestPreviewMultipictureDependencyEntries(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	aux := previewJPEGFixture(t, 2, 3)
	const (
		parent         = 0x80000000
		child          = 0x40000000
		representative = 0x20000000
		baseline       = 0x030000
		thumbnail      = 0x010001
		disparity      = 0x020002
		gainMap        = 0x050000
	)
	type entry struct {
		attributes    uint32
		first, second uint16
	}
	for _, tc := range []struct {
		name    string
		entries []entry
		valid   bool
	}{
		{"Apple gain map without dependency flags", []entry{{baseline, 0, 0}, {}}, true},
		{"one dependent thumbnail", []entry{{baseline | parent, 2, 0}, {thumbnail | child, 0, 0}}, true},
		{"two distinct dependents", []entry{{baseline | parent | representative, 2, 3}, {thumbnail | child, 0, 0}, {gainMap | child, 0, 0}}, true},
		{"independent parent and child groups", []entry{{disparity | parent, 4, 0}, {thumbnail | child, 0, 0}, {disparity | parent, 2, 0}, {thumbnail | child, 0, 0}}, true},
		{"first link points to its own entry", []entry{{parent, 1, 0}, {child, 0, 0}}, false},
		{"second link points to its own entry", []entry{{child, 0, 0}, {parent, 1, 2}}, false},
		{"second link without a first", []entry{{parent, 0, 2}, {child, 0, 0}}, false},
		{"both links to the same child", []entry{{parent, 2, 2}, {child, 0, 0}}, false},
		{"first link beyond the index", []entry{{parent, 3, 0}, {child, 0, 0}}, false},
		{"second link beyond the index", []entry{{parent, 2, 3}, {child, 0, 0}}, false},
		{"links without a parent flag", []entry{{baseline, 2, 0}, {}}, false},
		{"parent flag without any links", []entry{{parent, 0, 0}, {}}, false},
		{"link targets an entry without a child flag", []entry{{parent, 2, 0}, {}}, false},
		{"child flag without an incoming link", []entry{{}, {child, 0, 0}}, false},
		{"child links back to its parent", []entry{{parent, 2, 0}, {child, 1, 0}}, false},
		{"nested dependent", []entry{{disparity | parent, 2, 0}, {disparity | parent | child, 3, 0}, {disparity | child, 0, 0}}, false},
		{"reciprocal parent and child flags", []entry{{parent | child, 2, 0}, {parent | child, 1, 0}}, false},
		{"reserved flag bit 27", []entry{{0x08000000, 0, 0}, {}}, false},
		{"reserved flag bit 28", []entry{{0x10000000, 0, 0}, {}}, false},
		{"multiple representative images", []entry{{representative, 0, 0}, {representative, 0, 0}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order := binary.LittleEndian
			extras := make([][]byte, len(tc.entries)-1)
			for i := range extras {
				extras[i] = aux
			}
			f := previewMPOFixture(order, primary, nil, extras...)
			for i, image := range tc.entries {
				record := f.entries[16*i:]
				order.PutUint32(record, image.attributes)
				order.PutUint16(record[12:], image.first)
				order.PutUint16(record[14:], image.second)
			}
			if got := validImage(t.Context(), f.data, "image/jpeg"); got != tc.valid {
				t.Errorf("valid=%t, want %t", got, tc.valid)
			}
		})
	}
}

type mpfAttributeFixture struct {
	tag, kind uint16
	count     uint32
	value     []byte
}

func previewMPFAttributeSegment(order binary.ByteOrder, fields ...mpfAttributeFixture) []byte {
	tiff := make([]byte, 8+2+len(fields)*12+4)
	header := "II\x2a\x00"
	if order == binary.BigEndian {
		header = "MM\x00\x2a"
	}
	copy(tiff, header)
	order.PutUint32(tiff[4:], 8)
	order.PutUint16(tiff[8:], uint16(len(fields)))
	for i, field := range fields {
		entry := tiff[10+i*12:]
		order.PutUint16(entry, field.tag)
		order.PutUint16(entry[2:], field.kind)
		order.PutUint32(entry[4:], field.count)
		if len(field.value) <= 4 {
			copy(entry[8:], field.value)
		} else {
			order.PutUint32(entry[8:], uint32(len(tiff)))
			tiff = append(tiff, field.value...)
		}
	}
	return previewJPEGSegment(0xe2, append([]byte("MPF\x00"), tiff...))
}

func TestPreviewMultipictureAttributeValues(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	aux := previewJPEGFixture(t, 2, 3)
	const unknown = ^uint32(0)
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		words := func(values ...uint32) []byte {
			data := make([]byte, 4*len(values))
			for i, value := range values {
				order.PutUint32(data[4*i:], value)
			}
			return data
		}
		fields := []mpfAttributeFixture{
			{0xb000, 7, 4, []byte("0100")},
			{0xb101, 4, 1, words(unknown)}, // Unknown individual image number.
			{0xb201, 4, 1, words(0x03040230)},
			{0xb202, 5, 1, words(0, 1)},
			{0xb203, 5, 1, words(5, 5)},
			{0xb204, 4, 1, words(1)},
			{0xb205, 10, 1, words(unknown, unknown)}, // Unknown convergence.
			{0xb206, 5, 1, words(unknown, unknown)},  // Unknown baseline length.
			{0xb207, 10, 1, words(90, 1)},
			{0xb208, 10, 1, words(unknown, 1)}, // A negative axis value.
			{0xb209, 10, 1, words(0, 1)},
			{0xb20a, 10, 1, words(0, 1)},
			{0xb20b, 10, 1, words(180, unknown)}, // A negative denominator.
			{0xb20c, 10, 1, words(0, 1)},
			{0xb20d, 10, 1, words(0, 1)},
			{0xc001, 7, 5, []byte("extra")}, // A bounded, unknown tag.
		}
		check := func(t *testing.T, attrs []mpfAttributeFixture, want bool) {
			t.Helper()
			app := previewMPFAttributeSegment(order, attrs...)
			secondary := bytes.Join([][]byte{aux[:2], app, aux[2:]}, nil)
			f := previewMPOFixture(order, primary, nil, secondary)
			if got := validImage(t.Context(), f.data, "image/jpeg"); got != want {
				t.Errorf("%s attribute IFD valid=%t, want %t", order, got, want)
			}
		}
		t.Run(order.String()+"/known and unknown fields", func(t *testing.T) {
			check(t, fields, true)
		})
		t.Run(order.String()+"/one dimensional panorama", func(t *testing.T) {
			single := append([]mpfAttributeFixture(nil), fields...)
			single[2].value = words(0x00030001)
			check(t, single, true)
		})
		t.Run(order.String()+"/missing auxiliary version", func(t *testing.T) {
			check(t, fields[1:], false)
		})

		for _, tc := range []struct {
			name  string
			index int
			field mpfAttributeFixture
		}{
			{"version value", 0, mpfAttributeFixture{0xb000, 7, 4, []byte("0200")}},
			{"version type", 0, mpfAttributeFixture{0xb000, 2, 4, []byte("0100")}},
			{"version count", 0, mpfAttributeFixture{0xb000, 7, 3, []byte("010")}},
			{"individual number type", 1, mpfAttributeFixture{0xb101, 3, 2, words(1)}},
			{"panorama mode", 2, mpfAttributeFixture{0xb201, 4, 1, words(0x03040231)}},
			{"panorama missing starting position", 2, mpfAttributeFixture{0xb201, 4, 1, words(0x03040030)}},
			{"panorama missing zigzag column height", 2, mpfAttributeFixture{0xb201, 4, 1, words(0x00040230)}},
			{"horizontal overlap above one", 3, mpfAttributeFixture{0xb202, 5, 1, words(2, 1)}},
			{"vertical overlap denominator", 4, mpfAttributeFixture{0xb203, 5, 1, words(1, 0)}},
			{"viewpoint number count", 5, mpfAttributeFixture{0xb204, 4, 2, words(1, 2)}},
			{"convergence angle above range", 6, mpfAttributeFixture{0xb205, 10, 1, words(181, 1)}},
			{"baseline length denominator", 7, mpfAttributeFixture{0xb206, 5, 1, words(1, 0)}},
			{"divergence angle above range", 8, mpfAttributeFixture{0xb207, 10, 1, words(91, 1)}},
			{"axis distance type", 9, mpfAttributeFixture{0xb208, 5, 1, words(1, 1)}},
			{"axis distance denominator", 10, mpfAttributeFixture{0xb209, 10, 1, words(1, 0)}},
			{"yaw angle below range", 12, mpfAttributeFixture{0xb20b, 10, 1, words(181, unknown)}},
			{"roll angle denominator", 14, mpfAttributeFixture{0xb20d, 10, 1, words(1, 0)}},
		} {
			t.Run(order.String()+"/"+tc.name, func(t *testing.T) {
				malformed := append([]mpfAttributeFixture(nil), fields...)
				malformed[tc.index] = tc.field
				check(t, malformed, false)
			})
		}
	}
}

func TestPreviewMultipictureImageUniqueIDs(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	aux := previewJPEGFixture(t, 2, 3)
	const id = "d4Add426C6414ab89E109CBdb3B3A963"
	for _, tc := range []struct {
		name, first, second string
		valid               bool
	}{
		{"unspecified", "", "", true},
		{"hexadecimal identifier", "", id + "\x00", true},
		{"first image identifier", id + "\x00", "", false},
		{"non-hexadecimal identifier", "", "z" + id[1:] + "\x00", false},
		{"identifier missing terminator", "", id + "f", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order := binary.LittleEndian
			f := previewMPOFixtureWithOptionalFields(order, primary, nil, true, aux)
			offset := order.Uint32(mpoFixtureTag(f.tiff, 3)[8:])
			copy(f.tiff[offset:offset+33], tc.first)
			copy(f.tiff[offset+33:offset+66], tc.second)
			if got := validImage(t.Context(), f.data, "image/jpeg"); got != tc.valid {
				t.Errorf("ImageUIDList valid=%t, want %t", got, tc.valid)
			}
		})
	}
}

func TestPreviewMultipictureIndexesAuxiliaryFramesByOffset(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	small := previewJPEGFixture(t, 2, 3)
	larger := previewJPEGFixture(t, 17, 29)
	// This auxiliary image includes an attribute-only MPF IFD.
	attrs := previewMPFAttributeSegment(binary.LittleEndian,
		mpfAttributeFixture{0xb000, 7, 4, []byte("0100")},
		mpfAttributeFixture{0xb101, 4, 1, []byte{2, 0, 0, 0}},
	)
	small = bytes.Join([][]byte{small[:2], attrs, small[2:]}, nil)
	f := previewMPOFixture(binary.LittleEndian, primary, nil, small, larger)
	tmp := bytes.Clone(f.entries[16:32])
	copy(f.entries[16:32], f.entries[32:])
	copy(f.entries[32:], tmp)
	if !validImage(t.Context(), f.data, "image/jpeg") {
		t.Fatal("table order of auxiliary entries should not affect valid, contiguous JPEGs")
	}
}

func TestPreviewMultipictureWorkLimits(t *testing.T) {
	primary := previewJPEGFixture(t, 13, 10)
	tiny := previewJPEGFixture(t, 1, 1)
	t.Run("frame count", func(t *testing.T) {
		aux := make([][]byte, 16)
		for i := range aux {
			aux[i] = tiny
		}
		within := previewMPOFixture(binary.LittleEndian, primary, nil, aux[:15]...)
		if !validImage(t.Context(), within.data, "image/jpeg") {
			t.Fatal("16 small frames should fit the frame limit")
		}
		over := previewMPOFixture(binary.LittleEndian, primary, nil, aux...)
		if validImage(t.Context(), over.data, "image/jpeg") {
			t.Fatal("17 frames exceeded the frame limit")
		}
	})
	t.Run("combined decoded pixels", func(t *testing.T) {
		large := previewJPEGFixture(t, 4096, 4096)
		if !validImage(t.Context(), large, "image/jpeg") {
			t.Fatal("a frame at the pixel limit should be valid by itself")
		}
		f := previewMPOFixture(binary.BigEndian, primary, nil, large, large, large, large)
		if len(f.data) > fileview.MaxFileSize {
			t.Fatal("aggregate test exceeded the transport limit")
		}
		if validImage(t.Context(), f.data, "image/jpeg") {
			t.Fatal("multipicture decode exceeded the aggregate pixel limit")
		}
	})
	t.Run("preview ranges", func(t *testing.T) {
		retained := previewJPEGSegment(0xe0, []byte("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"))
		omitted := previewJPEGSegment(0xea, []byte("opaque APP10"))
		pair := append(omitted, retained...)
		within := previewMPOFixture(binary.LittleEndian, primary, bytes.Repeat(pair, 62), tiny)
		if !validImage(t.Context(), within.data, "image/jpeg") {
			t.Fatal("64 preview ranges should fit")
		}
		over := previewMPOFixture(binary.LittleEndian, primary, bytes.Repeat(pair, 63), tiny)
		if validImage(t.Context(), over.data, "image/jpeg") {
			t.Fatal("65 preview ranges exceeded the header limit")
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		f := previewMPOFixture(binary.LittleEndian, primary, nil, tiny)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if validImage(ctx, f.data, "image/jpeg") {
			t.Fatal("canceled MPO was accepted")
		}
	})
}

func TestPreviewHTTPSingleJPEGWithMPF(t *testing.T) {
	s, token, node := testServerWithAgent(t)
	primary := previewJPEGFixture(t, 19, 11)
	aux := previewJPEGFixture(t, 3, 2)
	makeExtracted := func(version string, includeAttribute bool) []byte {
		order := binary.LittleEndian
		fields := []mpfAttributeFixture{{0xb000, 7, 4, []byte(version)}}
		if includeAttribute {
			fields = append(fields, mpfAttributeFixture{0xb101, 4, 1, []byte{2, 0, 0, 0}})
		}
		app := previewMPFAttributeSegment(order, fields...)
		return bytes.Join([][]byte{primary[:2], app, primary[2:]}, nil)
	}
	one := previewMPOFixture(binary.LittleEndian, primary, nil)
	oversized := previewMPOFixture(binary.LittleEndian, primary, nil)
	binary.LittleEndian.PutUint32(oversized.entries[4:], uint32(len(oversized.data)+1))
	badOffset := previewMPOFixture(binary.LittleEndian, primary, nil)
	binary.LittleEndian.PutUint32(badOffset.entries[8:], 1)
	multi := previewMPOFixture(binary.LittleEndian, primary, nil, aux)
	extracted := makeExtracted("0100", true)
	for _, tc := range []struct {
		name   string
		data   []byte
		status int
	}{
		{"one indexed frame", one.data, http.StatusOK},
		{"one indexed frame big endian", previewMPOFixture(binary.BigEndian, primary, nil).data, http.StatusOK},
		{"extracted JPEG with attributes", extracted, http.StatusOK},
		{"one indexed frame with stale size", oversized.data, http.StatusUnsupportedMediaType},
		{"one indexed frame with stale offset", badOffset.data, http.StatusUnsupportedMediaType},
		{"one indexed frame with trailing bytes", append(bytes.Clone(one.data), 0), http.StatusUnsupportedMediaType},
		{"extracted JPEG with trailing bytes", append(bytes.Clone(extracted), 0), http.StatusUnsupportedMediaType},
		{"extracted JPEG with malformed version", makeExtracted("0200", true), http.StatusUnsupportedMediaType},
		{"version-only directory", makeExtracted("0100", false), http.StatusUnsupportedMediaType},
		{"multi-image index with its auxiliary removed", multi.data[:len(multi.data)-len(aux)], http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerPreviewReply(s, node, tc.data, int64(len(tc.data)))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/servers/"+node+"/files/image?path=/standalone.JPEG", nil)
			req.Header.Set("Authorization", testBearerPrefix+token)
			rec := httptest.NewRecorder()
			s.routes().ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get(testPreviewRanges) != "" {
				t.Fatalf("HTTP %d, ranges %q, want HTTP %d without ranges", rec.Code, rec.Header().Get(testPreviewRanges), tc.status)
			}
			if tc.status == http.StatusOK && !bytes.Equal(rec.Body.Bytes(), tc.data) {
				t.Fatal("single-image JPEG response differs from the original")
			}
		})
	}
}

func TestPreviewHTTPJPEGErrorsAndOrdinaryImage(t *testing.T) {
	primary := previewJPEGFixture(t, 3, 2)
	var pngImage bytes.Buffer
	if err := png.Encode(&pngImage, image.NewGray(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	s, token, node := testServerWithAgent(t)
	for _, tc := range []struct {
		name   string
		path   string
		data   []byte
		status int
	}{
		{"unsupported extension", "fixture.gif", primary, http.StatusUnsupportedMediaType},
		{"incorrect MIME", "fixture.mpo", []byte("wrong file type"), http.StatusUnsupportedMediaType},
		{"broken MP index", "fixture.jpg", append(append([]byte(nil), primary[:2]...), append(previewJPEGSegment(0xe2, []byte("MPF\x00")), primary[2:]...)...), http.StatusUnsupportedMediaType},
		{"unexplained JPEG trailer", "fixture.JPEG", append(bytes.Clone(primary), 0), http.StatusUnsupportedMediaType},
		{"plain JPEG", "fixture.JPG", primary, http.StatusOK},
		{"plain PNG", "fixture.PNG", pngImage.Bytes(), http.StatusOK},
		{"still WebP", "fixture.WEBP", decodePreviewFixture(t, translucentStillWebP), http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := registerPreviewReply(s, node, tc.data, int64(len(tc.data)))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/servers/"+node+"/files/image?path=/"+tc.path, nil)
			req.Header.Set("Authorization", testBearerPrefix+token)
			rec := httptest.NewRecorder()
			s.routes().ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get(testPreviewRanges) != "" {
				t.Fatalf("HTTP %d, header %q, want HTTP %d without preview ranges", rec.Code, rec.Header().Get(testPreviewRanges), tc.status)
			}
			if tc.status == http.StatusOK && !bytes.Equal(rec.Body.Bytes(), tc.data) {
				t.Fatal("ordinary image response body differs from original")
			}
			if tc.path == "fixture.gif" && len(stream.requests) != 0 {
				t.Fatal("unsupported format reached agent")
			}
		})
	}
}
