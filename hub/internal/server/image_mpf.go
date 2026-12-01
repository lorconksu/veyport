package server

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
)

const (
	mpEntrySize       = 16
	mpfParentFlag     = 0x80000000
	mpfChildFlag      = 0x40000000
	mpfRepresentative = 0x20000000
	mpfReservedFlags  = 0x18000000
	mpfDataFormatMask = 0x07000000

	mpfVersionTag      = 0xb000
	tiffLong           = 4
	tiffRational       = 5
	tiffUndefined      = 7
	tiffSignedRational = 10
)

type mpfTIFF struct {
	order binary.ByteOrder
	data  []byte
}

type mpfIFD struct {
	start, end uint64
	tags       []byte
	next       uint32
}

// MP Format offsets are relative to the byte-order marker in APP2. The
// primary entry's image offset is the exception and must be zero.
func mpfFrames(data []byte, primary jpegEnvelope) []imageRange {
	tiff, index, ok := readMPF(data[primary.mpf.start:primary.mpf.end])
	if !ok {
		return nil
	}
	// An extracted individual JPEG can retain its version and attribute
	// fields. Require a complete codestream and an attribute beyond the
	// shared version field to distinguish it from an incomplete index.
	if primary.end == len(data) && index.next == 0 && len(index.tags) > 12 && tiff.validAttributes(index, mpfIFD{}) {
		return []imageRange{{0, primary.end}}
	}

	var attrs mpfIFD
	if index.next != 0 {
		attrs, ok = tiff.directory(index.next)
		if !ok || attrs.next != 0 || attrs.overlaps(index.start, index.end) || !tiff.validAttributes(attrs, index) {
			return nil
		}
	}

	var version bool
	var count uint32
	var entries, uid []byte
	var previous uint16
	for tags := index.tags; len(tags) != 0; tags = tags[12:] {
		tag := tiff.order.Uint16(tags)
		if tag <= previous || tag == 0xb101 || (tag >= 0xb201 && tag <= 0xb20d) {
			return nil
		}
		previous = tag
		value := tiff.value(tags[:12], index, attrs)
		if value == nil {
			return nil
		}
		kind := tiff.order.Uint16(tags[2:])
		switch tag {
		case mpfVersionTag:
			version = validMPFVersion(kind, value)
		case 0xb001: // NumberOfImages
			if kind != tiffLong || len(value) != 4 {
				return nil
			}
			count = tiff.order.Uint32(value)
		case 0xb002: // MPEntry
			if kind != tiffUndefined {
				return nil
			}
			entries = value
		case 0xb003: // ImageUIDList
			if kind != tiffUndefined {
				return nil
			}
			uid = value
		case 0xb004: // TotalFrames
			// This counts physical captures. Editing and adding derived
			// images can change the number of JPEGs stored in the file.
			if kind != tiffLong || len(value) != 4 {
				return nil
			}
		}
	}
	if !version || count == 0 || count > maxPreviewMPOFrames || len(entries) != int(count)*mpEntrySize || !validMPFImageIDs(uid, int(count)) {
		return nil
	}

	if !tiff.validEntryAttributes(entries) {
		return nil
	}

	frames := make([]imageRange, 0, count)
	for i := range count {
		entry := entries[i*mpEntrySize:]
		size := uint64(tiff.order.Uint32(entry[4:]))
		start := uint64(tiff.order.Uint32(entry[8:]))
		if size == 0 {
			return nil
		}
		if i == 0 {
			if start != 0 || size != uint64(primary.end) {
				return nil
			}
		} else {
			start += uint64(primary.mpf.start)
		}
		end := start + size
		if end > uint64(len(data)) {
			return nil
		}
		frames = append(frames, imageRange{int(start), int(end)})
	}
	// The primary entry is first, but the remaining table entries can
	// describe the other JPEGs in a different order than they are laid out.
	slices.SortFunc(frames[1:], func(a, b imageRange) int { return a.start - b.start })
	previousEnd := 0
	for _, frame := range frames {
		if frame.start != previousEnd {
			return nil
		}
		previousEnd = frame.end
	}
	if previousEnd != len(data) {
		return nil
	}
	return frames
}

// The dependency table is in MP Entry order, independently of the order of
// the JPEGs in the file. Validate both ends before sorting the byte ranges.
func (t mpfTIFF) validEntryAttributes(entries []byte) bool {
	count := len(entries) / mpEntrySize
	var children, linked [maxPreviewMPOFrames]bool
	var representative bool
	for i := range count {
		entry := entries[i*mpEntrySize:]
		attrs := t.order.Uint32(entry)
		if attrs&(mpfReservedFlags|mpfDataFormatMask) != 0 {
			return false // Reserved flags are zero and image data is JPEG.
		}
		if attrs&mpfRepresentative != 0 {
			if representative {
				return false
			}
			representative = true
		}
		parent := attrs&mpfParentFlag != 0
		children[i] = attrs&mpfChildFlag != 0
		first := int(t.order.Uint16(entry[12:]))
		second := int(t.order.Uint16(entry[14:]))
		if parent != (first != 0) || (parent && children[i]) {
			return false
		}
		if first > count || second > count || first == i+1 || second == i+1 {
			return false
		}
		if second != 0 && (first == 0 || second == first) {
			return false
		}
		// Entry numbers are one-based. An unused slot is zero.
		for _, dependent := range [...]int{first, second} {
			if dependent != 0 {
				linked[dependent-1] = true
			}
		}
	}
	return children == linked
}

func validAuxiliaryMPF(frame []byte, mpf imageRange) bool {
	if mpf.end == 0 {
		return true
	}
	tiff, attrs, ok := readMPF(frame[mpf.start:mpf.end])
	return ok && attrs.next == 0 && tiff.validAttributes(attrs, mpfIFD{})
}

func readMPF(data []byte) (mpfTIFF, mpfIFD, bool) {
	if len(data) < 8 {
		return mpfTIFF{}, mpfIFD{}, false
	}
	tiff := mpfTIFF{data: data}
	switch string(data[:4]) {
	case "II\x2a\x00":
		tiff.order = binary.LittleEndian
	case "MM\x00\x2a":
		tiff.order = binary.BigEndian
	default:
		return mpfTIFF{}, mpfIFD{}, false
	}
	dir, ok := tiff.directory(tiff.order.Uint32(data[4:]))
	return tiff, dir, ok
}

func (t mpfTIFF) directory(offset uint32) (mpfIFD, bool) {
	start := uint64(offset)
	if start < 8 || start+2 > uint64(len(t.data)) {
		return mpfIFD{}, false
	}
	count := uint64(t.order.Uint16(t.data[start:]))
	end := start + 2 + count*12 + 4
	if count == 0 || end > uint64(len(t.data)) {
		return mpfIFD{}, false
	}
	return mpfIFD{start, end, t.data[start+2 : end-4], t.order.Uint32(t.data[end-4:])}, true
}

func (d mpfIFD) overlaps(start, end uint64) bool {
	return start < d.end && d.start < end
}

func (t mpfTIFF) value(tag []byte, a, b mpfIFD) []byte {
	widths := [...]uint64{0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8}
	kind := t.order.Uint16(tag[2:])
	if kind == 0 || int(kind) >= len(widths) {
		return nil
	}
	size := widths[kind] * uint64(t.order.Uint32(tag[4:]))
	if size <= 4 {
		return tag[8 : 8+size]
	}
	start := uint64(t.order.Uint32(tag[8:]))
	end := start + size
	if start < 8 || end > uint64(len(t.data)) || a.overlaps(start, end) || b.overlaps(start, end) {
		return nil
	}
	return t.data[start:end]
}

func validMPFVersion(kind uint16, value []byte) bool {
	return kind == tiffUndefined && string(value) == "0100"
}

func validMPFImageIDs(ids []byte, count int) bool {
	const idSize = 33
	if ids == nil {
		return true
	}
	if len(ids) != count*idSize {
		return false
	}
	var empty [idSize]byte
	var decoded [16]byte
	for i := range count {
		id := ids[i*idSize : (i+1)*idSize]
		if bytes.Equal(id, empty[:]) {
			continue
		}
		// The first entry is NULL. Other entries may hold the Exif
		// ImageUniqueID as 32 hexadecimal ASCII characters and a NUL.
		if i == 0 || id[idSize-1] != 0 {
			return false
		}
		if _, err := hex.Decode(decoded[:], id[:idSize-1]); err != nil {
			return false
		}
	}
	return true
}

func (t mpfTIFF) validAttributes(attrs, index mpfIFD) bool {
	var previous uint16
	hasVersion := false
	for tags := attrs.tags; len(tags) != 0; tags = tags[12:] {
		tag := t.order.Uint16(tags)
		if tag <= previous || (tag >= 0xb001 && tag <= 0xb004) {
			return false
		}
		value := t.value(tags[:12], attrs, index)
		if value == nil || !t.validAttributeTag(tag, t.order.Uint16(tags[2:]), value) {
			return false
		}
		previous = tag
		hasVersion = hasVersion || tag == mpfVersionTag
	}
	// The first image already carries MPFVersion in its index. In other
	// images CIPA requires it when an attribute directory is present.
	return index.end != 0 || hasVersion
}

// Validate known fields under CIPA DC-007 §5.2.4. Unknown fields have
// already passed the TIFF type and offset bounds check.
func (t mpfTIFF) validAttributeTag(tag, kind uint16, value []byte) bool {
	switch tag {
	case mpfVersionTag:
		return validMPFVersion(kind, value)
	case 0xb101, 0xb204: // MPIndividualNum, BaseViewpointNum
		return kind == tiffLong && len(value) == 4
	case 0xb201: // PanOrientation
		return kind == tiffLong && len(value) == 4 && validMPFPanOrientation(t.order.Uint32(value))
	case 0xb202, 0xb203, 0xb206: // PanOverlap_H, PanOverlap_V, BaselineLength
		if kind != tiffRational || len(value) != 8 {
			return false
		}
		numerator, denominator := t.order.Uint32(value), t.order.Uint32(value[4:])
		return denominator != 0 && (tag == 0xb206 || numerator <= denominator)
	case 0xb205, 0xb207, 0xb208, 0xb209, 0xb20a, 0xb20b, 0xb20c, 0xb20d:
		if kind != tiffSignedRational || len(value) != 8 {
			return false
		}
		numerator := int64(int32(t.order.Uint32(value)))
		denominator := int64(int32(t.order.Uint32(value[4:])))
		if denominator == 0 {
			return false
		}
		if tag >= 0xb208 && tag <= 0xb20a { // Axis distances have no specified range.
			return true
		}
		// Both halves of a signed rational can be negative. The all-ones
		// unknown-angle encoding also falls within the allowed range.
		if denominator < 0 {
			numerator, denominator = -numerator, -denominator
		}
		limit := int64(180)
		if tag == 0xb207 { // Divergence angle
			limit = 90
		}
		return -limit*denominator <= numerator && numerator <= limit*denominator
	default:
		return true
	}
}

func validMPFPanOrientation(value uint32) bool {
	single, multi := value&0xf, (value>>4)&0xf
	position := byte(value >> 8)
	if single > 4 || multi > 4 || position > 4 || (single == 0) == (multi == 0) {
		return false
	}
	// A multidimensional shot needs a starting position and images per
	// row. Zigzag modes also require the number of images per column.
	return multi == 0 || (position != 0 && byte(value>>16) != 0 && (multi < 3 || byte(value>>24) != 0))
}
