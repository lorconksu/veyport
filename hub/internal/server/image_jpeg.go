package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/jpeg"
	"io"
	"strconv"
	"strings"
)

const (
	maxPreviewJPEGScans      = 32
	maxPreviewJPEGScanPixels = 256 << 20
	maxPreviewMPOFrames      = 16
	maxPreviewMPOPixels      = 64 << 20
	maxPreviewRanges         = 64
)

type imageRange struct {
	start, end int
}

type jpegEnvelope struct {
	end, scans int
	mpf        imageRange
	removed    []imageRange
}

func inspectJPEG(ctx context.Context, data []byte) (string, bool) {
	primary := scanJPEG(ctx, data, maxPreviewJPEGScans, true)
	if primary.end == 0 || ctx.Err() != nil {
		return "", false
	}
	var frames []imageRange
	if primary.mpf.end != 0 {
		frames = mpfFrames(data, primary)
		if len(frames) == 0 {
			return "", false
		}
	}
	if len(frames) <= 1 {
		if primary.end != len(data) {
			return "", false
		}
		cfg, ok := previewJPEGConfig(ctx, data, primary.scans)
		return "", ok && decodePreviewJPEG(ctx, bytes.NewReader(data), cfg)
	}

	if len(primary.removed) >= maxPreviewRanges {
		return "", false
	}
	cfgs := make([]image.Config, len(frames))
	pixelsLeft, scanPixelsLeft := maxPreviewMPOPixels, maxPreviewJPEGScanPixels
	for i, frame := range frames {
		frameData := data[frame.start:frame.end]
		envelope := primary
		if i > 0 {
			envelope = scanJPEG(ctx, frameData, maxPreviewJPEGScans, false)
			if envelope.end != len(frameData) || !validAuxiliaryMPF(frameData, envelope.mpf) {
				return "", false
			}
		}
		cfg, ok := previewJPEGConfig(ctx, frameData, envelope.scans)
		if !ok {
			return "", false
		}
		pixels := cfg.Width * cfg.Height
		pixelsLeft -= pixels
		scanPixelsLeft -= pixels * envelope.scans
		if pixelsLeft < 0 || scanPixelsLeft < 0 {
			return "", false
		}
		cfgs[i] = cfg
	}

	// Validate the projected primary and the original auxiliary rasters only
	// after all frames fit the shared budget. The projection copies no bytes.
	var ranges strings.Builder
	var primaryParts []io.Reader
	start := 0
	for _, omitted := range primary.removed {
		writePreviewRange(&ranges, start, omitted.start)
		primaryParts = append(primaryParts, bytes.NewReader(data[start:omitted.start]))
		start = omitted.end
	}
	writePreviewRange(&ranges, start, primary.end)
	primaryParts = append(primaryParts, bytes.NewReader(data[start:primary.end]))
	if !decodePreviewJPEG(ctx, io.MultiReader(primaryParts...), cfgs[0]) {
		return "", false
	}
	for i, frame := range frames[1:] {
		if ctx.Err() != nil || !decodePreviewJPEG(ctx, bytes.NewReader(data[frame.start:frame.end]), cfgs[i+1]) {
			return "", false
		}
	}
	return ranges.String(), ctx.Err() == nil
}

func writePreviewRange(out *strings.Builder, start, end int) {
	if out.Len() != 0 {
		out.WriteByte(',')
	}
	out.WriteString(strconv.Itoa(start))
	out.WriteByte(':')
	out.WriteString(strconv.Itoa(end))
}

func previewJPEGConfig(ctx context.Context, data []byte, scans int) (image.Config, bool) {
	cfg, err := jpeg.DecodeConfig(previewReader{ctx: ctx, Reader: bytes.NewReader(data)})
	ok := err == nil && previewDimensions(cfg.Width, cfg.Height) && scans <= maxPreviewJPEGScanPixels/(cfg.Width*cfg.Height)
	return cfg, ok
}

func decodePreviewJPEG(ctx context.Context, input io.Reader, cfg image.Config) bool {
	decoded, err := jpeg.Decode(previewReader{ctx: ctx, Reader: input})
	return err == nil && decoded.Bounds().Size() == image.Pt(cfg.Width, cfg.Height)
}

// Each JPEG scan can visit the entire raster, including progressive
// refinement requiring little compressed input. Find the actual EOI and
// count those passes before invoking a decoder.
func scanJPEG(ctx context.Context, data []byte, scanLimit int, collectPreview bool) jpegEnvelope {
	if len(data) < 2 || data[0] != 0xff || data[1] != 0xd8 {
		return jpegEnvelope{}
	}
	var found jpegEnvelope
	for offset := 2; offset < len(data) && ctx.Err() == nil; {
		marker, start, cursor := nextJPEGMarker(ctx, data[offset:])
		start += offset
		cursor += offset
		switch marker {
		case 0xd9:
			if found.scans > 0 {
				found.end = cursor
				return found
			}
			return jpegEnvelope{}
		case 0, 0xd8:
			return jpegEnvelope{}
		case 0xda:
			found.scans++
			if found.scans > scanLimit {
				return jpegEnvelope{}
			}
		}
		if len(data)-cursor < 2 {
			break
		}
		size := int(binary.BigEndian.Uint16(data[cursor:]))
		if size < 2 || size > len(data)-cursor {
			break
		}
		offset = cursor + size
		payload := data[cursor+2 : offset]
		if marker == 0xe2 && bytes.HasPrefix(payload, []byte("MPF\x00")) {
			if found.mpf.end != 0 {
				return jpegEnvelope{}
			}
			found.mpf = imageRange{cursor + 6, offset} // TIFF starts after "MPF\x00".
		}
		if collectPreview && marker >= 0xe0 && marker <= 0xef && !keepJPEGApp(marker, payload) {
			found.remove(start, offset)
		}
	}
	return jpegEnvelope{}
}

// Skip entropy-coded bytes, stuffed FF bytes, restart markers and FF fill.
// The caller skips length-delimited segments so metadata cannot add scans or
// mask the EOI.
func nextJPEGMarker(ctx context.Context, data []byte) (marker byte, start, cursor int) {
	for cursor < len(data) && ctx.Err() == nil {
		at := bytes.IndexByte(data[cursor:], 0xff)
		if at < 0 {
			break
		}
		start = cursor + at
		cursor = start + 1
		for cursor < len(data) && data[cursor] == 0xff {
			cursor++
		}
		if cursor == len(data) {
			break
		}
		marker = data[cursor]
		cursor++
		if marker != 0 && (marker < 0xd0 || marker > 0xd7) {
			return marker, start, cursor
		}
	}
	return 0, 0, 0
}

func keepJPEGApp(marker byte, payload []byte) bool {
	// Keep the standard orientation, ICC profile and markers that influence
	// JPEG color decoding. Other APP metadata can describe HDR enhancement
	// data that will be absent from the primary-only JPEG.
	switch marker {
	case 0xe0:
		return bytes.HasPrefix(payload, []byte("JFIF\x00"))
	case 0xe1:
		return bytes.HasPrefix(payload, []byte("Exif\x00\x00"))
	case 0xe2:
		return bytes.HasPrefix(payload, []byte("ICC_PROFILE\x00"))
	case 0xee:
		return bytes.HasPrefix(payload, []byte("Adobe"))
	default:
		return false
	}
}

func (e *jpegEnvelope) remove(start, end int) {
	if len(e.removed) >= maxPreviewRanges {
		return
	}
	if last := len(e.removed) - 1; last >= 0 && e.removed[last].end == start {
		e.removed[last].end = end
		return
	}
	e.removed = append(e.removed, imageRange{start, end})
}
