package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"image"
	"image/draw"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"os"
)

const (
	thumbMaxSide   = 640 // same as the web client
	thumbMaxBytes  = 60 << 20
	thumbMaxPixels = 60_000_000
	thumbMaxOut    = 700 << 10 // server limit is 768 KB sealed
)

// makeThumb returns a JPEG preview for JPEG and PNG images, honouring the EXIF
// orientation phones put on photos. GIFs keep their animation, so they get none.
// The output is freshly encoded, so it carries no EXIF (e.g. GPS) data.
func makeThumb(src, mimeType string, size int64) (data []byte, w, h int, ok bool) {
	if size > thumbMaxBytes || (mimeType != "image/jpeg" && mimeType != "image/png") {
		return nil, 0, 0, false
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, 0, 0, false
	}
	defer f.Close()
	cfg, _, err := image.DecodeConfig(f)
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > thumbMaxPixels {
		return nil, 0, 0, false
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, 0, false
	}
	img, _, err := image.Decode(f)
	if err != nil {
		return nil, 0, 0, false
	}
	orient := 1
	if mimeType == "image/jpeg" {
		if _, err := f.Seek(0, io.SeekStart); err == nil {
			orient = jpegOrientation(f)
		}
	}

	b := img.Bounds()
	rgba := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	if op, isOp := img.(interface{ Opaque() bool }); isOp && op.Opaque() {
		draw.Draw(rgba, rgba.Rect, img, b.Min, draw.Src)
	} else { // flatten transparency onto white for JPEG
		draw.Draw(rgba, rgba.Rect, image.White, image.Point{}, draw.Src)
		draw.Draw(rgba, rgba.Rect, img, b.Min, draw.Over)
	}
	img = nil

	sw, sh := rgba.Rect.Dx(), rgba.Rect.Dy()
	tw, th := sw, sh
	if sw > thumbMaxSide || sh > thumbMaxSide {
		if sw >= sh {
			tw, th = thumbMaxSide, max(1, sh*thumbMaxSide/sw)
		} else {
			tw, th = max(1, sw*thumbMaxSide/sh), thumbMaxSide
		}
		rgba = downscale(rgba, tw, th)
	}
	rgba = orientImage(rgba, orient)

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, rgba, &jpeg.Options{Quality: 80}); err != nil || buf.Len() > thumbMaxOut {
		return nil, 0, 0, false
	}
	return buf.Bytes(), rgba.Rect.Dx(), rgba.Rect.Dy(), true
}

// downscale is a box filter: each output pixel averages its source block.
func downscale(src *image.RGBA, w, h int) *image.RGBA {
	sw, sh := src.Rect.Dx(), src.Rect.Dy()
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		y0, y1 := y*sh/h, (y+1)*sh/h
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for x := 0; x < w; x++ {
			x0, x1 := x*sw/w, (x+1)*sw/w
			if x1 <= x0 {
				x1 = x0 + 1
			}
			var r, g, b, a, n uint64
			for yy := y0; yy < y1; yy++ {
				off := yy*src.Stride + x0*4
				for xx := x0; xx < x1; xx++ {
					p := src.Pix[off : off+4 : off+4]
					r += uint64(p[0])
					g += uint64(p[1])
					b += uint64(p[2])
					a += uint64(p[3])
					off += 4
					n++
				}
			}
			d := dst.PixOffset(x, y)
			dst.Pix[d] = uint8(r / n)
			dst.Pix[d+1] = uint8(g / n)
			dst.Pix[d+2] = uint8(b / n)
			dst.Pix[d+3] = uint8(a / n)
		}
	}
	return dst
}

func orientImage(src *image.RGBA, o int) *image.RGBA {
	if o < 2 || o > 8 {
		return src
	}
	w, h := src.Rect.Dx(), src.Rect.Dy()
	dw, dh := w, h
	if o >= 5 {
		dw, dh = h, w
	}
	dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var dx, dy int
			switch o {
			case 2:
				dx, dy = w-1-x, y
			case 3:
				dx, dy = w-1-x, h-1-y
			case 4:
				dx, dy = x, h-1-y
			case 5:
				dx, dy = y, x
			case 6:
				dx, dy = h-1-y, x
			case 7:
				dx, dy = h-1-y, w-1-x
			case 8:
				dx, dy = y, w-1-x
			}
			s, d := src.PixOffset(x, y), dst.PixOffset(dx, dy)
			copy(dst.Pix[d:d+4], src.Pix[s:s+4])
		}
	}
	return dst
}

// jpegOrientation returns the EXIF orientation (1-8), or 1 when absent.
func jpegOrientation(r io.Reader) int {
	br := bufio.NewReader(r)
	var soi [2]byte
	if _, err := io.ReadFull(br, soi[:]); err != nil || soi != [2]byte{0xFF, 0xD8} {
		return 1
	}
	for {
		b, err := br.ReadByte()
		if err != nil || b != 0xFF {
			return 1
		}
		m, err := br.ReadByte()
		for err == nil && m == 0xFF {
			m, err = br.ReadByte()
		}
		if err != nil {
			return 1
		}
		if m == 0x01 || (m >= 0xD0 && m <= 0xD8) {
			continue
		}
		if m == 0xDA || m == 0xD9 {
			return 1
		}
		var lb [2]byte
		if _, err := io.ReadFull(br, lb[:]); err != nil {
			return 1
		}
		n := int(binary.BigEndian.Uint16(lb[:])) - 2
		if n < 0 {
			return 1
		}
		if m == 0xE1 {
			data := make([]byte, n)
			if _, err := io.ReadFull(br, data); err != nil {
				return 1
			}
			if o := exifOrientation(data); o > 0 {
				return o
			}
			continue
		}
		if _, err := br.Discard(n); err != nil {
			return 1
		}
	}
}

func exifOrientation(d []byte) int {
	if len(d) < 14 || string(d[:6]) != "Exif\x00\x00" {
		return 0
	}
	t := d[6:]
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0
	}
	ifd := int(bo.Uint32(t[4:8]))
	if ifd < 8 || ifd+2 > len(t) {
		return 0
	}
	n := int(bo.Uint16(t[ifd:]))
	for i := 0; i < n; i++ {
		e := ifd + 2 + i*12
		if e+12 > len(t) {
			break
		}
		if bo.Uint16(t[e:]) == 0x0112 {
			if v := int(bo.Uint16(t[e+8:])); v >= 1 && v <= 8 {
				return v
			}
			return 0
		}
	}
	return 0
}
