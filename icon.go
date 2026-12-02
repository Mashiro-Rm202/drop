package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
)

// The PWA icons are drawn here so the repo carries no binary assets: a blue
// rounded square with an arrow dropping into a tray (same as web/icon.svg).

func inGlyph(u, v float64) bool {
	switch {
	case u >= 0.455 && u <= 0.545 && v >= 0.22 && v <= 0.50: // shaft
		return true
	case v >= 0.44 && v <= 0.62 && math.Abs(u-0.5) <= 0.17*(0.62-v)/0.18: // head
		return true
	case u >= 0.24 && u <= 0.76 && v >= 0.70 && v <= 0.775: // tray bottom
		return true
	case v >= 0.56 && v <= 0.775 && ((u >= 0.24 && u <= 0.315) || (u >= 0.685 && u <= 0.76)): // tray sides
		return true
	}
	return false
}

func inRoundRect(u, v, r float64) bool {
	if u < 0 || u > 1 || v < 0 || v > 1 {
		return false
	}
	cx := math.Min(math.Max(u, r), 1-r)
	cy := math.Min(math.Max(v, r), 1-r)
	dx, dy := u-cx, v-cy
	return dx*dx+dy*dy <= r*r
}

func renderIcon(size int, maskable bool) []byte {
	const ss = 4
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	top := [3]float64{0x4a, 0x7d, 0xff}
	bot := [3]float64{0x2f, 0x55, 0xd4}
	for y := 0; y < size; y++ {
		t := (float64(y) + 0.5) / float64(size)
		var bg [3]float64
		for i := range bg {
			bg[i] = top[i] + (bot[i]-top[i])*t
		}
		for x := 0; x < size; x++ {
			var bgCov, fgCov float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					u := (float64(x) + (float64(sx)+0.5)/ss) / float64(size)
					v := (float64(y) + (float64(sy)+0.5)/ss) / float64(size)
					if !maskable && !inRoundRect(u, v, 0.22) {
						continue
					}
					bgCov++
					gu, gv := u, v
					if maskable { // keep the glyph inside the 80% safe zone
						gu, gv = 0.5+(u-0.5)/0.78, 0.5+(v-0.5)/0.78
					}
					if inGlyph(gu, gv) {
						fgCov++
					}
				}
			}
			bgCov /= ss * ss
			fgCov /= ss * ss
			// premultiplied: white glyph over the gradient
			px := func(c float64) uint8 { return uint8(math.Round(c*(bgCov-fgCov) + 255*fgCov)) }
			img.SetRGBA(x, y, color.RGBA{px(bg[0]), px(bg[1]), px(bg[2]), uint8(math.Round(255 * bgCov))})
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

func buildIcons() map[string][]byte {
	return map[string][]byte{
		"icon-192.png":     renderIcon(192, false),
		"icon-512.png":     renderIcon(512, false),
		"maskable-512.png": renderIcon(512, true),
		"apple-180.png":    renderIcon(180, true),
	}
}
