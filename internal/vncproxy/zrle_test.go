package vncproxy

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"
)

var amtPF = PixelFormat{BPP: 16, Depth: 16, TrueColor: true, RMax: 31, GMax: 63, BMax: 31, RShift: 11, GShift: 5}

// tileStream is ZRLE tile data for a w x h rectangle in RGB565.
func tileStream(t *testing.T, w, h int, pix func(x, y int) uint16) []byte {
	var b []byte
	for ty := 0; ty < h; ty += tileSize {
		for tx := 0; tx < w; tx += tileSize {
			b = append(b, 0) // raw tile
			for y := ty; y < min(ty+tileSize, h); y++ {
				for x := tx; x < min(tx+tileSize, w); x++ {
					b = binary.LittleEndian.AppendUint16(b, pix(x, y))
				}
			}
		}
	}
	return b
}

// TestDecodeSyncFlushed decodes several rectangles of one zlib stream,
// each ended by a sync flush, as AMT and other servers send them.
func TestDecodeSyncFlushed(t *testing.T) {
	for _, level := range []int{zlib.NoCompression, zlib.BestSpeed} {
		var out bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&out, level)
		var d zrleDecoder
		for i, sz := range [][2]int{{64, 64}, {100, 30}, {1, 1}, {130, 70}} {
			w, h := sz[0], sz[1]
			pix := func(x, y int) uint16 { return uint16(x*31 + y*7 + i) }
			out.Reset()
			zw.Write(tileStream(t, w, h, pix))
			zw.Flush()
			got := make([]uint32, w*h)
			if err := d.decode(append([]byte(nil), out.Bytes()...), amtPF, w, h, func(x, y int, c uint32) { got[y*w+x] = c }); err != nil {
				t.Fatalf("level %d rect %d: %v", level, i, err)
			}
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					if want := amtPF.toRGB(uint32(pix(x, y))); got[y*w+x] != want {
						t.Fatalf("level %d rect %d pixel %d,%d = %06x, want %06x", level, i, x, y, got[y*w+x], want)
					}
				}
			}
		}
	}
}

// TestEncodeRoundTrip encodes with zrleEncoder and decodes it again.
func TestEncodeRoundTrip(t *testing.T) {
	fb := newFB(150, 90)
	for i := range fb.pix {
		if i%150 < 64 {
			fb.pix[i] = 0x336699 // solid tiles
		} else {
			fb.pix[i] = uint32(i*2654435761) & 0xffffff
		}
	}
	var e zrleEncoder
	var d zrleDecoder
	for _, pf := range []PixelFormat{Native, {BPP: 32, Depth: 24, BigEndian: true, TrueColor: true, RMax: 255, GMax: 255, BMax: 255, RShift: 0, GShift: 8, BShift: 16}} {
		payload := e.encode(fb, pf, 10, 5, 140, 80)
		if int(binary.BigEndian.Uint32(payload)) != len(payload)-4 {
			t.Fatal("bad length prefix")
		}
		got := newFB(140, 80)
		if err := d.decode(payload[4:], pf, 140, 80, func(x, y int, c uint32) { got.pix[y*140+x] = c }); err != nil {
			t.Fatal(err)
		}
		for y := 0; y < 80; y++ {
			for x := 0; x < 140; x++ {
				if got.at(x, y) != fb.at(10+x, 5+y) {
					t.Fatalf("pf %+v pixel %d,%d = %06x, want %06x", pf, x, y, got.at(x, y), fb.at(10+x, 5+y))
				}
			}
		}
	}
}

func TestPixelRoundTrip(t *testing.T) {
	for _, c := range []uint32{0, 0xffffff, 0x123456, 0xff0000, 0x00ff00, 0x0000ff} {
		if got := Native.toRGB(Native.fromRGB(c)); got != c {
			t.Fatalf("native %06x -> %06x", c, got)
		}
	}
	// RGB565 white must stay white.
	if got := amtPF.toRGB(0xffff); got != 0xffffff {
		t.Fatalf("565 white -> %06x", got)
	}
}
