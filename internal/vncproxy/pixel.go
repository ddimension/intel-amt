// Package vncproxy translates between Intel AMT's KVM (RFB 4.0 dialect,
// 16/8 bpp only, spurious DesktopSize at start) and standard VNC clients.
// It keeps a shadow framebuffer (RGB888) filled from AMT and serves any
// number of clients in whatever true-colour pixel format they ask for.
package vncproxy

import (
	"encoding/binary"
	"errors"
)

// PixelFormat is the 16 byte RFB pixel format.
type PixelFormat struct {
	BPP, Depth             uint8
	BigEndian, TrueColor   bool
	RMax, GMax, BMax       uint16
	RShift, GShift, BShift uint8
}

// Native is what the proxy announces to clients: 32 bpp, depth 24, little endian.
var Native = PixelFormat{BPP: 32, Depth: 24, TrueColor: true, RMax: 255, GMax: 255, BMax: 255, RShift: 16, GShift: 8, BShift: 0}

func parsePF(b []byte) PixelFormat {
	return PixelFormat{
		BPP: b[0], Depth: b[1], BigEndian: b[2] != 0, TrueColor: b[3] != 0,
		RMax: binary.BigEndian.Uint16(b[4:]), GMax: binary.BigEndian.Uint16(b[6:]), BMax: binary.BigEndian.Uint16(b[8:]),
		RShift: b[10], GShift: b[11], BShift: b[12],
	}
}

func (p PixelFormat) bytes() []byte {
	b := []byte{p.BPP, p.Depth, 0, 0, 0, 0, 0, 0, 0, 0, p.RShift, p.GShift, p.BShift, 0, 0, 0}
	if p.BigEndian {
		b[2] = 1
	}
	if p.TrueColor {
		b[3] = 1
	}
	binary.BigEndian.PutUint16(b[4:], p.RMax)
	binary.BigEndian.PutUint16(b[6:], p.GMax)
	binary.BigEndian.PutUint16(b[8:], p.BMax)
	return b
}

func (p PixelFormat) validate() error {
	if !p.TrueColor {
		return errors.New("colour-map pixel formats are not supported")
	}
	switch p.BPP {
	case 8, 16, 32:
	default:
		return errors.New("unsupported bits per pixel")
	}
	if p.RMax == 0 || p.GMax == 0 || p.BMax == 0 {
		return errors.New("zero colour maximum")
	}
	return nil
}

func (p PixelFormat) bytesPP() int { return int(p.BPP) / 8 }

// readPixel decodes one pixel value from b (bytesPP bytes).
func (p PixelFormat) readPixel(b []byte) uint32 {
	switch p.BPP {
	case 8:
		return uint32(b[0])
	case 16:
		if p.BigEndian {
			return uint32(binary.BigEndian.Uint16(b))
		}
		return uint32(binary.LittleEndian.Uint16(b))
	}
	if p.BigEndian {
		return binary.BigEndian.Uint32(b)
	}
	return binary.LittleEndian.Uint32(b)
}

// toRGB converts a pixel value in this format to 0x00RRGGBB.
func (p PixelFormat) toRGB(v uint32) uint32 {
	r := (v >> p.RShift) & uint32(p.RMax)
	g := (v >> p.GShift) & uint32(p.GMax)
	b := (v >> p.BShift) & uint32(p.BMax)
	r = r * 255 / uint32(p.RMax)
	g = g * 255 / uint32(p.GMax)
	b = b * 255 / uint32(p.BMax)
	return r<<16 | g<<8 | b
}

// fromRGB converts 0x00RRGGBB to a pixel value in this format.
func (p PixelFormat) fromRGB(c uint32) uint32 {
	r, g, b := c>>16&0xff, c>>8&0xff, c&0xff
	return (r*uint32(p.RMax)+127)/255<<p.RShift | (g*uint32(p.GMax)+127)/255<<p.GShift | (b*uint32(p.BMax)+127)/255<<p.BShift
}

// appendPixel appends pixel value v in this format's size and byte order.
func (p PixelFormat) appendPixel(dst []byte, v uint32) []byte {
	switch p.BPP {
	case 8:
		return append(dst, byte(v))
	case 16:
		if p.BigEndian {
			return binary.BigEndian.AppendUint16(dst, uint16(v))
		}
		return binary.LittleEndian.AppendUint16(dst, uint16(v))
	}
	if p.BigEndian {
		return binary.BigEndian.AppendUint32(dst, v)
	}
	return binary.LittleEndian.AppendUint32(dst, v)
}

// cpixel reports the ZRLE compressed pixel size and, for 3 byte cpixels,
// whether the significant bytes are the low (true) or high three bytes.
func (p PixelFormat) cpixel() (size int, low bool) {
	if p.BPP == 32 && p.TrueColor && p.Depth <= 24 {
		top := func(max uint16, shift uint8) int { // highest bit used + 1
			n := 0
			for m := max; m > 0; m >>= 1 {
				n++
			}
			return n + int(shift)
		}
		hi := max(top(p.RMax, p.RShift), top(p.GMax, p.GShift), top(p.BMax, p.BShift))
		if hi <= 24 {
			return 3, true
		}
		if min(p.RShift, p.GShift, p.BShift) >= 8 {
			return 3, false
		}
	}
	return p.bytesPP(), false
}

// readCPixel decodes a ZRLE cpixel.
func (p PixelFormat) readCPixel(b []byte, size int, low bool) uint32 {
	if size != 3 {
		return p.readPixel(b)
	}
	v := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 // little endian layout
	if p.BigEndian {
		v = uint32(b[2]) | uint32(b[1])<<8 | uint32(b[0])<<16
	}
	if !low {
		v <<= 8
	}
	return v
}

func (p PixelFormat) appendCPixel(dst []byte, v uint32, size int, low bool) []byte {
	if size != 3 {
		return p.appendPixel(dst, v)
	}
	if !low {
		v >>= 8
	}
	if p.BigEndian {
		return append(dst, byte(v>>16), byte(v>>8), byte(v))
	}
	return append(dst, byte(v), byte(v>>8), byte(v>>16))
}
