package vncproxy

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const tileSize = 64

// streamQueue feeds the per-connection zlib stream with the data of each
// ZRLE rectangle. The stream is flushed at rectangle boundaries, so the
// decoder never needs bytes beyond the current rectangle.
type streamQueue struct{ buf []byte }

var errStreamUnderrun = errors.New("ZRLE stream underrun")

func (q *streamQueue) Read(p []byte) (int, error) {
	if len(q.buf) == 0 {
		return 0, errStreamUnderrun
	}
	n := copy(p, q.buf)
	q.buf = q.buf[n:]
	return n, nil
}

func (q *streamQueue) ReadByte() (byte, error) {
	if len(q.buf) == 0 {
		return 0, errStreamUnderrun
	}
	b := q.buf[0]
	q.buf = q.buf[1:]
	return b, nil
}

// zrleDecoder decodes ZRLE rectangles of one connection (one zlib stream).
type zrleDecoder struct {
	q  streamQueue
	zr io.ReadCloser
}

// decode decompresses one rectangle's data and calls set for every pixel
// (x, y relative to the rectangle, value as RGB888).
func (d *zrleDecoder) decode(data []byte, pf PixelFormat, w, h int, set func(x, y int, c uint32)) error {
	// ZRLE ends every rectangle with a sync flush (byte aligned, block
	// boundary). Go's flate only releases a finished stored block once it
	// has read the next block header, which belongs to the next rectangle.
	// An empty stored block is a no-op in deflate and makes it flush now.
	d.q.buf = append(d.q.buf, data...)
	d.q.buf = append(d.q.buf, 0x00, 0x00, 0x00, 0xff, 0xff)
	if d.zr == nil {
		zr, err := zlib.NewReader(&d.q)
		if err != nil {
			return fmt.Errorf("ZRLE zlib header: %w", err)
		}
		d.zr = zr
	}
	r := d.zr
	csize, low := pf.cpixel()
	cbuf := make([]byte, csize)
	readC := func() (uint32, error) {
		if _, err := io.ReadFull(r, cbuf); err != nil {
			return 0, err
		}
		return pf.toRGB(pf.readCPixel(cbuf, csize, low)), nil
	}
	one := make([]byte, 1)
	readB := func() (int, error) {
		if _, err := io.ReadFull(r, one); err != nil {
			return 0, err
		}
		return int(one[0]), nil
	}
	readRun := func() (int, error) {
		n := 1
		for {
			b, err := readB()
			if err != nil {
				return 0, err
			}
			n += b
			if b != 255 {
				return n, nil
			}
		}
	}
	var palette [128]uint32
	for ty := 0; ty < h; ty += tileSize {
		th := min(tileSize, h-ty)
		for tx := 0; tx < w; tx += tileSize {
			tw := min(tileSize, w-tx)
			sub, err := readB()
			if err != nil {
				return err
			}
			total := tw * th
			put := func(i int, c uint32) { set(tx+i%tw, ty+i/tw, c) }
			switch {
			case sub == 0: // raw
				for i := 0; i < total; i++ {
					c, err := readC()
					if err != nil {
						return err
					}
					put(i, c)
				}
			case sub == 1: // solid
				c, err := readC()
				if err != nil {
					return err
				}
				for i := 0; i < total; i++ {
					put(i, c)
				}
			case sub <= 16: // packed palette, rows padded to a byte
				for i := 0; i < sub; i++ {
					if palette[i], err = readC(); err != nil {
						return err
					}
				}
				bits := 4
				if sub == 2 {
					bits = 1
				} else if sub <= 4 {
					bits = 2
				}
				for y := 0; y < th; y++ {
					var cur, nb int
					for x := 0; x < tw; x++ {
						if nb == 0 {
							if cur, err = readB(); err != nil {
								return err
							}
							nb = 8
						}
						nb -= bits
						put(y*tw+x, palette[(cur>>nb)&(1<<bits-1)])
					}
				}
			case sub == 128: // plain RLE
				for i := 0; i < total; {
					c, err := readC()
					if err != nil {
						return err
					}
					n, err := readRun()
					if err != nil {
						return err
					}
					for ; n > 0 && i < total; n-- {
						put(i, c)
						i++
					}
				}
			case sub >= 130: // palette RLE
				for i := 0; i < sub-128; i++ {
					if palette[i], err = readC(); err != nil {
						return err
					}
				}
				for i := 0; i < total; {
					idx, err := readB()
					if err != nil {
						return err
					}
					n := 1
					if idx >= 128 {
						if n, err = readRun(); err != nil {
							return err
						}
					}
					for c := palette[idx&127]; n > 0 && i < total; n-- {
						put(i, c)
						i++
					}
				}
			default:
				return fmt.Errorf("ZRLE: invalid subencoding %d", sub)
			}
		}
	}
	return nil
}

// zrleEncoder writes ZRLE rectangles for one client (one zlib stream).
type zrleEncoder struct {
	out bytes.Buffer
	zw  *zlib.Writer
	raw []byte
}

// encode returns the ZRLE payload (length + compressed data) for a
// rectangle of fb in pixel format pf. Tiles are sent solid or raw; zlib
// takes care of the rest.
func (e *zrleEncoder) encode(fb *frameBuffer, pf PixelFormat, x, y, w, h int) []byte {
	if e.zw == nil {
		e.zw, _ = zlib.NewWriterLevel(&e.out, zlib.BestSpeed)
	}
	csize, low := pf.cpixel()
	e.raw = e.raw[:0]
	for ty := y; ty < y+h; ty += tileSize {
		th := min(tileSize, y+h-ty)
		for tx := x; tx < x+w; tx += tileSize {
			tw := min(tileSize, x+w-tx)
			first := fb.at(tx, ty)
			solid := true
			for yy := ty; yy < ty+th && solid; yy++ {
				row := fb.pix[yy*fb.w+tx : yy*fb.w+tx+tw]
				for _, c := range row {
					if c != first {
						solid = false
						break
					}
				}
			}
			if solid {
				e.raw = append(e.raw, 1)
				e.raw = pf.appendCPixel(e.raw, pf.fromRGB(first), csize, low)
				continue
			}
			e.raw = append(e.raw, 0)
			for yy := ty; yy < ty+th; yy++ {
				for _, c := range fb.pix[yy*fb.w+tx : yy*fb.w+tx+tw] {
					e.raw = pf.appendCPixel(e.raw, pf.fromRGB(c), csize, low)
				}
			}
		}
	}
	e.out.Reset()
	e.zw.Write(e.raw)
	e.zw.Flush()
	res := binary.BigEndian.AppendUint32(nil, uint32(e.out.Len()))
	return append(res, e.out.Bytes()...)
}
