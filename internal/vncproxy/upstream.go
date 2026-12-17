package vncproxy

import (
	"bufio"
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// frameBuffer is the shadow copy of the AMT screen as 0x00RRGGBB.
type frameBuffer struct {
	w, h int
	pix  []uint32
}

func newFB(w, h int) *frameBuffer { return &frameBuffer{w: w, h: h, pix: make([]uint32, w*h)} }

func (f *frameBuffer) at(x, y int) uint32 { return f.pix[y*f.w+x] }

// RFB message and encoding numbers.
const (
	encRaw         = 0
	encCopyRect    = 1
	encZRLE        = 16
	encDesktopSize = -223
	encLastRect    = -224
	encExtDesktop  = -308
)

func reverseBits(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r = r<<1 | (b>>i)&1
	}
	return r
}

// vncAuthResponse encrypts the 16 byte challenge with the VNC password.
func vncAuthResponse(password string, challenge []byte) []byte {
	key := make([]byte, 8)
	for i := 0; i < 8 && i < len(password); i++ {
		key[i] = reverseBits(password[i])
	}
	blk, _ := des.NewCipher(key)
	out := make([]byte, 16)
	blk.Encrypt(out[:8], challenge[:8])
	blk.Encrypt(out[8:], challenge[8:])
	return out
}

// amtConn is one RFB connection to AMT after the handshake.
type amtConn struct {
	r     *bufio.Reader
	w     io.Writer
	c     io.Closer
	pf    PixelFormat
	w0    int
	h0    int
	name  string
	zrle  zrleDecoder
	debug func(string, ...any)
}

func (a *amtConn) readN(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(a.r, b)
	return b, err
}

// handshake runs the RFB client handshake. password == "" selects the
// None security type (AMT redirection port, already authenticated).
func handshake(r io.Reader, w io.Writer, c io.Closer, password string, useNone bool, debug func(string, ...any)) (*amtConn, error) {
	a := &amtConn{r: bufio.NewReaderSize(r, 65536), w: w, c: c, debug: debug}
	ver, err := a.readN(12)
	if err != nil {
		return nil, fmt.Errorf("read RFB version: %w", err)
	}
	a.logf("AMT RFB version %q", ver[:11])
	if string(ver[:4]) != "RFB " {
		return nil, fmt.Errorf("not an RFB server (%q)", ver)
	}
	if _, err := w.Write([]byte("RFB 003.008\n")); err != nil {
		return nil, err
	}
	n, err := a.readN(1)
	if err != nil {
		return nil, err
	}
	if n[0] == 0 {
		l, _ := a.readN(4)
		reason, _ := a.readN(int(binary.BigEndian.Uint32(l)))
		return nil, fmt.Errorf("AMT refused: %s", reason)
	}
	types, err := a.readN(int(n[0]))
	if err != nil {
		return nil, err
	}
	a.logf("AMT security types %v", types)
	if useNone {
		if _, err := w.Write([]byte{1}); err != nil {
			return nil, err
		}
	} else {
		if _, err := w.Write([]byte{2}); err != nil {
			return nil, err
		}
		ch, err := a.readN(16)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(vncAuthResponse(password, ch)); err != nil {
			return nil, err
		}
	}
	res, err := a.readN(4)
	if err != nil {
		return nil, fmt.Errorf("read security result: %w", err)
	}
	if binary.BigEndian.Uint32(res) != 0 {
		return nil, errors.New("AMT KVM authentication failed (wrong RFB password?)")
	}
	if _, err := w.Write([]byte{1}); err != nil { // shared
		return nil, err
	}
	si, err := a.readN(24)
	if err != nil {
		return nil, fmt.Errorf("read ServerInit: %w", err)
	}
	name, err := a.readN(int(binary.BigEndian.Uint32(si[20:])))
	if err != nil {
		return nil, err
	}
	a.w0, a.h0 = int(binary.BigEndian.Uint16(si[0:])), int(binary.BigEndian.Uint16(si[2:]))
	a.pf, a.name = parsePF(si[4:20]), string(name)
	if err := a.pf.validate(); err != nil {
		return nil, fmt.Errorf("AMT pixel format: %w", err)
	}
	a.logf("AMT ServerInit %dx%d bpp %d %q", a.w0, a.h0, a.pf.BPP, a.name)
	// Keep AMT's native pixel format: AMT drops the connection when asked
	// for 32 bpp. Raw must always be listed.
	enc := []byte{2, 0, 0, 3}
	for _, e := range []int32{encZRLE, encRaw, encDesktopSize} {
		enc = binary.BigEndian.AppendUint32(enc, uint32(e))
	}
	if _, err := w.Write(enc); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *amtConn) logf(f string, args ...any) {
	if a.debug != nil {
		a.debug(f, args...)
	}
}

func (a *amtConn) request(incremental bool, w, h int) error {
	b := []byte{3, 0, 0, 0, 0, 0, byte(w >> 8), byte(w), byte(h >> 8), byte(h)}
	if incremental {
		b[1] = 1
	}
	_, err := a.w.Write(b)
	return err
}

// update is what one AMT FramebufferUpdate changed.
type update struct {
	rects   [][4]int // x, y, w, h
	resized bool
	w, h    int
}

// readMessage reads one server message. Framebuffer updates are decoded
// into fb (via apply, which must hold the proxy lock) and summarised.
type applyFunc func(fn func(fb *frameBuffer))

// onResize is called as soon as a DesktopSize rectangle changes the size,
// so later rectangles of the same update land in the new framebuffer.
func (a *amtConn) readMessage(apply applyFunc, sizeOf func() (int, int), onResize func(w, h int), onCut func([]byte)) (*update, error) {
	t, err := a.r.ReadByte()
	if err != nil {
		return nil, err
	}
	switch t {
	case 0: // FramebufferUpdate
		h, err := a.readN(3)
		if err != nil {
			return nil, err
		}
		u := &update{}
		n := int(binary.BigEndian.Uint16(h[1:]))
		for i := 0; i < n; i++ {
			rh, err := a.readN(12)
			if err != nil {
				return nil, err
			}
			x, y := int(binary.BigEndian.Uint16(rh[0:])), int(binary.BigEndian.Uint16(rh[2:]))
			w, hh := int(binary.BigEndian.Uint16(rh[4:])), int(binary.BigEndian.Uint16(rh[6:]))
			enc := int32(binary.BigEndian.Uint32(rh[8:]))
			switch enc {
			case encDesktopSize:
				cw, ch := sizeOf()
				a.logf("AMT DesktopSize %dx%d (current %dx%d)", w, hh, cw, ch)
				if w != cw || hh != ch {
					u.resized, u.w, u.h = true, w, hh
					onResize(w, hh)
				}
				continue
			case encLastRect:
				i = n
				continue
			}
			if fbw, fbh := sizeOf(); x+w > fbw || y+hh > fbh {
				return nil, fmt.Errorf("AMT rectangle %dx%d+%d+%d outside framebuffer %dx%d", w, hh, x, y, fbw, fbh)
			}
			switch enc {
			case encRaw:
				bpp := a.pf.bytesPP()
				data, err := a.readN(w * hh * bpp)
				if err != nil {
					return nil, err
				}
				apply(func(fb *frameBuffer) {
					for yy := 0; yy < hh; yy++ {
						for xx := 0; xx < w; xx++ {
							o := (yy*w + xx) * bpp
							fb.pix[(y+yy)*fb.w+x+xx] = a.pf.toRGB(a.pf.readPixel(data[o : o+bpp]))
						}
					}
				})
			case encZRLE:
				l, err := a.readN(4)
				if err != nil {
					return nil, err
				}
				data, err := a.readN(int(binary.BigEndian.Uint32(l)))
				if err != nil {
					return nil, err
				}
				var derr error
				apply(func(fb *frameBuffer) {
					derr = a.zrle.decode(data, a.pf, w, hh, func(xx, yy int, c uint32) { fb.pix[(y+yy)*fb.w+x+xx] = c })
				})
				if derr != nil {
					return nil, derr
				}
			default:
				return nil, fmt.Errorf("AMT sent unexpected encoding %d", enc)
			}
			u.rects = append(u.rects, [4]int{x, y, w, hh})
		}
		return u, nil
	case 1: // SetColourMapEntries (not expected with true colour)
		h, err := a.readN(5)
		if err != nil {
			return nil, err
		}
		_, err = a.readN(6 * int(binary.BigEndian.Uint16(h[3:])))
		return nil, err
	case 2: // Bell
		return nil, nil
	case 3: // ServerCutText
		h, err := a.readN(7)
		if err != nil {
			return nil, err
		}
		text, err := a.readN(int(binary.BigEndian.Uint32(h[3:])))
		if err == nil && onCut != nil {
			onCut(text)
		}
		return nil, err
	}
	return nil, fmt.Errorf("AMT sent unknown message type %d", t)
}
