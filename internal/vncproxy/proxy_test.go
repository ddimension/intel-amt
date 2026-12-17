package vncproxy

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeAMT imitates the AMT KVM: RFB 004.000, 16 bpp RGB565, DesktopSize
// at the start of a session and whenever the resolution changes.
type fakeAMT struct {
	mu      sync.Mutex
	w, h    int
	gen     int
	changed chan struct{}
	conns   []net.Conn
	keys    chan uint32
}

func newFakeAMT(w, h int) *fakeAMT {
	return &fakeAMT{w: w, h: h, changed: make(chan struct{}, 1), keys: make(chan uint32, 10)}
}

func (f *fakeAMT) pix(x, y, gen int) uint16 { return uint16(x*7 + y*131 + gen*1009) }

// setSize changes the resolution of the running session (DesktopSize).
func (f *fakeAMT) setSize(w, h int) {
	f.mu.Lock()
	f.w, f.h, f.gen = w, h, f.gen+1
	f.mu.Unlock()
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

// dropAndResize closes the sessions; the next one starts with the new size
// (AMT often reconnects on mode changes).
func (f *fakeAMT) dropAndResize(w, h int) {
	f.mu.Lock()
	f.w, f.h, f.gen = w, h, f.gen+1
	for _, c := range f.conns {
		c.Close()
	}
	f.conns = nil
	f.mu.Unlock()
}

func (f *fakeAMT) dial() (io.Reader, io.Writer, io.Closer, error) {
	a, b := net.Pipe()
	f.mu.Lock()
	f.conns = append(f.conns, b)
	f.mu.Unlock()
	go f.serve(b)
	return a, a, a, nil
}

func (f *fakeAMT) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	c.Write([]byte("RFB 004.000\n"))
	if _, err := readN(r, 12); err != nil {
		return
	}
	c.Write([]byte{2, 1, 128})
	if t, err := readN(r, 1); err != nil || t[0] != 1 {
		return
	}
	c.Write([]byte{0, 0, 0, 0})
	if _, err := readN(r, 1); err != nil {
		return
	}
	f.mu.Lock()
	w, h, gen := f.w, f.h, f.gen
	f.mu.Unlock()
	si := []byte{byte(w >> 8), byte(w), byte(h >> 8), byte(h)}
	si = append(si, amtPF.bytes()...)
	si = append(si, 0, 0, 0, 4)
	si = append(si, "fake"...)
	c.Write(si)
	first := true
	for {
		t, err := r.ReadByte()
		if err != nil {
			return
		}
		switch t {
		case 0:
			readN(r, 19)
		case 2:
			b, _ := readN(r, 3)
			readN(r, 4*int(binary.BigEndian.Uint16(b[1:])))
		case 4:
			b, _ := readN(r, 7)
			f.keys <- binary.BigEndian.Uint32(b[3:])
		case 5:
			readN(r, 5)
		case 3:
			b, err := readN(r, 9)
			if err != nil {
				return
			}
			incremental := b[0] == 1
			if incremental && !first {
				select {
				case <-f.changed:
				case <-time.After(30 * time.Millisecond):
					c.Write([]byte{0, 0, 0, 0}) // empty update
					continue
				}
			}
			f.mu.Lock()
			nw, nh, ngen := f.w, f.h, f.gen
			f.mu.Unlock()
			var msg []byte
			rects := 1
			if first || nw != w || nh != h {
				rects = 2
			}
			msg = append(msg, 0, 0, 0, byte(rects))
			if rects == 2 { // DesktopSize first, pixels in the same update
				msg = append(msg, 0, 0, 0, 0, byte(nw>>8), byte(nw), byte(nh>>8), byte(nh))
				msg = binary.BigEndian.AppendUint32(msg, encodingNumber(encDesktopSize))
			}
			w, h, gen, first = nw, nh, ngen, false
			msg = append(msg, 0, 0, 0, 0, byte(w>>8), byte(w), byte(h>>8), byte(h), 0, 0, 0, 0)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					msg = binary.LittleEndian.AppendUint16(msg, f.pix(x, y, gen))
				}
			}
			if _, err := c.Write(msg); err != nil {
				return
			}
		}
	}
}

// testClient is a minimal VNC client against the proxy.
type testClient struct {
	t    *testing.T
	c    net.Conn
	r    *bufio.Reader
	w, h int
	pix  []uint32
}

func dialClient(t *testing.T, addr string, encodings ...int32) *testClient {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	tc := &testClient{t: t, c: c, r: bufio.NewReader(c)}
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	must(readN(tc.r, 12))
	c.Write([]byte("RFB 003.008\n"))
	n := must(readN(tc.r, 1))
	types := must(readN(tc.r, int(n[0])))
	if types[0] != 1 {
		t.Fatalf("security types %v", types)
	}
	c.Write([]byte{1})
	if res := must(readN(tc.r, 4)); binary.BigEndian.Uint32(res) != 0 {
		t.Fatal("security result failed")
	}
	c.Write([]byte{1})
	si := must(readN(tc.r, 24))
	must(readN(tc.r, int(binary.BigEndian.Uint32(si[20:]))))
	tc.w, tc.h = int(binary.BigEndian.Uint16(si)), int(binary.BigEndian.Uint16(si[2:]))
	if pf := parsePF(si[4:20]); pf != Native {
		t.Fatalf("ServerInit pixel format %+v", pf)
	}
	tc.pix = make([]uint32, tc.w*tc.h)
	enc := []byte{2, 0, 0, byte(len(encodings))}
	for _, e := range encodings {
		enc = binary.BigEndian.AppendUint32(enc, encodingNumber(e))
	}
	c.Write(enc)
	return tc
}

func (tc *testClient) request(incremental bool) {
	b := []byte{3, 0, 0, 0, 0, 0, byte(tc.w >> 8), byte(tc.w), byte(tc.h >> 8), byte(tc.h)}
	if incremental {
		b[1] = 1
	}
	tc.c.Write(b)
}

// readUpdate reads one FramebufferUpdate; it returns the new size if the
// update was a resize.
func (tc *testClient) readUpdate() (resized bool, err error) {
	t, err := tc.r.ReadByte()
	if err != nil {
		return false, err
	}
	if t != 0 {
		return false, fmt.Errorf("message type %d", t)
	}
	h, err := readN(tc.r, 3)
	if err != nil {
		return false, err
	}
	for i := 0; i < int(binary.BigEndian.Uint16(h[1:])); i++ {
		rh, err := readN(tc.r, 12)
		if err != nil {
			return false, err
		}
		x, y := int(binary.BigEndian.Uint16(rh)), int(binary.BigEndian.Uint16(rh[2:]))
		w, hh := int(binary.BigEndian.Uint16(rh[4:])), int(binary.BigEndian.Uint16(rh[6:]))
		switch int32(binary.BigEndian.Uint32(rh[8:])) {
		case encRaw:
			data, err := readN(tc.r, w*hh*4)
			if err != nil {
				return false, err
			}
			for yy := 0; yy < hh; yy++ {
				for xx := 0; xx < w; xx++ {
					tc.pix[(y+yy)*tc.w+x+xx] = binary.LittleEndian.Uint32(data[(yy*w+xx)*4:])
				}
			}
		case encDesktopSize:
			tc.w, tc.h, tc.pix, resized = w, hh, make([]uint32, w*hh), true
		case encExtDesktop:
			b, err := readN(tc.r, 4)
			if err != nil {
				return false, err
			}
			if _, err := readN(tc.r, 16*int(b[0])); err != nil {
				return false, err
			}
			if y != 0 { // status: request refused, size unchanged
				continue
			}
			tc.w, tc.h, tc.pix, resized = w, hh, make([]uint32, w*hh), true
		default:
			return false, fmt.Errorf("unexpected encoding %d", int32(binary.BigEndian.Uint32(rh[8:])))
		}
	}
	return resized, nil
}

// waitPicture requests updates until the client shows generation gen of
// the fake screen at size w x h (following resizes on the way).
func (tc *testClient) waitPicture(f *fakeAMT, w, h, gen int) {
	tc.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	incremental := false
	for time.Now().Before(deadline) {
		tc.request(incremental)
		resized, err := tc.readUpdate()
		if err != nil {
			tc.t.Fatalf("waiting for %dx%d gen %d: %v", w, h, gen, err)
		}
		incremental = !resized
		if tc.w != w || tc.h != h {
			continue
		}
		ok := true
		for y := 0; y < h && ok; y++ {
			for x := 0; x < w; x++ {
				if tc.pix[y*w+x] != amtPF.toRGB(uint32(f.pix(x, y, gen))) {
					ok = false
					break
				}
			}
		}
		if ok {
			return
		}
	}
	tc.t.Fatalf("client never showed %dx%d gen %d (has %dx%d)", w, h, gen, tc.w, tc.h)
}

func startProxy(t *testing.T, f *fakeAMT) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := New(Config{Dial: f.dial, UpstreamNone: true, Log: t.Logf})
	go p.Serve(l)
	return l.Addr().String()
}

func TestResizeDesktopSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		enc  []int32
	}{
		{"DesktopSize (gtk-vnc, libvncclient/Remmina)", []int32{encRaw, encDesktopSize}},
		{"ExtendedDesktopSize (TigerVNC)", []int32{encRaw, encDesktopSize, encExtDesktop}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAMT(130, 70)
			c := dialClient(t, startProxy(t, f), tc.enc...)
			if c.w != 130 || c.h != 70 {
				t.Fatalf("ServerInit %dx%d", c.w, c.h)
			}
			c.waitPicture(f, 130, 70, 0)

			f.setSize(200, 90) // mode change within the session
			c.waitPicture(f, 200, 90, 1)

			f.dropAndResize(64, 40) // AMT drops the session, returns smaller
			c.waitPicture(f, 64, 40, 2)

			// Input still reaches AMT after the reconnect.
			c.c.Write([]byte{4, 1, 0, 0, 0, 0, 0, 0x41})
			select {
			case k := <-f.keys:
				if k != 0x41 {
					t.Fatalf("key %x", k)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("key event not forwarded")
			}
		})
	}
}

func TestResizeWithoutSupportDisconnects(t *testing.T) {
	f := newFakeAMT(100, 50)
	c := dialClient(t, startProxy(t, f), encRaw)
	c.waitPicture(f, 100, 50, 0)
	f.setSize(120, 60)
	for i := 0; i < 50; i++ {
		c.request(true)
		if _, err := c.readUpdate(); err != nil {
			return // closed: client must reconnect to see the new size
		}
	}
	t.Fatal("client without DesktopSize was not disconnected after a resize")
}

func TestSetDesktopSizeRefused(t *testing.T) {
	f := newFakeAMT(100, 50)
	c := dialClient(t, startProxy(t, f), encRaw, encExtDesktop)
	c.waitPicture(f, 100, 50, 0)
	// SetDesktopSize 640x480, one screen
	msg := []byte{251, 0, 2, 128, 1, 224, 1, 0}
	msg = append(msg, make([]byte, 16)...)
	c.c.Write(msg)
	resized, err := c.readUpdate()
	if err != nil {
		t.Fatal(err)
	}
	if resized || c.w != 100 || c.h != 50 {
		t.Fatalf("SetDesktopSize changed the size to %dx%d", c.w, c.h)
	}
}
