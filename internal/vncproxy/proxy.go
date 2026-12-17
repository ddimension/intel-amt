package vncproxy

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// Config describes how to reach AMT and how to serve clients.
type Config struct {
	// Dial opens a connection to the AMT KVM RFB stream (port 5900, or the
	// redirection port after its own authentication).
	Dial func() (io.Reader, io.Writer, io.Closer, error)
	// UpstreamNone selects RFB security "None" towards AMT (redirection
	// port); otherwise VNC authentication with UpstreamPassword (port 5900).
	UpstreamNone     bool
	UpstreamPassword string
	// ClientPassword, if set, requires VNC authentication from clients.
	ClientPassword string
	// Grace keeps the AMT session open after the last client left.
	Grace time.Duration
	// Power, if set, offers XVP power control to clients (op: "shutdown",
	// "reboot" or "reset").
	Power func(op string) error
	Log   func(string, ...any)
	Debug func(string, ...any)
}

// Proxy serves standard VNC clients from one shared AMT KVM session.
type Proxy struct {
	lostAt time.Time // start of the current outage (upstream goroutine only)
	cfg    Config

	mu      sync.Mutex
	fb      *frameBuffer
	name    string
	clients map[*client]struct{}
	fbReady chan struct{} // closed when the first framebuffer exists
	// The shadow framebuffer is only served once AMT has painted all of it
	// (or fillDeadline passed), so clients never see an empty screen.
	filled       bool
	cover        []bool
	uncovered    int
	fillDeadline time.Time
	kick         chan struct{} // a client arrived
	served       int           // clients that completed the handshake
	lastAt       time.Time     // last time a client was connected

	upMu sync.Mutex
	up   *amtConn
}

// New creates a proxy.
func New(cfg Config) *Proxy {
	if cfg.Grace == 0 {
		cfg.Grace = 30 * time.Second
	}
	return &Proxy{cfg: cfg, clients: map[*client]struct{}{}, fbReady: make(chan struct{}), kick: make(chan struct{}, 1)}
}

func (p *Proxy) logf(f string, a ...any) {
	if p.cfg.Log != nil {
		p.cfg.Log(f, a...)
	}
}

// Serve accepts clients on l and runs the AMT session while clients exist.
func (p *Proxy) Serve(l net.Listener) error {
	go p.upstreamLoop()
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go p.handleClient(c)
	}
}

// Clients reports connected clients and how many have connected so far.
func (p *Proxy) Clients() (active, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.clients), p.served
}

// ---- upstream (AMT) ----

func (p *Proxy) clientCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.clients)
}

// Reconnect pacing: the first attempt goes out at once, then every
// retryEvery, so a host reset (AMT drops KVM) costs as little as possible.
var retryEvery = 200 * time.Millisecond

func (p *Proxy) upstreamLoop() {
	for {
		if p.clientCount() == 0 {
			p.lostAt = time.Time{}
			<-p.kick
			continue
		}
		err := p.runUpstream()
		if p.clientCount() == 0 {
			p.logf("AMT KVM session closed (no clients)")
			continue
		}
		if p.lostAt.IsZero() { // a working session ended: retry at once
			p.lostAt = time.Now()
			p.logf("AMT KVM connection lost: %v; reconnecting", err)
			continue
		}
		if p.cfg.Debug != nil {
			p.cfg.Debug("reconnect attempt failed after %d ms: %v", time.Since(p.lostAt).Milliseconds(), err)
		}
		time.Sleep(retryEvery)
	}
}

// resize replaces the shadow framebuffer; clients learn the new size with
// their next update. Caller holds p.mu.
func (p *Proxy) resizeLocked(w, h int) {
	p.fb = newFB(w, h)
	p.resetFillLocked()
	for c := range p.clients {
		c.markAllLocked(w, h)
	}
	select {
	case <-p.fbReady:
	default:
		close(p.fbReady)
	}
}

func (p *Proxy) runUpstream() error {
	r, w, cl, err := p.cfg.Dial()
	if err != nil {
		return err
	}
	a, err := handshake(r, w, cl, p.cfg.UpstreamPassword, p.cfg.UpstreamNone, p.cfg.Debug)
	if err != nil {
		cl.Close()
		return err
	}
	p.mu.Lock()
	if p.fb == nil || p.fb.w != a.w0 || p.fb.h != a.h0 {
		if p.fb != nil {
			p.logf("AMT screen size changed to %dx%d", a.w0, a.h0)
		}
		p.resizeLocked(a.w0, a.h0)
	}
	p.name = a.name
	p.mu.Unlock()
	p.upMu.Lock()
	p.up = a
	p.upMu.Unlock()
	if p.lostAt.IsZero() {
		p.logf("AMT KVM connected: %dx%d, %d bpp", a.w0, a.h0, a.pf.BPP)
	} else {
		p.logf("AMT KVM reconnected after %d ms: %dx%d", time.Since(p.lostAt).Milliseconds(), a.w0, a.h0)
		p.lostAt = time.Time{}
	}

	// Close the session when the last client has been gone for Grace.
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				p.mu.Lock()
				idle := len(p.clients) == 0 && time.Since(p.lastAt) > p.cfg.Grace
				p.mu.Unlock()
				if idle {
					cl.Close()
					return
				}
			}
		}
	}()
	defer func() {
		p.upMu.Lock()
		p.up = nil
		p.upMu.Unlock()
		cl.Close()
	}()

	apply := func(fn func(fb *frameBuffer)) {
		p.mu.Lock()
		fn(p.fb)
		p.mu.Unlock()
	}
	sizeOf := func() (int, int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.fb.w, p.fb.h
	}
	onResize := func(w, h int) {
		p.mu.Lock()
		p.logf("AMT screen size changed to %dx%d", w, h)
		p.resizeLocked(w, h)
		p.mu.Unlock()
	}
	fw, fh := sizeOf()
	if err := p.sendUp(func() error { return a.request(false, fw, fh) }); err != nil {
		return err
	}
	for {
		u, err := a.readMessage(apply, sizeOf, onResize, nil)
		if err != nil {
			return err
		}
		if u == nil {
			continue
		}
		p.mu.Lock()
		for _, r := range u.rects {
			if p.coverLocked(r[0], r[1], r[2], r[3]) {
				p.logf("AMT screen complete (%dx%d)", p.fb.w, p.fb.h)
			}
		}
		for c := range p.clients {
			for _, r := range u.rects {
				c.markLocked(p.fb, r[0], r[1], r[2], r[3])
			}
			c.wakeup()
		}
		fw, fh := p.fb.w, p.fb.h
		p.mu.Unlock()
		// After a resize ask for the complete new screen.
		if err := p.sendUp(func() error { return a.request(!u.resized, fw, fh) }); err != nil {
			return err
		}
	}
}

// resetFillLocked waits for a complete picture from AMT again.
func (p *Proxy) resetFillLocked() {
	gw, gh := (p.fb.w+tileSize-1)/tileSize, (p.fb.h+tileSize-1)/tileSize
	p.filled, p.cover, p.uncovered = false, make([]bool, gw*gh), gw*gh
	p.fillDeadline = time.Now().Add(5 * time.Second)
}

// coverLocked records painted areas; true when the picture just became complete.
func (p *Proxy) coverLocked(x, y, w, h int) bool {
	if p.filled {
		return false
	}
	gw := (p.fb.w + tileSize - 1) / tileSize
	for ty := y / tileSize; ty <= (y+h-1)/tileSize; ty++ {
		for tx := x / tileSize; tx <= (x+w-1)/tileSize; tx++ {
			if i := ty*gw + tx; i < len(p.cover) && !p.cover[i] {
				p.cover[i] = true
				p.uncovered--
			}
		}
	}
	if p.uncovered <= 0 {
		p.filled = true
		return true
	}
	return false
}

// sendUp serialises writes to AMT (update requests and client input).
func (p *Proxy) sendUp(fn func() error) error {
	p.upMu.Lock()
	defer p.upMu.Unlock()
	return fn()
}

// forward sends a client input message to AMT, if connected.
func (p *Proxy) forward(b []byte) {
	p.upMu.Lock()
	defer p.upMu.Unlock()
	if p.up != nil {
		p.up.w.Write(b)
	}
}

// ---- clients ----

type client struct {
	conn net.Conn
	addr string
	wmu  sync.Mutex // conn writes

	// protected by Proxy.mu
	pf                  PixelFormat
	zrle, desk, extDesk bool
	cw, ch              int // size the client knows
	pending             bool
	dirty               []bool // 64x64 tile grid
	gw, gh              int
	notify              chan struct{}
	enc                 zrleEncoder
}

func (c *client) wakeup() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

// markAllLocked marks the whole (possibly resized) framebuffer dirty.
func (c *client) markAllLocked(w, h int) {
	c.gw, c.gh = (w+tileSize-1)/tileSize, (h+tileSize-1)/tileSize
	c.dirty = make([]bool, c.gw*c.gh)
	for i := range c.dirty {
		c.dirty[i] = true
	}
	c.wakeup()
}

func (c *client) markLocked(fb *frameBuffer, x, y, w, h int) {
	if c.gw != (fb.w+tileSize-1)/tileSize || c.gh != (fb.h+tileSize-1)/tileSize {
		c.markAllLocked(fb.w, fb.h)
		return
	}
	for ty := y / tileSize; ty <= (y+h-1)/tileSize && ty < c.gh; ty++ {
		for tx := x / tileSize; tx <= (x+w-1)/tileSize && tx < c.gw; tx++ {
			c.dirty[ty*c.gw+tx] = true
		}
	}
}

func (c *client) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
	_, err := c.conn.Write(b)
	return err
}

func (p *Proxy) handleClient(conn net.Conn) {
	c := &client{conn: conn, addr: conn.RemoteAddr().String(), pf: Native, notify: make(chan struct{}, 1)}
	defer conn.Close()
	if err := p.clientHandshake(c); err != nil {
		p.logf("client %s: %v", c.addr, err)
		return
	}
	p.mu.Lock()
	p.served++
	p.mu.Unlock()
	p.logf("client %s connected", c.addr)
	stop := make(chan struct{})
	go p.clientWriter(c, stop)
	go func() { // wake the writer while the first picture is pending
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				c.wakeup()
			}
		}
	}()
	err := p.clientReader(c)
	close(stop)
	p.mu.Lock()
	delete(p.clients, c)
	p.lastAt = time.Now()
	p.mu.Unlock()
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		p.logf("client %s: %v", c.addr, err)
	}
	p.logf("client %s disconnected", c.addr)
}

func readN(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func (p *Proxy) clientHandshake(c *client) error {
	conn := c.conn
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("RFB 003.008\n")); err != nil {
		return err
	}
	v, err := readN(conn, 12)
	if err != nil {
		return err
	}
	minor := 8
	if string(v[:4]) != "RFB " {
		return fmt.Errorf("bad client version %q", v)
	}
	if m, err := strconv.Atoi(string(v[8:11])); err == nil && m < 8 {
		minor = m
		if m != 3 && m != 7 {
			minor = 3
		}
	}
	sec := byte(1)
	if p.cfg.ClientPassword != "" {
		sec = 2
	}
	if minor == 3 {
		if _, err := conn.Write([]byte{0, 0, 0, sec}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{1, sec}); err != nil {
			return err
		}
		t, err := readN(conn, 1)
		if err != nil {
			return err
		}
		if t[0] != sec {
			return fmt.Errorf("client chose unsupported security type %d", t[0])
		}
	}
	if sec == 2 {
		ch := make([]byte, 16)
		if _, err := rand.Read(ch); err != nil {
			return err
		}
		if _, err := conn.Write(ch); err != nil {
			return err
		}
		resp, err := readN(conn, 16)
		if err != nil {
			return err
		}
		if string(resp) != string(vncAuthResponse(p.cfg.ClientPassword, ch)) {
			msg := "authentication failed"
			b := []byte{0, 0, 0, 1}
			if minor == 8 {
				b = binary.BigEndian.AppendUint32(b, uint32(len(msg)))
				b = append(b, msg...)
			}
			conn.Write(b)
			return errors.New("wrong proxy password")
		}
	}
	if sec == 2 || minor == 8 { // SecurityResult (3.3/3.7 send none for "None")
		if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
			return err
		}
	}
	if _, err := readN(conn, 1); err != nil { // ClientInit (shared flag ignored)
		return err
	}

	// Need a framebuffer for ServerInit: start/await the AMT session.
	p.mu.Lock()
	p.clients[c] = struct{}{}
	p.lastAt = time.Now()
	p.mu.Unlock()
	select {
	case p.kick <- struct{}{}:
	default:
	}
	select {
	case <-p.fbReady:
	case <-time.After(30 * time.Second):
		p.mu.Lock()
		delete(p.clients, c)
		p.mu.Unlock()
		return errors.New("AMT KVM not reachable")
	}
	p.mu.Lock()
	w, h, name := p.fb.w, p.fb.h, p.name
	c.cw, c.ch = w, h
	c.markAllLocked(w, h)
	p.mu.Unlock()
	if name == "" {
		name = "Intel(r) AMT KVM"
	}
	si := []byte{byte(w >> 8), byte(w), byte(h >> 8), byte(h)}
	si = append(si, Native.bytes()...)
	si = binary.BigEndian.AppendUint32(si, uint32(len(name)))
	si = append(si, name...)
	_ = conn.SetDeadline(time.Time{})
	return c.write(si)
}

func (p *Proxy) clientReader(c *client) error {
	r := c.conn
	for {
		t, err := readN(r, 1)
		if err != nil {
			return err
		}
		switch t[0] {
		case 0: // SetPixelFormat
			b, err := readN(r, 19)
			if err != nil {
				return err
			}
			pf := parsePF(b[3:])
			if err := pf.validate(); err != nil {
				return fmt.Errorf("SetPixelFormat: %w", err)
			}
			p.mu.Lock()
			c.pf = pf // the ZRLE zlib stream continues; only the cpixel format changes
			p.mu.Unlock()
		case 2: // SetEncodings
			b, err := readN(r, 3)
			if err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(b[1:]))
			e, err := readN(r, 4*n)
			if err != nil {
				return err
			}
			var z, d, x, xvp bool
			for i := 0; i < n; i++ {
				switch int32(binary.BigEndian.Uint32(e[4*i:])) {
				case encXVP:
					xvp = true
				case encZRLE:
					z = true
				case encDesktopSize:
					d = true
				case encExtDesktop:
					x = true
				}
			}
			p.mu.Lock()
			c.zrle, c.desk, c.extDesk = z, d, x
			p.mu.Unlock()
			if xvp && p.cfg.Power != nil {
				// XVP_INIT: the client may now offer shutdown/reboot/reset.
				if err := c.write([]byte{msgXVP, 0, 1, xvpInit}); err != nil {
					return err
				}
			}
		case 3: // FramebufferUpdateRequest
			b, err := readN(r, 9)
			if err != nil {
				return err
			}
			x, y := int(binary.BigEndian.Uint16(b[1:])), int(binary.BigEndian.Uint16(b[3:]))
			w, h := int(binary.BigEndian.Uint16(b[5:])), int(binary.BigEndian.Uint16(b[7:]))
			p.mu.Lock()
			c.pending = true
			if b[0] == 0 && p.fb != nil && w > 0 && h > 0 {
				c.markLocked(p.fb, x, y, w, h)
			}
			p.mu.Unlock()
			c.wakeup()
		case 4: // KeyEvent
			b, err := readN(r, 7)
			if err != nil {
				return err
			}
			p.forward(append([]byte{4}, b...))
		case 5: // PointerEvent
			b, err := readN(r, 5)
			if err != nil {
				return err
			}
			p.forward(append([]byte{5}, b...))
		case 6: // ClientCutText: AMT has no clipboard, drop
			b, err := readN(r, 7)
			if err != nil {
				return err
			}
			if _, err := readN(r, int(binary.BigEndian.Uint32(b[3:]))); err != nil {
				return err
			}
		case msgXVP: // power control request
			b, err := readN(r, 3)
			if err != nil {
				return err
			}
			op := map[byte]string{2: "shutdown", 3: "reboot", 4: "reset"}[b[2]]
			if p.cfg.Power == nil || op == "" {
				if err := c.write([]byte{msgXVP, 0, 1, xvpFail}); err != nil {
					return err
				}
				continue
			}
			p.logf("client %s: power %s", c.addr, op)
			if err := p.cfg.Power(op); err != nil {
				p.logf("power %s failed: %v", op, err)
				if err := c.write([]byte{msgXVP, 0, 1, xvpFail}); err != nil {
					return err
				}
			}
		case 251: // SetDesktopSize: the host decides its resolution
			b, err := readN(r, 7)
			if err != nil {
				return err
			}
			if _, err := readN(r, 16*int(b[5])); err != nil {
				return err
			}
			p.mu.Lock()
			w, h := c.cw, c.ch
			p.mu.Unlock()
			// ExtendedDesktopSize: reason 1 (client request), status 1 (prohibited)
			if err := c.write(extDesktopUpdate(1, 1, w, h)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported client message %d", t[0])
		}
	}
}

// extDesktopUpdate is a FramebufferUpdate with one ExtendedDesktopSize rect.
// encodingNumber returns the wire form of a (possibly negative) encoding.
func encodingNumber(e int32) uint32 { return uint32(e) }

func extDesktopUpdate(reason, status uint16, w, h int) []byte {
	b := []byte{0, 0, 0, 1}
	b = binary.BigEndian.AppendUint16(b, reason)
	b = binary.BigEndian.AppendUint16(b, status)
	b = binary.BigEndian.AppendUint16(b, uint16(w))
	b = binary.BigEndian.AppendUint16(b, uint16(h))
	b = binary.BigEndian.AppendUint32(b, encodingNumber(encExtDesktop))
	b = append(b, 1, 0, 0, 0)             // one screen
	b = append(b, 0, 0, 0, 0, 0, 0, 0, 0) // id 0, x 0, y 0
	b = binary.BigEndian.AppendUint16(b, uint16(w))
	b = binary.BigEndian.AppendUint16(b, uint16(h))
	return append(b, 0, 0, 0, 0) // flags
}

func (p *Proxy) clientWriter(c *client, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-c.notify:
		}
		msg, closeIt := p.buildUpdate(c)
		if closeIt != "" {
			p.logf("client %s: %s", c.addr, closeIt)
			c.conn.Close()
			return
		}
		if msg == nil {
			continue
		}
		if err := c.write(msg); err != nil {
			c.conn.Close()
			return
		}
	}
}

// buildUpdate answers a pending request: first a resize (alone, as
// clients expect), then dirty tiles in the client's format.
func (p *Proxy) buildUpdate(c *client) ([]byte, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !c.pending || p.fb == nil {
		return nil, ""
	}
	fb := p.fb
	if !p.filled && time.Now().Before(p.fillDeadline) && c.cw == fb.w && c.ch == fb.h {
		return nil, "" // AMT has not painted the whole screen yet; retried by fillTicker
	}
	if c.cw != fb.w || c.ch != fb.h {
		var msg []byte
		switch {
		case c.extDesk:
			msg = extDesktopUpdate(0, 0, fb.w, fb.h)
		case c.desk:
			msg = []byte{0, 0, 0, 1, 0, 0, 0, 0, byte(fb.w >> 8), byte(fb.w), byte(fb.h >> 8), byte(fb.h)}
			msg = binary.BigEndian.AppendUint32(msg, encodingNumber(encDesktopSize))
		default:
			return nil, fmt.Sprintf("screen size changed to %dx%d but the client cannot resize; please reconnect", fb.w, fb.h)
		}
		c.cw, c.ch = fb.w, fb.h
		c.pending = false
		c.markAllLocked(fb.w, fb.h) // full content with the next request
		return msg, ""
	}
	if len(c.dirty) != ((fb.w+tileSize-1)/tileSize)*((fb.h+tileSize-1)/tileSize) {
		c.markAllLocked(fb.w, fb.h)
	}
	// Merge horizontal runs of dirty tiles into rectangles.
	var rects [][4]int
	for ty := 0; ty < c.gh; ty++ {
		for tx := 0; tx < c.gw; {
			if !c.dirty[ty*c.gw+tx] {
				tx++
				continue
			}
			start := tx
			for tx < c.gw && c.dirty[ty*c.gw+tx] {
				c.dirty[ty*c.gw+tx] = false
				tx++
			}
			x, y := start*tileSize, ty*tileSize
			rects = append(rects, [4]int{x, y, min(tx*tileSize, fb.w) - x, min(tileSize, fb.h-y)})
		}
	}
	if len(rects) == 0 {
		return nil, ""
	}
	c.pending = false
	msg := []byte{0, 0}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rects)))
	bpp := c.pf.bytesPP()
	for _, r := range rects {
		x, y, w, h := r[0], r[1], r[2], r[3]
		msg = binary.BigEndian.AppendUint16(msg, uint16(x))
		msg = binary.BigEndian.AppendUint16(msg, uint16(y))
		msg = binary.BigEndian.AppendUint16(msg, uint16(w))
		msg = binary.BigEndian.AppendUint16(msg, uint16(h))
		if c.zrle {
			msg = binary.BigEndian.AppendUint32(msg, encZRLE)
			msg = append(msg, c.enc.encode(fb, c.pf, x, y, w, h)...)
			continue
		}
		msg = binary.BigEndian.AppendUint32(msg, encRaw)
		msg = append(msg, make([]byte, 0, w*h*bpp)...)
		for yy := y; yy < y+h; yy++ {
			for _, px := range fb.pix[yy*fb.w+x : yy*fb.w+x+w] {
				msg = c.pf.appendPixel(msg, c.pf.fromRGB(px))
			}
		}
	}
	return msg, ""
}

// XVP (RFB power control extension).
const (
	encXVP  = -309
	msgXVP  = 250
	xvpFail = 0
	xvpInit = 1
)
