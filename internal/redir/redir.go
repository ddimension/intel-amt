// Package redir implements the client side of the Intel AMT redirection
// protocol (TCP 16994) for Serial-over-LAN, following MeshCommander's
// amt-redir implementation. All integers are little endian.
package redir

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Message types.
const (
	msgStartSession      = 0x10
	msgStartSessionReply = 0x11
	msgAuth              = 0x13
	msgAuthReply         = 0x14
	msgStartSOL          = 0x20
	msgStartSOLReply     = 0x21
	msgSOLControl        = 0x27
	msgSOLDataToHost     = 0x28
	msgSOLControlsHost   = 0x29
	msgSOLDataFromHost   = 0x2A
	msgHeartbeat         = 0x2B
	msgRecording         = 0xF0
)

const (
	authQuery      = 0
	authDigest     = 3 // digest without qop
	authDigestQop  = 4 // digest with cnonce/qop
	authURI        = "/RedirectionService"
	maxPayload     = 1024
	keepaliveEvery = 2 * time.Second
)

var startStatus = map[byte]string{1: "not allowed", 2: "busy (another redirection session is active)",
	3: "unsupported (feature disabled in AMT?)", 5: "user consent required", 0xFF: "error"}

// Session is an established SOL session.
type Session struct {
	conn  net.Conn
	r     *bufio.Reader
	debug func(string, ...any)

	mu      sync.Mutex
	seq     uint32
	pending []byte
	done    chan struct{}
	once    sync.Once
}

func (s *Session) logf(format string, a ...any) {
	if s.debug != nil {
		s.debug(format, a...)
	}
}

func (s *Session) send(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(b)
}

func (s *Session) write(b []byte) error {
	s.logf("redir > %x", b)
	_, err := s.conn.Write(b)
	return err
}

// sendSeq sends type + 3 reserved bytes + sequence number + body, taking the
// sequence number and writing under one lock so numbers go out in order.
func (s *Session) sendSeq(typ byte, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := []byte{typ, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[4:], s.seq)
	s.seq++
	return s.write(append(b, body...))
}

func (s *Session) read(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(s.r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// next reads one complete message and returns its type and full bytes.
func (s *Session) next() (byte, []byte, error) {
	t, err := s.r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var rest []byte
	switch t {
	case msgStartSessionReply:
		h, err := s.read(3)
		if err != nil {
			return 0, nil, err
		}
		if h[0] != 0 { // error status: short reply
			return t, append([]byte{t}, h...), nil
		}
		more, err := s.read(9)
		if err != nil {
			return 0, nil, err
		}
		oem, err := s.read(int(more[8]))
		if err != nil {
			return 0, nil, err
		}
		rest = append(append(h, more...), oem...)
	case msgAuthReply:
		h, err := s.read(8)
		if err != nil {
			return 0, nil, err
		}
		data, err := s.read(int(binary.LittleEndian.Uint32(h[4:8])))
		if err != nil {
			return 0, nil, err
		}
		rest = append(h, data...)
	case msgStartSOLReply:
		rest, err = s.read(22)
	case msgSOLControlsHost:
		rest, err = s.read(9)
	case msgSOLDataFromHost:
		h, err := s.read(9)
		if err != nil {
			return 0, nil, err
		}
		data, err := s.read(int(binary.LittleEndian.Uint16(h[7:9])))
		if err != nil {
			return 0, nil, err
		}
		rest = append(h, data...)
	case msgHeartbeat:
		rest, err = s.read(7)
	case msgRecording:
	default:
		return t, nil, fmt.Errorf("unknown AMT redirection message 0x%02x", t)
	}
	if err != nil {
		return 0, nil, err
	}
	m := append([]byte{t}, rest...)
	s.logf("redir < %x", m)
	return t, m, nil
}

// expect reads messages until one of type want arrives, skipping
// heartbeats and the recording notice.
func (s *Session) expect(want byte) ([]byte, error) {
	for {
		t, m, err := s.next()
		if err != nil {
			return nil, err
		}
		switch t {
		case want:
			return m, nil
		case msgHeartbeat, msgRecording, msgSOLControlsHost:
			continue
		case msgSOLDataFromHost:
			s.pending = append(s.pending, m[10:]...)
			continue
		}
		return nil, fmt.Errorf("unexpected AMT redirection message 0x%02x (waiting for 0x%02x)", t, want)
	}
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func lv(fields ...string) []byte {
	var b []byte
	for _, f := range fields {
		b = append(b, byte(len(f)))
		b = append(b, f...)
	}
	return b
}

func authMsg(typ byte, payload []byte) []byte {
	b := []byte{msgAuth, 0, 0, 0, typ, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[5:], uint32(len(payload)))
	return append(b, payload...)
}

func (s *Session) authenticate(user, pass string) error {
	if err := s.send(authMsg(authQuery, nil)); err != nil {
		return err
	}
	m, err := s.expect(msgAuthReply)
	if err != nil {
		return err
	}
	types := m[9:]
	typ := byte(0)
	for _, t := range types {
		if t == authDigestQop {
			typ = authDigestQop
		} else if t == authDigest && typ == 0 {
			typ = authDigest
		}
	}
	if typ == 0 {
		return fmt.Errorf("AMT offers no digest authentication (types %v)", types)
	}
	// Initial request without realm/nonce to obtain the challenge.
	// Fields: user, realm, nonce, uri, cnonce, nc, response (+ qop).
	initial := lv(user, "", "", authURI, "", "", "")
	if typ == authDigestQop {
		initial = append(initial, 0)
	}
	if err := s.send(authMsg(typ, initial)); err != nil {
		return err
	}
	m, err = s.expect(msgAuthReply)
	if err != nil {
		return err
	}
	if m[1] != 1 || m[4] != typ {
		return fmt.Errorf("unexpected digest challenge (status %d, type %d)", m[1], m[4])
	}
	d := m[9:]
	field := func() (string, error) {
		if len(d) < 1 || len(d) < 1+int(d[0]) {
			return "", errors.New("short digest challenge")
		}
		v := string(d[1 : 1+int(d[0])])
		d = d[1+int(d[0]):]
		return v, nil
	}
	realm, err := field()
	if err != nil {
		return err
	}
	nonce, err := field()
	if err != nil {
		return err
	}
	qop := ""
	if typ == authDigestQop {
		if qop, err = field(); err != nil {
			return err
		}
	}
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return err
	}
	cnonce, nc := hex.EncodeToString(rnd), "00000002"
	extra := ""
	if typ == authDigestQop {
		extra = nc + ":" + cnonce + ":" + qop + ":"
	}
	resp := md5hex(md5hex(user+":"+realm+":"+pass) + ":" + nonce + ":" + extra + md5hex("POST:"+authURI))
	payload := lv(user, realm, nonce, authURI, cnonce, nc, resp)
	if typ == authDigestQop {
		payload = append(payload, lv(qop)...)
	}
	if err := s.send(authMsg(typ, payload)); err != nil {
		return err
	}
	m, err = s.expect(msgAuthReply)
	if err != nil {
		return err
	}
	if m[1] != 0 {
		return fmt.Errorf("authentication failed (status %d)", m[1])
	}
	return nil
}

// DialSOL connects (host:16994, or TLS 16995), authenticates and starts SOL.
func DialSOL(dial func() (net.Conn, error), user, pass string, timeout time.Duration, debug func(string, ...any)) (*Session, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	s := &Session{conn: c, r: bufio.NewReader(c), debug: debug, seq: 1, done: make(chan struct{})}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := s.start("SOL ", user, pass); err != nil {
		c.Close()
		return nil, err
	}
	if err := s.startSOL(); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	go s.keepalive()
	return s, nil
}

// DialIDER connects (host:16994, or TLS 16995) and authenticates an IDE-R
// session. The returned reader/writer carry the raw IDE-R protocol.
func DialIDER(dial func() (net.Conn, error), user, pass string, timeout time.Duration, debug func(string, ...any)) (io.Reader, io.Writer, io.Closer, error) {
	c, err := dial()
	if err != nil {
		return nil, nil, nil, err
	}
	s := &Session{conn: c, r: bufio.NewReader(c), debug: debug, done: make(chan struct{})}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := s.start("IDER", user, pass); err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return s.r, c, c, nil
}

// DialKVM connects (host:16994, or TLS 16995), authenticates a KVM
// redirection session and returns the raw RFB stream behind it (RFB
// security "None", the redirection login already authenticated).
func DialKVM(dial func() (net.Conn, error), user, pass string, timeout time.Duration, debug func(string, ...any)) (io.Reader, io.Writer, io.Closer, error) {
	c, err := dial()
	if err != nil {
		return nil, nil, nil, err
	}
	s := &Session{conn: c, r: bufio.NewReader(c), debug: debug, done: make(chan struct{})}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := s.start("KVMR", user, pass); err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	// Switch to KVM data: 0x40 (8 bytes) -> 0x41 (8 bytes), then RFB.
	if err := s.send([]byte{0x40, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	m, err := s.read(8)
	if err != nil {
		c.Close()
		return nil, nil, nil, fmt.Errorf("start KVM data: %w", err)
	}
	if m[0] != 0x41 {
		c.Close()
		return nil, nil, nil, fmt.Errorf("start KVM data: unexpected reply 0x%02x", m[0])
	}
	_ = c.SetDeadline(time.Time{})
	return s.r, c, c, nil
}

// start sends StartRedirectionSession for the 4 character protocol tag and authenticates.
func (s *Session) start(tag, user, pass string) error {
	flag := byte(0)
	if tag == "KVMR" {
		flag = 1 // as MeshCommander
	}
	if err := s.send(append([]byte{msgStartSession, flag, 0, 0}, tag...)); err != nil {
		return err
	}
	m, err := s.expect(msgStartSessionReply)
	if err != nil {
		return fmt.Errorf("start redirection session: %w", err)
	}
	if m[1] != 0 {
		return fmt.Errorf("start redirection session: %s (status %d)", startStatus[m[1]], m[1])
	}
	return s.authenticate(user, pass)
}

func (s *Session) startSOL() error {
	// SOL settings: MaxTxBuffer, TxTimeout, TxOverflowTimeout, RxTimeout,
	// RxFlushTimeout, Heartbeat (as MeshCommander), 4 reserved bytes.
	var st []byte
	for _, v := range []uint16{10000, 100, 0, 10000, 100, 0} {
		st = binary.LittleEndian.AppendUint16(st, v)
	}
	st = append(st, 0, 0, 0, 0)
	if err := s.sendSeq(msgStartSOL, st); err != nil {
		return err
	}
	m, err := s.expect(msgStartSOLReply)
	if err != nil {
		return fmt.Errorf("start SOL: %w", err)
	}
	if m[1] != 0 {
		return fmt.Errorf("start SOL: status %d", m[1])
	}
	// Line control: RTS/DTR asserted (as MeshCommander).
	return s.sendSeq(msgSOLControl, []byte{0, 0, 0x1B, 0, 0, 0})
}

func (s *Session) keepalive() {
	t := time.NewTicker(keepaliveEvery)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			if s.sendSeq(msgHeartbeat, nil) != nil {
				return
			}
		}
	}
}

// Read returns serial output from the host.
func (s *Session) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		t, m, err := s.next()
		if err != nil {
			return 0, err
		}
		if t == msgSOLDataFromHost {
			s.pending = m[10:]
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

// Write sends keyboard input to the host serial port.
func (s *Session) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), maxPayload)
		body := binary.LittleEndian.AppendUint16(nil, uint16(n))
		if err := s.sendSeq(msgSOLDataToHost, append(body, p[:n]...)); err != nil {
			return total, err
		}
		p, total = p[n:], total+n
	}
	return total, nil
}

// Close ends the session by closing the connection (as MeshCommander does).
func (s *Session) Close() error {
	s.once.Do(func() { close(s.done) })
	return s.conn.Close()
}
