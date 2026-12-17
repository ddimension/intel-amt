// Package apf implements the client side of the Intel AMT Port Forwarding
// protocol (APF) over the LME MEI client. It is what Intel LMS does: it lets
// the host reach AMT's own TCP services (16992 WS-MAN) without the network.
//
// Each RoundTrip opens a fresh MEI connection, performs the APF handshake,
// opens one forwarded-tcpip channel, sends the request and collects data until
// the response is complete (or AMT closes the channel).
package apf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"amtctl/internal/mei"
)

const (
	msgDisconnect          = 1
	msgServiceRequest      = 5
	msgServiceAccept       = 6
	msgGlobalRequest       = 80
	msgRequestSuccess      = 81
	msgChannelOpen         = 90
	msgChannelOpenConfirm  = 91
	msgChannelOpenFailure  = 92
	msgChannelWindowAdjust = 93
	msgChannelData         = 94
	msgChannelClose        = 97
	msgProtocolVersion     = 192
	msgKeepaliveRequest    = 208
	msgKeepaliveReply      = 209

	rxWindow = 4096
)

// Complete reports whether buf already holds a full response; it lets
// RoundTrip return without waiting for AMT to close the channel.
type Complete func(buf []byte) bool

// Conn is an APF session on one MEI LME connection.
type Conn struct {
	m        *mei.Client
	Debug    func(format string, args ...any)
	forwards map[uint32]bool

	ourChan   uint32
	amtChan   uint32
	txWindow  uint32
	open      bool
	closed    bool // AMT closed the channel
	sentClose bool
	failure   error
	data      bytes.Buffer
	connected bool
}

func (c *Conn) debugf(f string, a ...any) {
	if c.Debug != nil {
		c.Debug(f, a...)
	}
}

func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func msg(typ byte, fields ...any) []byte {
	var b bytes.Buffer
	b.WriteByte(typ)
	for _, f := range fields {
		switch v := f.(type) {
		case uint32:
			_ = binary.Write(&b, binary.BigEndian, v)
		case []byte:
			b.Write(v)
		case string:
			_ = binary.Write(&b, binary.BigEndian, uint32(len(v)))
			b.WriteString(v)
		default:
			panic(fmt.Sprintf("apf: bad field %T", f))
		}
	}
	return b.Bytes()
}

// Dial opens the LME client on dev and performs the APF handshake.
func Dial(dev string, debug func(string, ...any)) (*Conn, error) {
	m, err := mei.Open(dev, mei.GUIDLME)
	if err != nil {
		return nil, fmt.Errorf("open LME: %w", err)
	}
	c := &Conn{m: m, Debug: debug, forwards: map[uint32]bool{}, ourChan: 1}
	// PROTOCOL_VERSION 1.0, trigger reason 9, zero UUID, 64 reserved bytes.
	if err := c.send(msg(msgProtocolVersion, uint32(1), uint32(0), uint32(9), make([]byte, 16+64))); err != nil {
		m.Close()
		return nil, err
	}
	// Drain the handshake: protocol version, service requests, tcpip-forward
	// registrations. Stop once the management port is forwarded and AMT is idle.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		idle := 1500 * time.Millisecond
		if c.forwards[16992] || c.forwards[16993] {
			idle = 300 * time.Millisecond
		}
		got, err := c.readOnce(idle)
		if err != nil {
			m.Close()
			return nil, err
		}
		if !got && (c.forwards[16992] || c.forwards[16993]) {
			break
		}
	}
	if !c.forwards[16992] && !c.forwards[16993] {
		c.debugf("handshake: no tcpip-forward for 16992/16993 seen, trying anyway")
	}
	return c, nil
}

// Close shuts the channel (if open) and the MEI connection.
func (c *Conn) Close() error {
	if c.open && !c.sentClose {
		c.sentClose = true
		_ = c.send(msg(msgChannelClose, c.amtChan))
		// Give AMT a moment to acknowledge, ignore errors.
		_, _ = c.readOnce(200 * time.Millisecond)
	}
	return c.m.Close()
}

func (c *Conn) send(b []byte) error {
	c.debugf("apf > type %d len %d", b[0], len(b))
	return c.m.Write(b)
}

// readOnce reads and handles one MEI message. got=false means idle timeout.
func (c *Conn) readOnce(timeout time.Duration) (bool, error) {
	c.m.Timeout = timeout
	b, err := c.m.Read()
	if err != nil {
		if errors.Is(err, mei.ErrTimeout) {
			return false, nil
		}
		return false, err
	}
	if len(b) == 0 {
		return false, nil
	}
	return true, c.handle(b)
}

func (c *Conn) handle(b []byte) error {
	c.debugf("apf < type %d len %d", b[0], len(b))
	short := func(n int) bool { return len(b) < n }
	switch b[0] {
	case msgProtocolVersion:
		if short(93) {
			return errors.New("apf: short PROTOCOL_VERSION")
		}
		c.debugf("apf: AMT protocol version %d.%d trigger %d", be32(b[1:]), be32(b[5:]), be32(b[9:]))
	case msgServiceRequest:
		if short(5) || short(5+int(be32(b[1:]))) {
			return errors.New("apf: short SERVICE_REQUEST")
		}
		name := string(b[5 : 5+be32(b[1:])])
		c.debugf("apf: service request %q", name)
		return c.send(msg(msgServiceAccept, name))
	case msgGlobalRequest:
		if short(5) {
			return errors.New("apf: short GLOBAL_REQUEST")
		}
		n := int(be32(b[1:]))
		if short(5 + n + 1) {
			return errors.New("apf: short GLOBAL_REQUEST")
		}
		name := string(b[5 : 5+n])
		r := b[5+n:]
		wantReply := r[0] != 0
		r = r[1:]
		switch name {
		case "tcpip-forward", "cancel-tcpip-forward":
			if len(r) < 4 || len(r) < 4+int(be32(r))+4 {
				return errors.New("apf: short tcpip-forward")
			}
			al := int(be32(r))
			addr := string(r[4 : 4+al])
			port := be32(r[4+al:])
			c.debugf("apf: %s %s:%d", name, addr, port)
			if name == "tcpip-forward" {
				c.forwards[port] = true
				if wantReply {
					return c.send(msg(msgRequestSuccess, port))
				}
			} else if wantReply {
				return c.send([]byte{msgRequestSuccess})
			}
		default:
			c.debugf("apf: ignoring global request %q", name)
		}
	case msgKeepaliveRequest:
		if short(5) {
			return nil
		}
		return c.send(msg(msgKeepaliveReply, be32(b[1:])))
	case msgChannelOpen:
		// AMT-initiated channel (e.g. WS-Events): refuse, administratively prohibited.
		n := 0
		if len(b) >= 5 {
			n = int(be32(b[1:]))
		}
		if len(b) >= 5+n+4 {
			return c.send(msg(msgChannelOpenFailure, be32(b[5+n:]), uint32(1), uint32(0), uint32(0)))
		}
	case msgChannelOpenConfirm:
		if short(17) {
			return errors.New("apf: short OPEN_CONFIRMATION")
		}
		if be32(b[1:]) == c.ourChan {
			c.amtChan, c.txWindow, c.open = be32(b[5:]), be32(b[9:]), true
		}
	case msgChannelOpenFailure:
		if short(9) {
			return errors.New("apf: short OPEN_FAILURE")
		}
		c.failure = fmt.Errorf("apf: channel open refused, reason %d", be32(b[5:]))
	case msgChannelWindowAdjust:
		if short(9) {
			return nil
		}
		c.txWindow += be32(b[5:])
	case msgChannelData:
		if short(9) {
			return errors.New("apf: short CHANNEL_DATA")
		}
		n := be32(b[5:])
		if short(9 + int(n)) {
			return errors.New("apf: truncated CHANNEL_DATA")
		}
		c.data.Write(b[9 : 9+n])
		return c.send(msg(msgChannelWindowAdjust, c.amtChan, n))
	case msgChannelClose:
		c.closed = true
		if c.open && !c.sentClose {
			c.sentClose = true
			return c.send(msg(msgChannelClose, c.amtChan))
		}
	case msgDisconnect:
		c.closed = true
		return errors.New("apf: AMT sent DISCONNECT")
	default:
		c.debugf("apf: ignoring message type %d", b[0])
	}
	return nil
}

// RoundTrip opens a channel to AMT port, sends req and returns the bytes
// received until complete(buf) is true or AMT closes the channel.
func (c *Conn) RoundTrip(port uint32, req []byte, complete Complete, timeout time.Duration) ([]byte, error) {
	if c.connected {
		return nil, errors.New("apf: connection already used")
	}
	c.connected = true
	addr := []byte("::1")
	open := msg(msgChannelOpen, "forwarded-tcpip", c.ourChan, uint32(rxWindow), uint32(0xFFFFFFFF),
		uint32(len(addr)), addr, port, uint32(len(addr)), addr, uint32(123))
	if err := c.send(open); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for !c.open {
		if c.failure != nil {
			return nil, c.failure
		}
		if time.Now().After(deadline) {
			return nil, errors.New("apf: timeout waiting for channel open")
		}
		if _, err := c.readOnce(time.Until(deadline)); err != nil {
			return nil, err
		}
	}
	maxChunk := int(c.m.MaxMsgLength) - 9
	if maxChunk <= 0 || maxChunk > 4096 {
		maxChunk = 4096
	}
	for off := 0; off < len(req); {
		for c.txWindow == 0 {
			if c.closed {
				return nil, errors.New("apf: channel closed while sending")
			}
			if time.Now().After(deadline) {
				return nil, errors.New("apf: timeout waiting for send window")
			}
			if _, err := c.readOnce(time.Until(deadline)); err != nil {
				return nil, err
			}
		}
		n := min(len(req)-off, maxChunk, int(c.txWindow))
		if err := c.send(msg(msgChannelData, c.amtChan, uint32(n), req[off:off+n])); err != nil {
			return nil, err
		}
		c.txWindow -= uint32(n)
		off += n
	}
	for !c.closed && !(complete != nil && complete(c.data.Bytes())) {
		if time.Now().After(deadline) {
			return c.data.Bytes(), errors.New("apf: timeout waiting for response")
		}
		if _, err := c.readOnce(time.Until(deadline)); err != nil {
			return c.data.Bytes(), err
		}
	}
	return c.data.Bytes(), nil
}
