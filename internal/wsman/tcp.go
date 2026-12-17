package wsman

import (
	"errors"
	"io"
	"net"
	"time"
)

// Dialer opens a connection to AMT (plain TCP or TLS).
type Dialer func() (net.Conn, error)

// TCPTransport speaks HTTP to AMT over the network (e.g. host:16992 or a
// TLS dialer for host:16993). Each exchange uses a fresh connection
// (requests send Connection: close).
func TCPTransport(dial Dialer, timeout time.Duration) Transport {
	return func(req []byte, complete func([]byte) bool) ([]byte, error) {
		conn, err := dial()
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		var out []byte
		buf := make([]byte, 16384)
		for {
			n, err := conn.Read(buf)
			out = append(out, buf[:n]...)
			if complete(out) {
				return out, nil
			}
			if err != nil {
				if len(out) > 0 && (errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF)) {
					return out, nil
				}
				return out, err
			}
		}
	}
}
