package wsman

import (
	"errors"
	"net"
	"time"
)

// TCPTransport speaks HTTP to AMT over the network (e.g. host:16992).
// Each exchange uses a fresh connection (requests send Connection: close).
func TCPTransport(addr string, timeout time.Duration) Transport {
	return func(req []byte, complete func([]byte) bool) ([]byte, error) {
		conn, err := net.DialTimeout("tcp", addr, timeout)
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
				if len(out) > 0 && errors.Is(err, net.ErrClosed) {
					return out, nil
				}
				if len(out) > 0 && err.Error() == "EOF" {
					return out, nil
				}
				return out, err
			}
		}
	}
}
