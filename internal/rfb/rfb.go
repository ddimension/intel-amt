// Package rfb checks VNC (RFB) password authentication against AMT KVM (port 5900).
package rfb

import (
	"crypto/des"
	"fmt"
	"io"
	"net"
	"time"
)

func reverseBits(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r = r<<1 | (b>>i)&1
	}
	return r
}

// Response computes the VNC authentication response for a 16 byte challenge.
func Response(password string, challenge []byte) []byte {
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

// Check performs the RFB handshake with VNC authentication and closes the
// connection right after the security result. It returns the server version.
func Check(addr, password string, timeout time.Duration) (string, bool, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", false, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	ver := make([]byte, 12)
	if _, err := io.ReadFull(c, ver); err != nil {
		return "", false, fmt.Errorf("read version: %w", err)
	}
	if _, err := c.Write([]byte("RFB 003.008\n")); err != nil {
		return "", false, err
	}
	n := make([]byte, 1)
	if _, err := io.ReadFull(c, n); err != nil {
		return "", false, err
	}
	if n[0] == 0 {
		return string(ver[:11]), false, fmt.Errorf("server refused connection")
	}
	types := make([]byte, n[0])
	if _, err := io.ReadFull(c, types); err != nil {
		return "", false, err
	}
	hasVNC := false
	for _, t := range types {
		hasVNC = hasVNC || t == 2
	}
	if !hasVNC {
		return string(ver[:11]), false, fmt.Errorf("VNC authentication not offered (types %v)", types)
	}
	if _, err := c.Write([]byte{2}); err != nil {
		return "", false, err
	}
	ch := make([]byte, 16)
	if _, err := io.ReadFull(c, ch); err != nil {
		return "", false, err
	}
	if _, err := c.Write(Response(password, ch)); err != nil {
		return "", false, err
	}
	res := make([]byte, 4)
	if _, err := io.ReadFull(c, res); err != nil {
		return "", false, err
	}
	return string(ver[:11]), res[0]|res[1]|res[2]|res[3] == 0, nil
}
