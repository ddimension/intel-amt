// Package mei talks to firmware clients of the Intel Management Engine
// through the Linux MEI character device (/dev/meiN).
package mei

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// _IOWR('H', 0x01, struct mei_connect_client_data) with sizeof == 16.
const ioctlConnectClient = 0xC0104801

// Well-known ME client GUIDs (canonical string form).
const (
	GUIDAMTHI = "12f80028-b4b7-4b2d-aca8-46e0ff65814c" // AMT Host Interface (PTHI)
	GUIDLME   = "6733a4db-0476-4e7b-b3af-bcfc29bee7a7" // Local Manageability Engine (APF)
	GUIDMKHI  = "8e6a6715-9abc-4043-88ef-9e39c6f63e0f" // ME Kernel Host Interface
)

// ErrTimeout is returned by Read when no message arrived in time.
var ErrTimeout = errors.New("mei read: timeout")

// DefaultDevice is the MEI device used when none is given.
const DefaultDevice = "/dev/mei0"

// Client is a connection to one ME firmware client.
//
// Plain blocking file descriptors plus poll(2) are used on purpose: the Go
// netpoller (edge-triggered epoll) misses MEI read readiness.
type Client struct {
	fd           int
	MaxMsgLength uint32
	Protocol     uint8
	Timeout      time.Duration
}

// ParseGUID converts a canonical GUID string into the little-endian
// (uuid_le) byte layout the kernel expects.
func ParseGUID(s string) ([16]byte, error) {
	var out [16]byte
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("invalid GUID %q", s)
	}
	copy(out[:], raw)
	// First three fields are stored little-endian.
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	return out, nil
}

// Open opens dev and connects to the firmware client identified by guid.
func Open(dev, guid string) (*Client, error) {
	id, err := ParseGUID(guid)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(dev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		if err == unix.EACCES || err == unix.EPERM {
			return nil, fmt.Errorf("open %s: %w (root required)", dev, err)
		}
		return nil, fmt.Errorf("open %s: %w", dev, err)
	}
	// The ME allows one connection per client (e.g. AMTHI): retry while busy.
	var data [16]byte
	var errno unix.Errno
	for deadline := time.Now().Add(3 * time.Second); ; {
		data = id
		_, _, errno = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ioctlConnectClient, uintptr(unsafe.Pointer(&data[0])))
		if errno != unix.EBUSY || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if errno == unix.EBUSY {
		unix.Close(fd)
		return nil, fmt.Errorf("connect ME client %s: %w (another program holds this ME client)", guid, errno)
	}
	if errno != 0 {
		unix.Close(fd)
		if errno == unix.ENOTTY || errno == unix.ENODEV {
			return nil, fmt.Errorf("connect ME client %s: %w (client not present, no AMT on this platform?)", guid, errno)
		}
		if errno == unix.EFAULT {
			return nil, fmt.Errorf("connect ME client %s: %w (the ME did not answer the connect request; 'amtctl mei reset' resets the host-ME interface)", guid, errno)
		}
		return nil, fmt.Errorf("connect ME client %s: %w", guid, errno)
	}
	return &Client{
		fd:           fd,
		MaxMsgLength: binary.LittleEndian.Uint32(data[0:4]),
		Protocol:     data[4],
		Timeout:      5 * time.Second,
	}, nil
}

// Close releases the connection.
func (c *Client) Close() error { return unix.Close(c.fd) }

// Write sends one message.
func (c *Client) Write(msg []byte) error {
	if c.MaxMsgLength != 0 && uint32(len(msg)) > c.MaxMsgLength {
		return fmt.Errorf("message too long: %d > %d", len(msg), c.MaxMsgLength)
	}
	n, err := retry(func() (int, error) { return unix.Write(c.fd, msg) })
	if err != nil {
		return fmt.Errorf("mei write: %w", err)
	}
	if n != len(msg) {
		return fmt.Errorf("mei short write: %d of %d bytes", n, len(msg))
	}
	return nil
}

// Read receives one message, waiting at most c.Timeout.
func (c *Client) Read() ([]byte, error) {
	size := c.MaxMsgLength
	if size == 0 {
		size = 4096
	}
	deadline := time.Now().Add(c.Timeout)
	for {
		ms := int(time.Until(deadline) / time.Millisecond)
		if ms <= 0 {
			return nil, ErrTimeout
		}
		pfd := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("mei poll: %w", err)
		}
		if n == 0 {
			continue
		}
		if pfd[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 && pfd[0].Revents&unix.POLLIN == 0 {
			return nil, fmt.Errorf("mei poll: revents 0x%x", pfd[0].Revents)
		}
		break
	}
	buf := make([]byte, size)
	n, err := retry(func() (int, error) { return unix.Read(c.fd, buf) })
	if err != nil {
		return nil, fmt.Errorf("mei read: %w", err)
	}
	return buf[:n], nil
}

func retry(f func() (int, error)) (int, error) {
	for {
		n, err := f()
		if err != unix.EINTR {
			return n, err
		}
	}
}

// Call sends a request and returns the response.
func (c *Client) Call(req []byte) ([]byte, error) {
	if err := c.Write(req); err != nil {
		return nil, err
	}
	return c.Read()
}
