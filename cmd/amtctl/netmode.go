package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// AMT network ports: plain / TLS.
const (
	portWSMAN    = "16992"
	portWSMANTLS = "16993"
	portRedir    = "16994"
	portRedirTLS = "16995"
)

// resolveTLS decides between plain and TLS for -H: -T forces TLS, otherwise
// plain 16992 is used if it answers, else TLS 16993.
func resolveTLS(o *opts) error {
	if o.host == "" || o.tls {
		return nil
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(o.host, portWSMAN), 2*time.Second); err == nil {
		c.Close()
		return nil
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(o.host, portWSMANTLS), 3*time.Second)
	if err != nil {
		return fmt.Errorf("AMT %s: neither port %s nor %s (TLS) reachable", o.host, portWSMAN, portWSMANTLS)
	}
	c.Close()
	o.tls = true
	if o.verbose {
		fmt.Fprintf(os.Stderr, "debug: port %s unreachable, using TLS on %s\n", portWSMAN, portWSMANTLS)
	}
	return nil
}

// tlsConfig accepts AMT's (usually self-signed) certificate. If AMT_TLS_SHA256
// is set, the leaf certificate's SHA-256 fingerprint must match it.
func tlsConfig(o opts) *tls.Config {
	pin := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(os.Getenv("AMT_TLS_SHA256")))
	return &tls.Config{
		InsecureSkipVerify: true, // AMT certificates are self-signed; optional pinning below
		MinVersion:         tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("AMT sent no TLS certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			fp := hex.EncodeToString(sum[:])
			if o.verbose {
				fmt.Fprintf(os.Stderr, "debug: AMT TLS certificate %q sha256 %s\n", cs.PeerCertificates[0].Subject.CommonName, fp)
			}
			if pin != "" && pin != fp {
				return fmt.Errorf("AMT TLS certificate fingerprint %s does not match AMT_TLS_SHA256", fp)
			}
			return nil
		},
	}
}

// dialer returns a connect function for plain or TLS ports.
func dialer(o opts, plainPort, tlsPort string, timeout time.Duration) (func() (net.Conn, error), string) {
	d := &net.Dialer{Timeout: timeout, Control: tcpUserTimeout}
	if o.tls {
		addr := net.JoinHostPort(o.host, tlsPort)
		cfg := tlsConfig(o)
		return func() (net.Conn, error) { return tls.DialWithDialer(d, "tcp", addr, cfg) }, addr
	}
	addr := net.JoinHostPort(o.host, plainPort)
	return func() (net.Conn, error) { return d.Dial("tcp", addr) }, addr
}

// deadLinkAfter: a connection whose sent data stays unacknowledged this
// long counts as broken (TCP_USER_TIMEOUT). AMT does not answer the
// redirection heartbeats, so this is how a vanished link (host reboot with
// shared NIC, cable) is noticed within seconds instead of minutes.
const deadLinkAfter = 3 * time.Second

func tcpUserTimeout(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(deadLinkAfter/time.Millisecond))
	})
	if err != nil {
		return err
	}
	return serr
}

// redirDialTimeout bounds connect (and TLS handshake) for redirection
// sessions. Short, because reconnects after a host reset retry right away:
// while the AMT IP is briefly unreachable a long timeout would only delay
// the first attempt that can succeed.
func redirDialTimeout(o opts) time.Duration {
	if o.tls {
		return 3 * time.Second
	}
	return 1500 * time.Millisecond
}
