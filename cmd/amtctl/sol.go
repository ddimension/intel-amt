package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"amtctl/internal/redir"
	"amtctl/internal/wsman"
)

var redirStateNames = map[string]string{
	"32768": "SOL off, IDE-R off", "32769": "SOL off, IDE-R on",
	"32770": "SOL on, IDE-R off", "32771": "SOL on, IDE-R on",
}

const solHelp = "\r\nSupported escape sequences (at the start of a line):\r\n" +
	"  ~.  terminate the SOL session\r\n" +
	"  ~?  this help\r\n" +
	"  ~~  send a single ~\r\n"

func cmdSOL(o opts, args []string) error {
	usage := usageError("sol status | sol activate | sol enable|disable [-n] | sol listener on|off [-n]")
	if len(args) == 0 {
		return usage
	}
	if args[0] == "enable" || args[0] == "disable" || args[0] == "listener" {
		return redirSwitch(o, "sol", args)
	}
	if len(args) != 1 {
		return usage
	}
	switch args[0] {
	case "status", "info":
		c, err := wsmanClient(o)
		if err != nil {
			return err
		}
		rs, err := one(c, "AMT_RedirectionService")
		if err != nil {
			return err
		}
		st := wsman.FieldValue(rs, "EnabledState")
		if o.json {
			return printJSON(map[string]any{"state": st, "name": redirStateNames[st],
				"listener": wsman.FieldValue(rs, "ListenerEnabled")})
		}
		t := table()
		row(t, "Redirection", fmt.Sprintf("%s (%s)", dash(redirStateNames[st]), st))
		row(t, "Listener (16994/16995)", dash(wsman.FieldValue(rs, "ListenerEnabled")))
		row(t, "Host serial port", "AMT SOL UART (PCI 00:16.3), on Linux usually ttyS4")
		return t.Flush()
	case "activate":
		bios := true
		for _, a := range args[1:] {
			if a != "nobios" {
				return usageError("sol activate [nobios]")
			}
			bios = false
		}
		return solActivate(o, nil, bios)
	}
	return usage
}

// solActivate runs an interactive SOL session; it also ends when stop is closed.
// With bios, BIOS/POST output on SOL is switched on for the session (no
// boot device change) and switched back afterwards.
func solActivate(o opts, stop <-chan struct{}, bios bool) error {
	if o.host == "" {
		return errors.New("sol activate needs -H <amt-ip>: AMT offers SOL only over the network (locally use the host's serial port, e.g. /dev/ttyS4)")
	}
	c, err := wsmanClient(o) // only for user and password
	if err != nil {
		return err
	}
	var dbg func(string, ...any)
	if o.verbose {
		dbg = func(f string, a ...any) { fmt.Fprintf(os.Stderr, "debug: "+f+"\r\n", a...) }
	}
	dial, _ := dialer(o, portRedir, portRedirTLS, 15*time.Second)
	s, err := redir.DialSOL(dial, c.Username, c.Password, 15*time.Second, dbg)
	if err != nil {
		return fmt.Errorf("SOL %s: %w", o.host, err)
	}
	defer s.Close()
	if bios {
		changed, err := setBIOSOnSOL(c, true)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "amtctl: BIOS output on SOL not enabled: %v\n", err)
		case changed:
			fmt.Fprint(os.Stderr, "[BIOS output on SOL enabled for the next boot; reset when the session ends]\n")
			defer func() {
				if _, err := setBIOSOnSOL(c, false); err != nil {
					fmt.Fprintf(os.Stderr, "amtctl: could not switch BIOS output on SOL back off: %v\r\n", err)
				} else {
					fmt.Fprint(os.Stderr, "[BIOS output on SOL switched back off]\r\n")
				}
			}()
		}
	}

	interactive := false
	if old, err := unix.IoctlGetTermios(0, unix.TCGETS); err == nil {
		interactive = true
		raw := *old
		raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		raw.Oflag &^= unix.OPOST
		raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		raw.Cflag &^= unix.CSIZE | unix.PARENB
		raw.Cflag |= unix.CS8
		raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
		if err := unix.IoctlSetTermios(0, unix.TCSETS, &raw); err != nil {
			return err
		}
		defer unix.IoctlSetTermios(0, unix.TCSETS, old)
		fmt.Fprint(os.Stderr, "[SOL session operational. Use ~? for help]\r\n")
	}

	var (
		mu       sync.Mutex
		lastRecv = time.Now()
	)
	remoteDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := s.Read(buf)
			if n > 0 {
				os.Stdout.Write(buf[:n])
				mu.Lock()
				lastRecv = time.Now()
				mu.Unlock()
			}
			if err != nil {
				remoteDone <- err
				return
			}
		}
	}()

	localDone := make(chan error, 1)
	go func() {
		if !interactive {
			_, err := io.Copy(s, os.Stdin)
			localDone <- err
			return
		}
		localDone <- escapeCopy(s, os.Stdin)
	}()

	select {
	case <-stop:
		fmt.Fprint(os.Stderr, "\r\n[SOL session ended]\r\n")
		return nil
	case err := <-remoteDone:
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			fmt.Fprint(os.Stderr, "\r\n[SOL session closed by AMT]\r\n")
			return nil
		}
		return fmt.Errorf("SOL: %w", err)
	case err := <-localDone:
		if interactive {
			fmt.Fprint(os.Stderr, "\r\n[terminated amtctl SOL session]\r\n")
			return err
		}
		// Input from a pipe/file ended: keep showing output until it has
		// been quiet for 2 seconds.
		if err != nil {
			return err
		}
		for {
			select {
			case err := <-remoteDone:
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			case <-time.After(250 * time.Millisecond):
				mu.Lock()
				idle := time.Since(lastRecv)
				mu.Unlock()
				if idle > 2*time.Second {
					return nil
				}
			}
		}
	}
}

// escapeCopy forwards keyboard input and handles ~. ~? ~~ at line start.
func escapeCopy(w io.Writer, r io.Reader) error {
	buf := make([]byte, 1024)
	lineStart, tilde := true, false
	for {
		n, err := r.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		var out []byte
		for _, b := range buf[:n] {
			if tilde {
				tilde = false
				switch b {
				case '.':
					if len(out) > 0 {
						w.Write(out)
					}
					return nil
				case '?':
					fmt.Fprint(os.Stderr, solHelp)
					continue
				case '~':
					out = append(out, '~')
					lineStart = false
					continue
				default:
					out = append(out, '~')
				}
			} else if lineStart && b == '~' {
				tilde = true
				continue
			}
			out = append(out, b)
			lineStart = b == '\r' || b == '\n'
		}
		if len(out) > 0 {
			if _, err := w.Write(out); err != nil {
				return err
			}
		}
	}
}
