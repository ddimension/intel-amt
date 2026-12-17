package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"amtctl/internal/ider"
	"amtctl/internal/redir"
)

var iderStartModes = map[string]int{"graceful": ider.StartGraceful, "now": ider.StartNow, "reboot": ider.StartOnReboot}

func cmdIDER(o opts, args []string) error {
	usage := usageError("ider status | ider mount [cd=]<image.iso> [floppy=|floppy-rw=<image.img>] [graceful|now|reboot] | ider enable|disable [-n] | ider listener on|off [-n]")
	if len(args) == 0 {
		return usage
	}
	if args[0] == "enable" || args[0] == "disable" || args[0] == "listener" {
		return redirSwitch(o, "ider", args)
	}
	switch args[0] {
	case "status":
		return cmdSOL(o, []string{"status"})
	case "mount":
		mode, cd, floppy, floppyRW := "graceful", "", "", false
		for _, a := range args[1:] {
			switch k, v, ok := strings.Cut(a, "="); {
			case ok && k == "cd" && cd == "":
				cd = v
			case ok && (k == "floppy" || k == "floppy-rw") && floppy == "":
				floppy, floppyRW = v, k == "floppy-rw"
			case !ok && iderStartModes[a] != 0:
				mode = a
			case !ok && cd == "":
				cd = a
			default:
				return usage
			}
		}
		if cd == "" && floppy == "" {
			return usage
		}
		return iderMount(o, cd, floppy, floppyRW, mode, iderStartModes[mode], nil, false, nil)
	}
	return usage
}

// iderMount serves the images until Ctrl-C, the end of the session or stop
// is closed. quiet suppresses the transfer progress lines.
func iderMount(o opts, cdPath, floppyPath string, floppyRW bool, mode string, start int, stop <-chan struct{}, quiet bool, onAttached func()) error {
	if o.host == "" {
		return errors.New("ider mount needs -H <amt-ip>: AMT offers IDE-R only over the network")
	}
	var cd, floppy *ider.Medium
	var what []string
	if cdPath != "" {
		f, size, err := ider.Open(cdPath)
		if err != nil {
			return err
		}
		defer f.Close()
		cd = &ider.Medium{R: f, Size: size}
		what = append(what, fmt.Sprintf("%s (%.1f MiB) as CD/DVD", cdPath, float64(size)/(1<<20)))
	}
	if floppyPath != "" {
		f, size, err := ider.OpenFloppy(floppyPath, floppyRW)
		if err != nil {
			return err
		}
		defer f.Close()
		floppy = &ider.Medium{R: f, Size: size}
		access := "read-only"
		if floppyRW {
			floppy.W, access = f, "writable"
		}
		kind := "floppy"
		if size>>9 > 2880 {
			kind = "LS-120 floppy"
		}
		what = append(what, fmt.Sprintf("%s (%.2f MiB) as %s %s", floppyPath, float64(size)/(1<<20), access, kind))
	}
	c, err := wsmanClient(o) // only for user and password
	if err != nil {
		return err
	}
	var dbg func(string, ...any)
	if o.verbose {
		dbg = func(f string, a ...any) { fmt.Fprintf(os.Stderr, "debug: "+f+"\n", a...) }
	}
	dial, _ := dialer(o, portRedir, portRedirTLS, redirDialTimeout(o))
	r, w, conn, err := redir.DialIDER(dial, c.Username, c.Password, 15*time.Second, dbg)
	if err != nil {
		return fmt.Errorf("IDE-R %s: %w", o.host, err)
	}
	defer conn.Close()

	srv := ider.New(r, w)
	srv.CD, srv.Floppy = cd, floppy
	srv.Start, srv.Debug = start, dbg
	srv.Enabled = func() {
		hint := " Ctrl-C to detach."
		if stop != nil {
			hint = ""
		}
		fmt.Fprintf(os.Stderr, "IDE-R: %s attached on %s (start: %s).%s\r\n",
			strings.Join(what, ", "), o.host, mode, hint)
		if onAttached != nil {
			go onAttached()
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	done := make(chan error, 1)
	go func() { done <- srv.Run() }()

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var last int64
	report := func() {
		fmt.Fprintf(os.Stderr, "IDE-R: %d commands, %.1f MiB read, %.2f MiB written\r\n",
			srv.Stats.Commands.Load(), float64(srv.Stats.BytesRead.Load())/(1<<20), float64(srv.Stats.BytesWritten.Load())/(1<<20))
	}
	for {
		select {
		case <-sig:
		case <-stop:
		case err := <-done:
			report()
			if errors.Is(err, io.EOF) {
				fmt.Fprint(os.Stderr, "IDE-R: session closed by AMT\r\n")
				return nil
			}
			return fmt.Errorf("IDE-R: %w", err)
		case <-tick.C:
			// Report only actual data transfer; the host OS polls the drive constantly.
			if n := srv.Stats.BytesRead.Load() + srv.Stats.BytesWritten.Load(); n != last && !quiet {
				last = n
				report()
			}
			continue
		}
		conn.Close()
		<-done
		report()
		fmt.Fprint(os.Stderr, "IDE-R: detached\r\n")
		return nil
	}
}
