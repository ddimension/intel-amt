package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"amtctl/internal/ider"
	"amtctl/internal/redir"
)

var iderStartModes = map[string]int{"graceful": ider.StartGraceful, "now": ider.StartNow, "reboot": ider.StartOnReboot}

func cmdIDER(o opts, args []string) error {
	usage := usageError("ider status | ider mount <image.iso> [graceful|now|reboot] | ider enable|disable [-n] | ider listener on|off [-n]")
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
		if len(args) < 2 || len(args) > 3 {
			return usage
		}
		mode := "graceful"
		if len(args) == 3 {
			mode = args[2]
		}
		start, ok := iderStartModes[mode]
		if !ok {
			return usage
		}
		return iderMount(o, args[1], mode, start)
	}
	return usage
}

func iderMount(o opts, path, mode string, start int) error {
	if o.host == "" {
		return errors.New("ider mount needs -H <amt-ip>: AMT offers IDE-R only over the network")
	}
	f, size, err := ider.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	c, err := wsmanClient(o) // only for user and password
	if err != nil {
		return err
	}
	var dbg func(string, ...any)
	if o.verbose {
		dbg = func(f string, a ...any) { fmt.Fprintf(os.Stderr, "debug: "+f+"\n", a...) }
	}
	dial, _ := dialer(o, portRedir, portRedirTLS, 15*time.Second)
	r, w, conn, err := redir.DialIDER(dial, c.Username, c.Password, 15*time.Second, dbg)
	if err != nil {
		return fmt.Errorf("IDE-R %s: %w", o.host, err)
	}
	defer conn.Close()

	srv := ider.New(r, w, f, size)
	srv.Start, srv.Debug = start, dbg
	srv.Enabled = func() {
		fmt.Fprintf(os.Stderr, "IDE-R: %s (%.1f MiB) attached as CD/DVD on %s (start: %s). Ctrl-C to detach.\n",
			path, float64(size)/(1<<20), o.host, mode)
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
		fmt.Fprintf(os.Stderr, "IDE-R: %d commands, %.1f MiB read\n",
			srv.Stats.Commands.Load(), float64(srv.Stats.BytesRead.Load())/(1<<20))
	}
	for {
		select {
		case <-sig:
			conn.Close()
			<-done
			report()
			fmt.Fprintln(os.Stderr, "IDE-R: detached")
			return nil
		case err := <-done:
			report()
			if errors.Is(err, io.EOF) {
				fmt.Fprintln(os.Stderr, "IDE-R: session closed by AMT")
				return nil
			}
			return fmt.Errorf("IDE-R: %w", err)
		case <-tick.C:
			// Report only actual data transfer; the host OS polls the drive constantly.
			if n := srv.Stats.BytesRead.Load(); n != last {
				last = n
				report()
			}
		}
	}
}
