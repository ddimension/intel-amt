package main

import (
	"amtctl/internal/wsman"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"amtctl/internal/redir"
	"amtctl/internal/vncproxy"
)

// kvmProxy serves the AMT KVM to standard VNC clients (TigerVNC, gtk-vnc,
// Remmina, ...): it speaks AMT's RFB dialect upstream and plain RFB 3.8 with
// any true-colour pixel format, Raw/ZRLE and (Extended)DesktopSize downstream.
//
//	kvm proxy [listen=ADDR] [via=redir|5900] [viewer[=NAME]]
//	kvm view [NAME] [via=redir|5900]     (= proxy on a free port + viewer)
//
// via=redir (default): KVM redirection on 16994/16995 with the AMT login.
// via=5900: AMT's VNC port with the RFB password (AMT_RFB_PASSWORD).
// Clients connect without password on loopback; on other addresses
// AMT_PROXY_PASSWORD (VNC password for clients) is required.
func kvmProxy(o opts, args []string) error {
	if o.host == "" {
		return errors.New("kvm proxy needs -H <amt-ip>: AMT offers KVM only over the network")
	}
	listen, via, viewer, listenSet := "127.0.0.1:5910", "redir", "", false
	var cd, floppy, iderStart string
	var floppyRW, sol, solBIOS, boot, power bool
	var bootAction string
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		switch {
		case ok && k == "cd" && v != "":
			cd = v
		case ok && (k == "floppy" || k == "floppy-rw") && v != "":
			floppy, floppyRW = v, k == "floppy-rw"
		case ok && k == "ider" && iderStartModes[v] != 0:
			iderStart = v
		case !ok && k == "power":
			power = true
		case !ok && k == "boot":
			boot = true
		case ok && k == "boot" && (v == "cycle" || v == "reset" || v == "on" || v == "wait"):
			boot, bootAction = true, v
		case !ok && k == "sol", ok && k == "sol" && v == "nobios":
			sol, solBIOS = true, !ok
		case ok && k == "listen":
			listen, listenSet = v, true
		case ok && k == "via" && (v == "redir" || v == "5900"):
			via = v
		case k == "viewer":
			viewer = "auto"
			if ok {
				viewer = v
			}
		default:
			return usageError("kvm proxy [listen=ADDR:PORT] [via=redir|5900] [viewer[=auto|gvncviewer|remmina|vncviewer]] [cd=ISO] [floppy=|floppy-rw=IMG] [ider=graceful|now|reboot] [boot[=wait|cycle|reset|on]] [sol[=nobios]] [power]")
		}
	}
	var vw *viewerCmd
	if viewer != "" {
		var err error
		if vw, err = findViewer(viewer); err != nil {
			return err
		}
		if !listenSet {
			if listen, err = freeVNCPort(); err != nil {
				return err
			}
		}
	}
	clientPW := os.Getenv("AMT_PROXY_PASSWORD")
	if hostPart, _, err := net.SplitHostPort(listen); err != nil {
		return fmt.Errorf("listen=%s: %w", listen, err)
	} else if ip := net.ParseIP(hostPart); (ip == nil || !ip.IsLoopback()) && clientPW == "" {
		return fmt.Errorf("listen=%s is not loopback: set AMT_PROXY_PASSWORD (VNC password for clients)", listen)
	}
	if len(clientPW) > 8 {
		fmt.Fprintln(os.Stderr, "note: VNC passwords are limited to 8 characters, AMT_PROXY_PASSWORD is truncated")
	}

	logf := func(f string, a ...any) {
		fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	var dbg func(string, ...any)
	if o.verbose {
		dbg = func(f string, a ...any) { logf("debug: "+f, a...) }
	}
	cfg := vncproxy.Config{ClientPassword: clientPW, Log: logf, Debug: dbg}
	switch via {
	case "redir":
		c, err := wsmanClient(o) // only for user and password
		if err != nil {
			return err
		}
		user, pass := c.Username, c.Password
		dial, _ := dialer(o, portRedir, portRedirTLS, redirDialTimeout(o))
		cfg.UpstreamNone = true
		cfg.Dial = func() (io.Reader, io.Writer, io.Closer, error) {
			return redir.DialKVM(dial, user, pass, 15*time.Second, dbg)
		}
	case "5900":
		p, ok := os.LookupEnv("AMT_RFB_PASSWORD")
		if !ok {
			var err error
			if p, err = readPassword("KVM/VNC (RFB) password: "); err != nil {
				return err
			}
		}
		addr := net.JoinHostPort(o.host, "5900")
		cfg.UpstreamPassword = p
		cfg.Dial = func() (io.Reader, io.Writer, io.Closer, error) {
			c, err := net.DialTimeout("tcp", addr, 15*time.Second)
			if err != nil {
				return nil, nil, nil, err
			}
			return c, c, c, nil
		}
	}
	if power {
		// XVP power buttons in the viewer: hard AMT power actions.
		cfg.Power = func(op string) error {
			c, err := wsmanClient(o)
			if err != nil {
				return err
			}
			// XVP has no "power on": Reboot/Reset on a host that is off
			// switch it on instead.
			if op != "shutdown" {
				if st, err := powerState(c); err == nil && st != "2" {
					logf("host is off (power state %s): powering on", st)
					return requestPower(c, 2)
				}
			}
			return requestPower(c, map[string]int{"shutdown": 8, "reboot": 5, "reset": 10}[op])
		}
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	logf("VNC proxy for AMT KVM %s (via %s) listening on %s", o.host, via, l.Addr())
	// KVM wants the BIOS on screen: switch BIOS output on SOL off for the
	// session (unless a SOL console runs alongside) and restore it after.
	if !sol && via == "redir" {
		if c, err := wsmanClient(o); err == nil {
			if changed, err := setBIOSOnSOL(c, false); err != nil {
				logf("BIOS output on SOL not switched off: %v", err)
			} else if changed {
				logf("BIOS output on SOL switched off for the KVM session")
				defer func() {
					if _, err := setBIOSOnSOL(c, true); err != nil {
						logf("could not switch BIOS output on SOL back on: %v", err)
					} else {
						logf("BIOS output on SOL switched back on")
					}
				}()
			}
		}
	}
	p := vncproxy.New(cfg)
	if vw == nil && cd == "" && floppy == "" && !sol {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sig)
		go p.Serve(l)
		<-sig
		l.Close()
		return nil
	}
	go p.Serve(l)
	defer l.Close()

	// Side sessions in the same call: IDE-R in the background, SOL on the
	// terminal. stop ends them; quit reports that the session in the
	// foreground (SOL or viewer) is over.
	stop, quit := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	defer func() { close(stop); wg.Wait() }()
	var onAttached func(first bool)
	if boot {
		if cd == "" && floppy == "" {
			return errors.New("boot needs cd= or floppy=")
		}
		// One-time boot from the IDE-R CD once AMT has attached it; a
		// still pending override is cleared when the call ends.
		args := []string{"ider"}
		if cd == "" {
			args[0] = "ider-floppy" // boot the floppy/LS-120 drive
		}
		if sol && solBIOS {
			args = append(args, "sol") // keep BIOS output on SOL
		}
		if bootAction != "" && bootAction != "wait" {
			args = append(args, bootAction)
		}
		reattached := make(chan struct{}, 1)
		onAttached = func(first bool) {
			if !first {
				select {
				case reattached <- struct{}{}:
				default:
				}
				return
			}
			if bootAction == "wait" {
				if err := waitOffThenOn(o, stop, args, reattached); err != nil {
					fmt.Fprintf(os.Stderr, "amtctl: %v\r\n", err)
				}
				return
			}
			if err := cmdBootdev(o, args); err != nil {
				fmt.Fprintf(os.Stderr, "amtctl: bootdev ider: %v\r\n", err)
			}
		}
		restore, err := bootRestorer(o)
		if err != nil {
			return err
		}
		defer restore()
	}
	if cd != "" || floppy != "" {
		if iderStart == "" {
			// Booting needs the drives across the reset: "on reboot" (as
			// MeshCommander); graceful/now sessions are closed by AMT at
			// every host reset.
			iderStart = "graceful"
			if boot {
				iderStart = "reboot"
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := iderMount(o, cd, floppy, floppyRW, iderStart, iderStartModes[iderStart], stop, sol, onAttached); err != nil {
				fmt.Fprintf(os.Stderr, "amtctl: %v\r\n", err)
			}
		}()
	}
	if sol {
		wg.Add(1) // wait for SOL to restore its settings before exiting
		go func() {
			defer wg.Done()
			if err := solActivate(o, stop, solBIOS); err != nil {
				fmt.Fprintf(os.Stderr, "amtctl: %v\r\n", err)
			}
			close(quit)
		}()
	}
	if vw != nil {
		return runViewer(o, vw, l.Addr().(*net.TCPAddr), p, logf, quit)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-sig:
	case <-quit:
	}
	return nil
}

// viewerCmd builds the command line for a VNC viewer.
type viewerCmd struct {
	name string
	path string
	args func(host string, port int) []string
}

var viewers = []viewerCmd{
	{name: "gvncviewer", args: func(h string, p int) []string { return []string{fmt.Sprintf("%s:%d", h, p-5900)} }},
	{name: "remmina", args: func(h string, p int) []string { return []string{"-c", fmt.Sprintf("vnc://%s:%d", h, p)} }},
	{name: "vncviewer", args: func(h string, p int) []string { return []string{fmt.Sprintf("%s::%d", h, p)} }}, // TigerVNC
}

func findViewer(want string) (*viewerCmd, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil, errors.New("viewer: no graphical session (DISPLAY/WAYLAND_DISPLAY not set)")
	}
	var names []string
	for _, v := range viewers {
		names = append(names, v.name)
		if want != "auto" && want != v.name && !(want == "tigervnc" && v.name == "vncviewer") {
			continue
		}
		if p, err := exec.LookPath(v.name); err == nil {
			v.path = p
			return &v, nil
		}
		if want != "auto" {
			return nil, fmt.Errorf("viewer %s not found in PATH", v.name)
		}
	}
	if want == "auto" {
		return nil, fmt.Errorf("no VNC viewer found (tried %s)", strings.Join(names, ", "))
	}
	return nil, fmt.Errorf("unknown viewer %q (auto, %s)", want, strings.Join(names, ", "))
}

// freeVNCPort picks a free loopback port in 5910..5999 (gvncviewer takes a
// display number, i.e. a port from 5900 on).
func freeVNCPort() (string, error) {
	for port := 5910; port < 6000; port++ {
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		if l, err := net.Listen("tcp", addr); err == nil {
			l.Close()
			return addr, nil
		}
	}
	return "", errors.New("no free port in 127.0.0.1:5910-5999")
}

// runViewer starts the viewer and returns once it has exited and no VNC
// client is connected any more (Remmina may hand the connection to an
// already running instance and exit at once).
func runViewer(o opts, vw *viewerCmd, addr *net.TCPAddr, p *vncproxy.Proxy, logf func(string, ...any), quit <-chan struct{}) error {
	cmd := exec.Command(vw.path, vw.args(addr.IP.String(), addr.Port)...)
	if o.verbose {
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	}
	logf("starting %s", strings.Join(cmd.Args, " "))
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", vw.name, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	start, viewerDone := time.Now(), false
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-sig:
			if !viewerDone {
				cmd.Process.Signal(syscall.SIGTERM)
			}
			return nil
		case <-quit: // SOL ended with ~.
			if !viewerDone {
				cmd.Process.Signal(syscall.SIGTERM)
			}
			return nil
		case err := <-exited:
			viewerDone = true
			if err != nil {
				logf("%s exited: %v", vw.name, err)
			}
		case <-tick.C:
		}
		if !viewerDone {
			continue
		}
		active, total := p.Clients()
		switch {
		case active > 0:
		case total > 0:
			logf("viewer closed, stopping proxy")
			return nil
		case time.Since(start) > 60*time.Second:
			return fmt.Errorf("%s did not connect to the proxy", vw.name)
		}
	}
}

// bootRestorer records the boot override state before "boot" changes it
// and returns a function that puts it back: with no override before, any
// override left at the end (used or not) is cleared with "bootdev none".
// A previously set override is left alone.
func bootRestorer(o opts) (func(), error) {
	c, err := wsmanClient(o)
	if err != nil {
		return nil, err
	}
	src, _, err := bootOverride(c)
	if err != nil {
		return nil, err
	}
	cur, err := readBootSettings(c)
	if err != nil {
		return nil, err
	}
	if src != "" || wsman.FieldValue(cur, "UseIDER") == "true" {
		fmt.Fprintf(os.Stderr, "amtctl: a boot override was already set (%s); it will not be restored\r\n", dash(src))
		return func() {}, nil
	}
	return func() {
		src, _, err := bootOverride(c)
		cur, err2 := readBootSettings(c)
		if err != nil || err2 != nil {
			fmt.Fprintf(os.Stderr, "amtctl: boot state not restored: %v %v\r\n", err, err2)
			return
		}
		if src == "" && wsman.FieldValue(cur, "UseIDER") != "true" {
			return
		}
		if err := cmdBootdev(o, []string{"none"}); err != nil {
			fmt.Fprintf(os.Stderr, "amtctl: boot state not restored: %v\r\n", err)
			return
		}
		fmt.Fprint(os.Stderr, "boot override cleared (back to BIOS boot order)\r\n")
	}, nil
}

// waitOffThenOn waits until the host is powered off (shut down from the
// OS, e.g. "poweroff" in the SOL console) and then powers it on through AMT:
// AMT applies its boot override only to a start it initiates itself.
func waitOffThenOn(o opts, stop <-chan struct{}, bootArgs []string, reattached <-chan struct{}) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, "boot: waiting for the host to power off (shut the OS down, e.g. poweroff); AMT then powers it on\r\n")
	for {
		st, err := powerState(c)
		if err == nil && st != "2" { // 2 = on (S0)
			break
		}
		select {
		case <-stop:
			return nil
		case <-time.After(500 * time.Millisecond):
		}
	}
	// AMT drops IDE-R at power-off and may clear the boot override: wait
	// for the IDE-R reconnect, then set the override right before power-on.
	select {
	case <-reattached:
	case <-time.After(10 * time.Second):
		fmt.Fprint(os.Stderr, "boot: IDE-R not re-attached within 10 s, trying anyway\r\n")
	case <-stop:
		return nil
	}
	if err := cmdBootdev(o, bootArgs); err != nil {
		return fmt.Errorf("bootdev ider: %w", err)
	}
	fmt.Fprint(os.Stderr, "boot: host is off, powering on via AMT\r\n")
	if err := requestPower(c, 2); err != nil {
		return fmt.Errorf("power on: %w", err)
	}
	return nil
}
