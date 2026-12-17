package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"amtctl/internal/amthi"
	"amtctl/internal/apf"
	"amtctl/internal/wsman"
)

func debugf(o opts) func(string, ...any) {
	if !o.verbose {
		return nil
	}
	return func(f string, a ...any) { fmt.Fprintf(os.Stderr, "debug: "+f+"\n", a...) }
}

// lmeTransport carries one HTTP exchange per fresh APF session over LME.
func lmeTransport(o opts) wsman.Transport {
	return func(req []byte, complete func([]byte) bool) ([]byte, error) {
		var out []byte
		err := wsman.Retry(3, func() error {
			c, err := apf.Dial(o.device, debugf(o))
			if err != nil {
				return err
			}
			defer c.Close()
			out, err = c.RoundTrip(16992, req, complete, 30*time.Second)
			if err != nil && len(out) > 0 && complete(out) {
				err = nil
			}
			return err
		})
		return out, err
	}
}

// readPassword prompts on the controlling terminal without echo.
func readPassword(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no terminal for password prompt; set AMT_PASSWORD")
	}
	defer tty.Close()
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", err
	}
	noecho := *old
	noecho.Lflag &^= unix.ECHO
	noecho.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noecho); err != nil {
		return "", err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	fmt.Fprint(tty, prompt)
	line, err := bufio.NewReader(tty).ReadString('\n')
	fmt.Fprintln(tty)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// wsmanClient builds an authenticated client according to the global options.
func wsmanClient(o opts) (*wsman.Client, error) {
	c := &wsman.Client{T: lmeTransport(o), Host: "127.0.0.1:16992", Username: o.user, Debug: debugf(o)}
	if o.host != "" {
		dial, addr := dialer(o, portWSMAN, portWSMANTLS, 30*time.Second)
		c.T, c.Host = wsman.TCPTransport(dial, 30*time.Second), addr
		if o.localAccount {
			return nil, errors.New("-L works only locally, not with -H")
		}
	}
	if o.localAccount {
		err := withAMTHI(o, func(a *amthi.Client) error {
			u, p, err := a.LocalSystemAccount()
			c.Username, c.Password = u, p
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("local system account: %w", err)
		}
		return c, nil
	}
	if p, ok := os.LookupEnv("AMT_PASSWORD"); ok {
		c.Password = p
		return c, nil
	}
	if promptedPassword != "" {
		c.Password = promptedPassword
		return c, nil
	}
	p, err := readPassword(fmt.Sprintf("AMT password for %s: ", c.Username))
	if err != nil {
		return nil, err
	}
	c.Password, promptedPassword = p, p
	return c, nil
}

// promptedPassword keeps an interactively entered password for further
// sessions of the same call (kvm proxy with sol/IDE-R).
var promptedPassword string

func parseSelectors(args []string) (wsman.Selectors, error) {
	sel := wsman.Selectors{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			return nil, usageError("selector must be Key=Value: " + a)
		}
		sel[k] = v
	}
	return sel, nil
}

func printInstances(x []byte) {
	classes, insts := wsman.Instances(x)
	for i, inst := range insts {
		if i > 0 {
			fmt.Println()
		}
		t := table()
		row(t, "Class", classes[i])
		for _, f := range inst {
			row(t, f.Name, f.Value)
		}
		t.Flush()
	}
}

func cmdWsman(o opts, args []string) error {
	if len(args) == 0 {
		return usageError("wsman: get|enum <Class> [Key=Value ...]")
	}
	fs := flag.NewFlagSet("wsman", flag.ContinueOnError)
	raw := fs.Bool("x", false, "print raw XML")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() < 1 {
		return usageError("wsman " + args[0] + " [-x] <Class> [Key=Value ...]")
	}
	class := fs.Arg(0)
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	switch args[0] {
	case "get":
		sel, err := parseSelectors(fs.Args()[1:])
		if err != nil {
			return err
		}
		x, err := c.Get(class, sel)
		if err != nil {
			return err
		}
		if *raw {
			fmt.Println(string(x))
		} else {
			printInstances(x)
		}
	case "enum":
		xs, err := c.Enumerate(class)
		if err != nil {
			return err
		}
		for i, x := range xs {
			if *raw {
				fmt.Println(string(x))
				continue
			}
			if i > 0 {
				fmt.Println()
			}
			printInstances(x)
		}
	default:
		return usageError("wsman: unknown subcommand " + args[0])
	}
	return nil
}
