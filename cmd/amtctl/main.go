// amtctl is a local Intel AMT client in the spirit of ipmitool.
//
// It talks to the Management Engine through /dev/mei0 (AMTHI) and therefore
// needs neither LMS nor AMT credentials for status queries.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"amtctl/internal/amthi"
	"amtctl/internal/fwsts"
	"amtctl/internal/hostnet"
	"amtctl/internal/mei"
)

var version = "dev"

type opts struct {
	device       string
	json         bool
	verbose      bool
	user         string
	localAccount bool
	host         string
	tls          bool
}

const usage = `usage: amtctl [options] <command> [args]

options:
  -d <dev>    MEI device (default /dev/mei0)
  -j          JSON output
  -v          debug output (APF/WS-MAN)
  -U <user>   AMT user for WS-MAN (default admin); password from
              AMT_PASSWORD or an interactive prompt
  -L          use the ME local OS account ($$OsAdmin) instead of -U
              (local only, read-only rights)
  -H <host>   talk to AMT over the network (WS-MAN, port 16992) like
              ipmitool -H; IPv4/IPv6 address or name; needs -U.
              Local-only commands: fw status, mac list, cira status,
              cert list
  -T          use TLS (WS-MAN 16993, SOL/IDE-R 16995); automatic if
              16992 is unreachable. AMT_TLS_SHA256=<fingerprint> pins
              the certificate (-v shows it)

commands:
  info              AMT overview (versions, state, network)
  mc info           firmware code versions
  fw status         ME firmware status registers (sysfs, no ME access)
  lan print [wired|wireless|all]
                    AMT network interface settings (+ configuration via
                    WS-MAN with the local OS account, no password needed)
  lan set dhcp [-n]
  lan set static [-n] [ip=A.B.C.D] [netmask=M] [gw=G] [dns1=D] [dns2=D]
                    configure the wired AMT port (needs -U admin); omitted
                    values keep their current setting; -n = dry run
  lan set ipv6 off|auto|static [-n] [ip=ADDR] [gw=ADDR] [dns1=ADDR] [dns2=ADDR]
               [iid=random|intel|<16 hex>]
                    IPv6 on the wired port: auto = link-local/SLAAC/DHCPv6,
                    static = additionally a manual address/router/DNS
  mac list          AMT MAC addresses and the host NIC behind them
  cira status       remote access (CIRA/MPS) connection state
  cert list         trusted root certificate hashes
  power status|on|off|cycle|reset|nmi [-f]
                    power control (local "off" needs -f)
  bootdev [status]  show next boot device and boot options
  bootdev pxe|disk|cdrom|ider|ider-floppy|bios|none [sol] [cycle|reset|on]
                    one-time boot override for the NEXT boot only; afterwards
                    the BIOS boot order applies again. ider = boot from the
                    CD (ider-floppy: floppy/LS-120) of a running "ider mount"
                    or "kvm view cd=/floppy=", bios = enter
                    BIOS setup, none = clear. sol: BIOS output on SOL for
                    that boot. cycle|reset|on: power action right away (hard,
                    no OS shutdown); without it, reboot the host yourself
  bootdev https <https-url> [timeout=SEC] [cycle|reset|on] [-n]
                    One Click Recovery: UEFI HTTPS boot from a URL (AMT 16+,
                    needs ForceUEFIHTTPSBoot); user:pass@ in the URL is sent
                    as HTTP basic auth
  sol status        SOL/IDE-R redirection state
  sol activate [nobios]
                    serial console via AMT (-H only). Switches "BIOS output
                    on SOL" on for the session and back off at the end
                    (nobios: leave it). Survives host reboots; a dropped
                    connection is re-established at once (every 200 ms).
                    End with ~. at line start, ~? for help.
                    Host side: getty and console=ttyS4
  ider status       same as sol status (shared redirection service)
  ider mount [cd=]<image.iso> [floppy=|floppy-rw=<image.img>] [graceful|now|reboot]
                    serve a local ISO as CD/DVD and/or a disk image (512 byte
                    sectors, read-only; floppy-rw= writes into the image;
                    > 1.44 MB as LS-120) to the host until Ctrl-C (-H only).
                    When AMT attaches the drives: graceful (default) = at
                    once if the host does not use the IDE-R device,
                    now = at once, reboot = at the next reboot (needed to
                    boot from it: AMT closes graceful/now sessions at every
                    host reset). Boot with "bootdev ider". AMT 11+ presents
                    the drives as USB device (USB-R)
  sol|ider enable|disable [-n]
                    switch SOL or IDE-R/USB-R in the redirection service
  sol|ider listener on|off [-n]
                    open/close the redirection ports 16994/16995 (SOL,
                    IDE-R and KVM proxy via=redir need it)
  kvm status|check|enable|disable
                    check: test the VNC (RFB) password on port 5900 (-H)
  mei status        host-ME interface: state, users, AMTHI/LME connect test
  mei reset [-n] [-f]
                    repair a host-ME interface whose clients do not answer
                    ("bad address"): rebind the mei_me driver (local, root)
  hostname [status]   AMT host name/domain, FQDN mode, host OS FQDN (as LMS
                    reports it), DHCP/DDNS name settings
  hostname sync [FQDN] [-n]
                    report the host FQDN to AMT like LMS (local, AMTHI)
  hostname set [name=] [domain=] [shared=on|off] [osfqdn=]
               [dhcp-hostname=on|off] [ddns=on|off] [-n]
  kvm view [gvncviewer|remmina|vncviewer] [via=redir|5900] [cd=ISO]
           [floppy=|floppy-rw=IMG] [ider=graceful|now|reboot]
           [boot[=wait|cycle|reset|on]] [sol[=nobios]] [power]
                    start the proxy on a free port and open a viewer
                    (default: first found of gvncviewer, remmina,
                    vncviewer); ends when the viewer is closed (-H).
                    cd=/floppy=: IDE-R in the same call (see ider mount);
                    sol: SOL console in this terminal (see sol activate),
                    ~. ends everything. boot: once the drives are attached, set
                    "bootdev ider" (ider-floppy without cd=; next boot only); =wait: then wait until
                    the host is shut down (e.g. poweroff in the SOL console)
                    and power it on via AMT (AMT applies the override only to
                    starts it initiates); =cycle|reset|on: that power action
                    right away (hard). An unused override
                    is cleared at the end. power: offer XVP power control to
                    the viewer (gvncviewer "Power" menu, noVNC): Shutdown =
                    hard power off, Reboot = power cycle, Reset = hard reset
                    (no OS shutdown); XVP has no power-on: Reboot/Reset on
                    a host that is off powers it on. Without sol, "BIOS output on SOL"
                    is switched off for the session (BIOS on screen) and
                    restored afterwards. AMT reconnects are immediate
  kvm proxy [listen=ADDR:PORT] [via=redir|5900] [viewer[=NAME]] [cd=…] [floppy=…] [sol]
                    VNC proxy for standard clients (TigerVNC, gtk-vnc,
                    Remmina): translates AMT's RFB dialect, follows
                    resolution changes. Default listen 127.0.0.1:5910,
                    via redir (AMT login, 16994/16995); via 5900 uses
                    AMT_RFB_PASSWORD. Non-loopback listen needs
                    AMT_PROXY_PASSWORD (-H). Other options as kvm view
  kvm set [port5900=on|off] [optin=on|off] [timeout=MIN] [screen=N] [rfbpass]
                    KVM redirection; rfbpass prompts (or AMT_RFB_PASSWORD),
                    8 chars with upper, lower, digit and special character
  sel list [-n N]   AMT event log (newest first; -n = last N entries)
  sel info          event log size and overwrite policy
  fru [print]       hardware inventory (platform, baseboard, BIOS, CPU,
                    memory modules, drives; gathered by the BIOS at boot)
  alarm list        AMT alarm clock (wake-up timers)
  alarm add <name> <YYYY-MM-DDTHH:MM[:SS]> [interval=<n>d|h|m] [keep] [-n]
                    wake the host at a local time (AMT 8+); keep = do not
                    delete a one-shot alarm after it fired
  alarm del <name> [-n]
  time [status]     AMT clock vs. local clock (drift)
  time sync [-n]    set the AMT clock from the local clock
  user list         AMT user accounts (digest ACL): handle, access, realms
  user add <name> <realms|admin|kvm|viewer> [access=local|network|any] [-n]
                    realms = comma list of numbers/names; password from
                    AMT_NEW_PASSWORD or prompt (8-32 chars, upper, lower,
                    digit, special)
  user del <name> [-n]
  user passwd <name> [-n]
  wsman get [-x] <Class> [Key=Value ...]
  wsman enum [-x] <Class>
                    raw WS-MAN (locally via LME or with -H); -x raw XML
  version           amtctl version
`

func main() {
	var o opts
	fs := flag.NewFlagSet("amtctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.device, "d", mei.DefaultDevice, "")
	fs.BoolVar(&o.json, "j", false, "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.StringVar(&o.user, "U", "admin", "")
	fs.BoolVar(&o.localAccount, "L", false, "")
	fs.StringVar(&o.host, "H", "", "")
	fs.BoolVar(&o.tls, "T", false, "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	// Accept IPv6 literals with or without brackets ([2001:db8::5] or 2001:db8::5).
	o.host = strings.TrimSuffix(strings.TrimPrefix(o.host, "["), "]")
	if err := resolveTLS(&o); err != nil {
		fmt.Fprintf(os.Stderr, "amtctl: %v\n", err)
		os.Exit(1)
	}
	if err := run(o, fs.Args()); err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(os.Stderr, "amtctl: %v\n\n%s", err, usage)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "amtctl: %v\n", err)
		os.Exit(1)
	}
}

type usageError string

func (u usageError) Error() string { return string(u) }

func run(o opts, args []string) error {
	if len(args) == 0 {
		return usageError("no command given")
	}
	cmd := strings.Join(args, " ")
	if o.host != "" {
		switch {
		case cmd == "info" || cmd == "status":
			return cmdRemoteInfo(o)
		case cmd == "mc info":
			return cmdRemoteMCInfo(o)
		case args[0] == "lan" && len(args) >= 2 && args[1] == "print":
			which := "all"
			if len(args) > 2 {
				which = args[2]
			}
			return cmdRemoteLanPrint(o, which)
		case cmd == "fw status" || args[0] == "mac" || args[0] == "cira" || args[0] == "cert":
			return errLocalOnly(cmd)
		}
	}
	switch {
	case cmd == "version":
		fmt.Println("amtctl", version)
		return nil
	case cmd == "help" || cmd == "-h":
		fmt.Print(usage)
		return nil
	case cmd == "info" || cmd == "status":
		return cmdInfo(o)
	case cmd == "mc info":
		return withAMTHI(o, func(c *amthi.Client) error {
			cv, err := c.CodeVersions()
			if err != nil {
				return err
			}
			if o.json {
				return printJSON(cv)
			}
			t := table()
			row(t, "BIOS Version", cv.BIOS)
			for _, v := range cv.Versions {
				row(t, v.Description, v.Version)
			}
			return t.Flush()
		})
	case cmd == "fw status":
		fi, err := fwsts.Read(o.device)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(fi)
		}
		t := table()
		printFW(t, fi, true)
		return t.Flush()
	case args[0] == "lan" && len(args) >= 2 && args[1] == "set":
		return cmdLanSet(o, args[2:])
	case args[0] == "lan" && len(args) >= 2 && args[1] == "print":
		which := "all"
		if len(args) > 2 {
			which = args[2]
		}
		var ifs []bool
		switch which {
		case "wired", "0":
			ifs = []bool{false}
		case "wireless", "1":
			ifs = []bool{true}
		case "all":
			ifs = []bool{false, true}
		default:
			return usageError("lan print: expected wired, wireless or all")
		}
		// WS-MAN first: fetching the local account needs AMTHI itself.
		ports, v6, perr, v6err := readLocalConfig(o)
		return withAMTHI(o, func(c *amthi.Client) error {
			var res []any
			t := table()
			for i, w := range ifs {
				s, err := c.LANSettings(w)
				cfg := portFor(ports, w)
				if o.json {
					e := map[string]any{"amthi": lanJSON(s, err), "config": fieldsMap(cfg)}
					if !w {
						e["ipv6"] = ipv6JSON(v6, v6err)
					}
					res = append(res, e)
					continue
				}
				if i > 0 {
					fmt.Fprintln(t)
				}
				printLAN(t, s, err)
				printPortConfig(t, cfg, perr)
				if !w {
					printIPv6(t, v6, v6err)
				}
			}
			if o.json {
				return printJSON(res)
			}
			return t.Flush()
		})
	case cmd == "mac list" || cmd == "mac":
		return withAMTHI(o, func(c *amthi.Client) error {
			var res []any
			t := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(t, "INTERFACE\tAMT MAC\tENABLED\tLINK\tHOST")
			for _, w := range []bool{false, true} {
				s, err := c.LANSettings(w)
				if o.json {
					res = append(res, lanJSON(s, err))
					continue
				}
				if err != nil {
					fmt.Fprintf(t, "%s\t-\t-\t-\tn/a (%v)\n", s.Interface, err)
					continue
				}
				fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", s.Interface, s.MAC, yesno(s.Enabled), updown(s.LinkUp), hostnet.Lookup(s.MAC).Summary())
			}
			if o.json {
				return printJSON(res)
			}
			return t.Flush()
		})
	case args[0] == "power":
		return cmdPower(o, args[1:])
	case args[0] == "bootdev":
		return cmdBootdev(o, args[1:])
	case args[0] == "ider":
		return cmdIDER(o, args[1:])
	case args[0] == "sol":
		return cmdSOL(o, args[1:])
	case args[0] == "kvm":
		return cmdKVM(o, args[1:])
	case args[0] == "fru":
		return cmdFRU(o, args[1:])
	case args[0] == "alarm":
		return cmdAlarm(o, args[1:])
	case args[0] == "time":
		return cmdTime(o, args[1:])
	case args[0] == "user":
		return cmdUser(o, args[1:])
	case args[0] == "sel":
		return cmdSEL(o, args[1:])
	case args[0] == "hostname":
		return cmdHostname(o, args[1:])
	case args[0] == "mei":
		return cmdMEI(o, args[1:])
	case args[0] == "wsman":
		return cmdWsman(o, args[1:])
	case cmd == "cira status":
		return withAMTHI(o, func(c *amthi.Client) error {
			s, err := c.RemoteAccessStatus()
			if err != nil {
				return err
			}
			if o.json {
				return printJSON(s)
			}
			t := table()
			row(t, "Network", s.Network)
			row(t, "Connection", s.Status)
			row(t, "Trigger", s.Trigger)
			row(t, "MPS Hostname", dash(s.MPSHostname))
			return t.Flush()
		})
	case cmd == "cert list":
		return withAMTHI(o, func(c *amthi.Client) error {
			hs, err := c.CertHashes()
			if err != nil {
				return err
			}
			if o.json {
				return printJSON(hs)
			}
			t := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(t, "NAME\tALG\tDEFAULT\tACTIVE\tHASH")
			for _, h := range hs {
				fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", h.Name, h.Algorithm, yesno(h.Default), yesno(h.Active), h.Hash)
			}
			return t.Flush()
		})
	}
	return usageError(fmt.Sprintf("unknown command %q", cmd))
}

func withAMTHI(o opts, fn func(*amthi.Client) error) error {
	m, err := mei.Open(o.device, mei.GUIDAMTHI)
	if err != nil {
		return fmt.Errorf("open AMTHI on %s: %w", o.device, err)
	}
	defer m.Close()
	return fn(&amthi.Client{T: m})
}

// ---- info ----

type infoResult struct {
	FW                *fwsts.Info               `json:"firmware,omitempty"`
	AMTHI             bool                      `json:"amthi_available"`
	BIOS              string                    `json:"bios,omitempty"`
	AMTVersion        string                    `json:"amt_version,omitempty"`
	BuildNumber       string                    `json:"build_number,omitempty"`
	SKU               string                    `json:"sku,omitempty"`
	UUID              string                    `json:"uuid,omitempty"`
	ProvisioningState string                    `json:"provisioning_state,omitempty"`
	ControlMode       string                    `json:"control_mode,omitempty"`
	DNSSuffix         *string                   `json:"pki_dns_suffix,omitempty"`
	RemoteAccess      *amthi.RemoteAccessStatus `json:"remote_access,omitempty"`
	LAN               []any                     `json:"lan,omitempty"`
	IPv6              any                       `json:"ipv6,omitempty"`
	Errors            map[string]string         `json:"errors,omitempty"`
}

func cmdInfo(o opts) error {
	r := infoResult{Errors: map[string]string{}}
	if fi, err := fwsts.Read(o.device); err == nil {
		r.FW = &fi
	} else {
		r.Errors["firmware"] = err.Error()
	}

	type lanRes struct {
		s   amthi.LANSettings
		err error
	}
	var lans []lanRes
	// IPv6 only via WS-MAN (local OS account); read before AMTHI is held open.
	var v6 ipv6Info
	v6err := errors.New("not read")
	if _, err := os.Stat(o.device); err == nil {
		_, v6, _, v6err = readLocalConfig(o)
	}
	m, err := mei.Open(o.device, mei.GUIDAMTHI)
	if err != nil {
		r.Errors["amthi"] = err.Error()
	} else {
		defer m.Close()
		r.AMTHI = true
		c := &amthi.Client{T: m}
		if cv, err := c.CodeVersions(); err == nil {
			r.BIOS, r.AMTVersion = cv.BIOS, cv.Get("AMT")
			r.BuildNumber, r.SKU = cv.Get("Build Number"), cv.Get("Sku")
		} else {
			r.Errors["code_versions"] = err.Error()
		}
		if u, err := c.UUID(); err == nil {
			r.UUID = u
		} else {
			r.Errors["uuid"] = err.Error()
		}
		if v, err := c.ProvisioningState(); err == nil {
			r.ProvisioningState = amthi.ProvisioningStateString(v)
		} else {
			r.Errors["provisioning_state"] = err.Error()
		}
		if v, err := c.ControlMode(); err == nil {
			r.ControlMode = amthi.ControlModeString(v)
		} else {
			r.Errors["control_mode"] = err.Error()
		}
		if s, err := c.PKIDNSSuffix(); err == nil {
			r.DNSSuffix = &s
		} else {
			r.Errors["pki_dns_suffix"] = err.Error()
		}
		if s, err := c.RemoteAccessStatus(); err == nil {
			r.RemoteAccess = &s
		} else {
			r.Errors["remote_access"] = err.Error()
		}
		for _, w := range []bool{false, true} {
			s, err := c.LANSettings(w)
			lans = append(lans, lanRes{s, err})
			r.LAN = append(r.LAN, lanJSON(s, err))
		}
		r.IPv6 = ipv6JSON(v6, v6err)
	}

	if o.json {
		if len(r.Errors) == 0 {
			r.Errors = nil
		}
		return printJSON(r)
	}

	t := table()
	if r.FW != nil {
		printFW(t, *r.FW, false)
	}
	if !r.AMTHI {
		row(t, "AMT", "not available: "+r.Errors["amthi"])
		return t.Flush()
	}
	val := func(v, key string) string {
		if e, ok := r.Errors[key]; ok {
			return "error: " + e
		}
		return dash(v)
	}
	row(t, "BIOS Version", val(r.BIOS, "code_versions"))
	row(t, "AMT Version", val(r.AMTVersion, "code_versions"))
	if r.BuildNumber != "" {
		row(t, "AMT Build", r.BuildNumber)
	}
	if r.SKU != "" {
		row(t, "AMT SKU", r.SKU)
	}
	row(t, "UUID", val(r.UUID, "uuid"))
	row(t, "Provisioning State", val(r.ProvisioningState, "provisioning_state"))
	row(t, "Control Mode", val(r.ControlMode, "control_mode"))
	suffix := ""
	if r.DNSSuffix != nil {
		suffix = *r.DNSSuffix
	}
	row(t, "PKI DNS Suffix", val(suffix, "pki_dns_suffix"))
	if r.RemoteAccess != nil {
		row(t, "CIRA", fmt.Sprintf("%s (network: %s)", r.RemoteAccess.Status, r.RemoteAccess.Network))
	} else {
		row(t, "CIRA", val("", "remote_access"))
	}
	for _, l := range lans {
		label := "LAN (" + l.s.Interface + ")"
		if l.err != nil {
			row(t, label, "n/a ("+l.err.Error()+")")
			continue
		}
		row(t, label, lanSummary(l.s))
		row(t, "", hostnet.Lookup(l.s.MAC).Summary())
		if l.s.Interface == "wired" {
			row(t, "IPv6 (wired)", ipv6Summary(v6, v6err))
		}
	}
	return t.Flush()
}

// ---- output helpers ----

func table() *tabwriter.Writer { return tabwriter.NewWriter(os.Stdout, 0, 0, 1, ' ', 0) }

func row(w io.Writer, k, v string) { fmt.Fprintf(w, "%s\t: %s\n", k, v) }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func printJSON(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

func printFW(w io.Writer, fi fwsts.Info, full bool) {
	row(w, "ME Device", fi.Device)
	row(w, "ME Firmware", dash(strings.Join(fi.FWVersions, ", ")))
	if h := fi.HFSTS1; h != nil {
		state := h.WorkingState
		if h.InitComplete {
			state += ", init complete"
		}
		row(w, "ME State", state)
		row(w, "ME Operation Mode", h.OperationMode)
		row(w, "ME Error Code", h.ErrorCode)
		if full {
			row(w, "Manufacturing Mode", yesno(h.ManufacturingMode))
			row(w, "FPT Bad", yesno(h.FPTBad))
			row(w, "Update In Progress", yesno(h.UpdateInProgress))
			row(w, "Operation State", fmt.Sprint(h.OperationState))
		}
	}
	if full {
		for i, v := range fi.HFSTS {
			row(w, fmt.Sprintf("HFSTS%d", i+1), fmt.Sprintf("0x%08x", v))
		}
	}
}

func lanSummary(s amthi.LANSettings) string {
	if !s.Enabled {
		return "disabled, MAC " + s.MAC
	}
	link := "down"
	if s.LinkUp {
		link = "up"
	}
	addr := "static"
	if s.DHCPEnabled {
		addr = "DHCP " + s.DHCPMode
	}
	return fmt.Sprintf("enabled, link %s, %s, IP %s, MAC %s", link, addr, s.IPv4, s.MAC)
}

func printLAN(w io.Writer, s amthi.LANSettings, err error) {
	row(w, "Interface", s.Interface)
	if err != nil {
		row(w, "Status", "n/a ("+err.Error()+")")
		return
	}
	row(w, "Enabled", yesno(s.Enabled))
	row(w, "Link", updown(s.LinkUp))
	row(w, "DHCP", fmt.Sprintf("%s (%s)", yesno(s.DHCPEnabled), s.DHCPMode))
	row(w, "IP Address", s.IPv4)
	row(w, "MAC Address", s.MAC)
	row(w, "Host NIC", hostnet.Lookup(s.MAC).Summary())
}

func updown(b bool) string {
	if b {
		return "up"
	}
	return "down"
}

func lanJSON(s amthi.LANSettings, err error) any {
	if err != nil {
		return map[string]string{"interface": s.Interface, "error": err.Error()}
	}
	return struct {
		amthi.LANSettings
		Host hostnet.Port `json:"host"`
	}{s, hostnet.Lookup(s.MAC)}
}
