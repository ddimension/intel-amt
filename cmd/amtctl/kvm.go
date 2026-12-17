package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"amtctl/internal/rfb"
	"amtctl/internal/wsman"
)

const (
	kvmSAP      = "CIM_KVMRedirectionSAP"
	kvmSettings = "IPS_KVMRedirectionSettingData"
	kvmSetID    = "Intel(r) KVM Redirection Settings"
)

var kvmStateNames = map[string]string{"2": "enabled, session active", "3": "disabled", "6": "enabled, no session"}
var optInRequiredNames = map[string]string{"0": "none", "1": "KVM only", "4294967295": "all redirection"}
var optInStateNames = map[string]string{"0": "not started", "1": "requested", "2": "displayed", "3": "received", "4": "in session"}

func one(c *wsman.Client, class string) ([]wsman.Field, error) {
	f, err := enumFields(c, class)
	if err != nil {
		return nil, err
	}
	if len(f) == 0 {
		return nil, fmt.Errorf("no %s instance", class)
	}
	return f[0], nil
}

// validRFBPassword checks AMT's rule: exactly 8 chars with upper, lower,
// digit and special character.
func validRFBPassword(p string) error {
	if len(p) != 8 {
		return errors.New("RFB password must be exactly 8 characters")
	}
	var u, l, d, s bool
	for _, r := range p {
		switch {
		case unicode.IsUpper(r):
			u = true
		case unicode.IsLower(r):
			l = true
		case unicode.IsDigit(r):
			d = true
		default:
			s = true
		}
	}
	if !(u && l && d && s) {
		return errors.New("RFB password needs upper case, lower case, digit and special character")
	}
	return nil
}

func cmdKVM(o opts, args []string) error {
	usage := usageError("kvm status | kvm check | kvm view [gvncviewer|remmina|vncviewer] | kvm proxy [listen=ADDR:PORT] [via=redir|5900] [viewer[=NAME]] | kvm enable | kvm disable | kvm set [port5900=on|off] [optin=on|off] [timeout=MIN] [screen=N] [rfbpass]")
	if len(args) == 0 {
		return usage
	}
	if args[0] == "proxy" {
		return kvmProxy(o, args[1:])
	}
	if args[0] == "view" { // kvm view [NAME] [via=...] = proxy + viewer
		rest := []string{"viewer"}
		for _, a := range args[1:] {
			if strings.Contains(a, "=") || a == "sol" || a == "boot" || a == "power" {
				rest = append(rest, a)
			} else {
				rest[0] = "viewer=" + a
			}
		}
		return kvmProxy(o, rest)
	}
	if args[0] == "check" {
		var err error
		if o.host == "" {
			return errors.New("kvm check needs -H <amt-ip> (VNC port 5900 is reached over the network)")
		}
		p, ok := os.LookupEnv("AMT_RFB_PASSWORD")
		if !ok {
			if p, err = readPassword("KVM/VNC (RFB) password: "); err != nil {
				return err
			}
		}
		ver, ok, err := rfb.Check(net.JoinHostPort(o.host, "5900"), p, 10*time.Second)
		if err != nil {
			return fmt.Errorf("VNC %s: %w", o.host, err)
		}
		if !ok {
			return fmt.Errorf("VNC %s (%s): password rejected", o.host, ver)
		}
		fmt.Printf("VNC %s (%s): password accepted\n", o.host, ver)
		return nil
	}
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	switch args[0] {
	case "status":
		sap, err := one(c, kvmSAP)
		if err != nil {
			return err
		}
		set, err := one(c, kvmSettings)
		if err != nil {
			return err
		}
		opt, optErr := one(c, "IPS_OptInService")
		if o.json {
			return printJSON(map[string]any{"sap": fieldsMap(sap), "settings": fieldsMap(set), "optin": fieldsMap(opt)})
		}
		t := table()
		st := wsman.FieldValue(sap, "EnabledState")
		row(t, "KVM", fmt.Sprintf("%s (%s)", dash(kvmStateNames[st]), st))
		row(t, "Enabled in MEBx", dash(wsman.FieldValue(set, "EnabledByMEBx")))
		row(t, "Port 5900 (VNC)", dash(wsman.FieldValue(set, "Is5900PortEnabled")))
		row(t, "RFB Password", "write-only, not readable (test with 'kvm check')")
		row(t, "Opt-In Policy", dash(wsman.FieldValue(set, "OptInPolicy")))
		if v := wsman.FieldValue(set, "OptInPolicyTimeout"); v != "" {
			row(t, "Opt-In Timeout", v+" s")
		}
		row(t, "Session Timeout", dash(wsman.FieldValue(set, "SessionTimeout"))+" min")
		row(t, "Default Screen", dash(wsman.FieldValue(set, "DefaultScreen")))
		if optErr == nil {
			rq := wsman.FieldValue(opt, "OptInRequired")
			row(t, "User Consent Required", fmt.Sprintf("%s (%s)", dash(optInRequiredNames[rq]), rq))
			ost := wsman.FieldValue(opt, "OptInState")
			row(t, "User Consent State", fmt.Sprintf("%s (%s)", dash(optInStateNames[ost]), ost))
		}
		return t.Flush()
	case "enable", "disable":
		state := 2
		if args[0] == "disable" {
			state = 3
		}
		x, err := c.Invoke(kvmSAP, "RequestStateChange", nil, fmt.Sprintf("<h:RequestedState>%d</h:RequestedState>", state))
		if err != nil {
			return err
		}
		if rv := wsman.ReturnValue(x); rv != 0 {
			return fmt.Errorf("RequestStateChange(%d): ReturnValue %d", state, rv)
		}
		fmt.Printf("KVM %sd\n", args[0])
		return nil
	case "set":
		cur, err := one(c, kvmSettings)
		if err != nil {
			return err
		}
		set := map[string]string{}
		for _, a := range args[1:] {
			if a == "rfbpass" {
				p, ok := os.LookupEnv("AMT_RFB_PASSWORD")
				if !ok {
					if p, err = readPassword("new KVM/VNC (RFB) password: "); err != nil {
						return err
					}
					p2, err := readPassword("repeat: ")
					if err != nil {
						return err
					}
					if p != p2 {
						return errors.New("passwords differ")
					}
				}
				if err := validRFBPassword(p); err != nil {
					return err
				}
				set["RFBPassword"] = p
				continue
			}
			k, v, ok := strings.Cut(a, "=")
			if !ok {
				return usage
			}
			switch k {
			case "port5900", "optin":
				b, err := boolArg(v)
				if err != nil {
					return usageError(k + ": " + err.Error())
				}
				set[map[string]string{"port5900": "Is5900PortEnabled", "optin": "OptInPolicy"}[k]] = b
			case "timeout", "screen":
				if _, err := strconv.Atoi(v); err != nil {
					return usageError(k + ": not a number")
				}
				set[map[string]string{"timeout": "SessionTimeout", "screen": "DefaultScreen"}[k]] = v
			default:
				return usage
			}
		}
		if len(set) == 0 {
			return usage
		}
		if set["Is5900PortEnabled"] == "true" && set["RFBPassword"] == "" {
			fmt.Fprintln(os.Stderr, "note: port 5900 needs an RFB password (add 'rfbpass') unless one is already set")
		}
		// RFBPassword is write-only: send it only when changing it. EnabledByMEBx is read-only.
		omit := map[string]bool{"EnabledByMEBx": true}
		if _, ok := set["RFBPassword"]; !ok {
			omit["RFBPassword"] = true
		}
		if _, err := c.Put(kvmSettings, wsman.Selectors{"InstanceID": kvmSetID}, wsman.InstanceXML(kvmSettings, cur, set, omit)); err != nil {
			return fmt.Errorf("put %s: %w", kvmSettings, err)
		}
		fmt.Println("KVM settings updated")
		return nil
	}
	return usage
}
