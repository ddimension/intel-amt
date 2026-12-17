package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"amtctl/internal/amthi"
	"amtctl/internal/mei"
	"amtctl/internal/wsman"
)

const (
	gsClass = "AMT_GeneralSettings"
	gsID    = "Intel(r) AMT: General Settings"
)

// localFQDN returns the host's FQDN like Intel's LMS: gethostname, then the
// canonical name from the resolver, else the plain host name.
func localFQDN() (string, error) {
	h, err := os.Hostname()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if cn, err := net.DefaultResolver.LookupCNAME(ctx, h); err == nil {
		if cn = strings.TrimSuffix(cn, "."); cn != "" {
			return cn, nil
		}
	}
	return h, nil
}

func onoff(v string) string {
	switch v {
	case "true", "1":
		return "on"
	case "false", "0":
		return "off"
	}
	return dash(v)
}

// cmdHostname: hostname [status] | hostname sync [FQDN] | hostname set ...
func cmdHostname(o opts, args []string) error {
	usage := usageError("hostname [status] | hostname sync [FQDN] [-n] | hostname set [name=] [domain=] [shared=on|off] [osfqdn=] [dhcp-hostname=on|off] [ddns=on|off] [-n]")
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "status":
		if len(args) > 1 {
			return usage
		}
		return hostnameStatus(o)
	case "sync":
		return hostnameSync(o, args[1:])
	case "set":
		return hostnameSet(o, args[1:])
	}
	return usage
}

func hostnameStatus(o opts) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	gs, err := one(c, gsClass)
	if err != nil {
		return err
	}
	v := func(k string) string { return wsman.FieldValue(gs, k) }
	fqdn := v("HostName")
	if d := v("DomainName"); d != "" {
		fqdn += "." + d
	}
	res := map[string]any{
		"amt_hostname": v("HostName"), "amt_domain": v("DomainName"), "amt_fqdn": fqdn,
		"shared_fqdn": v("SharedFQDN"), "host_os_fqdn": v("HostOSFQDN"),
		"dhcp_sync_requires_hostname": v("DHCPSyncRequiresHostname"),
		"ddns_update":                 v("DDNSUpdateEnabled"), "ddns_by_dhcp_server": v("DDNSUpdateByDHCPServerEnabled"),
	}
	var local string
	if o.host == "" {
		if local, err = localFQDN(); err == nil {
			res["local_fqdn"] = local
		}
	}
	if o.json {
		return printJSON(res)
	}
	t := table()
	row(t, "AMT Hostname", dash(v("HostName")))
	row(t, "AMT Domain", dash(v("DomainName")))
	row(t, "AMT FQDN", dash(fqdn))
	mode := "dedicated (AMT has its own name)"
	if v("SharedFQDN") == "true" {
		mode = "shared with the host OS"
	}
	row(t, "FQDN mode", mode+" (SharedFQDN "+dash(v("SharedFQDN"))+")")
	row(t, "Host OS FQDN (from LMS)", dash(v("HostOSFQDN")))
	if local != "" {
		note := "matches"
		if !strings.EqualFold(local, v("HostOSFQDN")) {
			note = "DIFFERS, update with 'amtctl hostname sync'"
		}
		row(t, "Local FQDN", local+" ("+note+")")
	}
	if d := v("DHCPSyncRequiresHostname"); d != "" {
		row(t, "DHCP sync needs hostname", onoff(d)+" (AMT 16.1+)")
	}
	row(t, "DDNS update by AMT", onoff(v("DDNSUpdateEnabled")))
	row(t, "DDNS update by DHCP server", onoff(v("DDNSUpdateByDHCPServerEnabled")))
	return t.Flush()
}

// hostnameSync reports the host FQDN to AMT via AMTHI, like LMS (local only).
func hostnameSync(o opts, args []string) error {
	dry, fqdn := false, ""
	for _, a := range args {
		switch {
		case a == "-n" || a == "--dry-run":
			dry = true
		case fqdn == "" && !strings.HasPrefix(a, "-"):
			fqdn = a
		default:
			return usageError("hostname sync [FQDN] [-n]")
		}
	}
	if o.host != "" {
		return errors.New("hostname sync works only locally (AMTHI, like LMS); over the network use 'hostname set osfqdn=NAME'")
	}
	if fqdn == "" {
		var err error
		if fqdn, err = localFQDN(); err != nil {
			return err
		}
	}
	// Current value via WS-MAN ($$OsAdmin suffices for reading), before AMTHI.
	cur := ""
	if c, err := wsmanClient(opts{device: o.device, verbose: o.verbose, localAccount: true}); err == nil {
		if gs, err := one(c, gsClass); err == nil {
			cur = wsman.FieldValue(gs, "HostOSFQDN")
		}
	}
	fmt.Printf("Host OS FQDN: %s -> %s\n", dash(cur), fqdn)
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	m, err := mei.Open(o.device, mei.GUIDAMTHI)
	if err != nil {
		return fmt.Errorf("open AMTHI: %w", err)
	}
	err = (&amthi.Client{T: m}).SetHostFQDN(fqdn)
	m.Close()
	if err != nil {
		return fmt.Errorf("SET_HOST_FQDN: %w", err)
	}
	fmt.Println("applied")
	return nil
}

func hostnameSet(o opts, args []string) error {
	usage := usageError("hostname set [name=HOST] [domain=DOMAIN] [shared=on|off] [osfqdn=FQDN] [dhcp-hostname=on|off] [ddns=on|off] [-n]")
	set, dry := map[string]string{}, false
	boolArg := func(v string) (string, bool) {
		switch v {
		case "on", "true", "1", "yes":
			return "true", true
		case "off", "false", "0", "no":
			return "false", true
		}
		return "", false
	}
	for _, a := range args {
		if a == "-n" || a == "--dry-run" {
			dry = true
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			return usage
		}
		switch k {
		case "name":
			if v == "" || len(v) > 63 || strings.ContainsAny(v, ". _") {
				return usageError("hostname set: name= must be a single DNS label (1..63 characters, no dots)")
			}
			set["HostName"] = v
		case "domain":
			if len(v) > 191 || strings.ContainsAny(v, " _") {
				return usageError("hostname set: invalid domain=")
			}
			set["DomainName"] = v
		case "osfqdn":
			set["HostOSFQDN"] = v
		case "shared", "ddns":
			b, ok := boolArg(v)
			if !ok {
				return usage
			}
			set[map[string]string{"shared": "SharedFQDN", "ddns": "DDNSUpdateEnabled"}[k]] = b
		case "dhcp-hostname":
			b, ok := boolArg(v)
			if !ok {
				return usage
			}
			set["DHCPSyncRequiresHostname"] = map[string]string{"true": "1", "false": "0"}[b]
		default:
			return usage
		}
	}
	if len(set) == 0 {
		return usage
	}
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	gs, err := one(c, gsClass)
	if err != nil {
		return err
	}
	if _, ok := set["DHCPSyncRequiresHostname"]; ok && wsman.FieldValue(gs, "DHCPSyncRequiresHostname") == "" {
		return errors.New("this AMT has no DHCPSyncRequiresHostname setting (needs AMT 16.1+)")
	}
	t := table()
	for _, k := range []string{"HostName", "DomainName", "SharedFQDN", "HostOSFQDN", "DHCPSyncRequiresHostname", "DDNSUpdateEnabled"} {
		nv, ok := set[k]
		if !ok {
			continue
		}
		if cur := wsman.FieldValue(gs, k); cur == nv {
			delete(set, k)
		} else {
			row(t, k, fmt.Sprintf("%s -> %s", dash(cur), dash(nv)))
		}
	}
	t.Flush()
	if len(set) == 0 {
		fmt.Println("nothing to change")
		return nil
	}
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	if _, err := c.Put(gsClass, wsman.Selectors{"InstanceID": gsID}, wsman.InstanceXML(gsClass, gs, set, nil)); err != nil {
		return fmt.Errorf("put %s: %w", gsClass, err)
	}
	fmt.Println("applied. reading back:")
	return hostnameStatus(o)
}
