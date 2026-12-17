package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"amtctl/internal/wsman"
)

const portClass = "AMT_EthernetPortSettings"

// readLocalConfig reads the AMT_EthernetPortSettings instances and the wired
// IPv6 settings with the local OS account (read-only access is enough).
func readLocalConfig(o opts) (ports [][]wsman.Field, v6 ipv6Info, perr, v6err error) {
	ro := o
	ro.localAccount = true
	c, err := wsmanClient(ro)
	if err != nil {
		return nil, v6, err, err
	}
	ports, perr = enumFields(c, portClass)
	v6, v6err = readIPv6(c)
	return ports, v6, perr, v6err
}

func enumFields(c *wsman.Client, class string) ([][]wsman.Field, error) {
	xs, err := c.Enumerate(class)
	if err != nil {
		return nil, err
	}
	var out [][]wsman.Field
	for _, x := range xs {
		_, insts := wsman.Instances(x)
		out = append(out, insts...)
	}
	return out, nil
}

// portFor picks "... Settings 0" (wired) or "... Settings 1" (wireless).
func portFor(ports [][]wsman.Field, wireless bool) []wsman.Field {
	suffix := " 0"
	if wireless {
		suffix = " 1"
	}
	for _, p := range ports {
		if strings.HasSuffix(wsman.FieldValue(p, "InstanceID"), suffix) {
			return p
		}
	}
	return nil
}

// fieldsMap folds repeated fields (e.g. LinkPolicy) into lists.
func fieldsMap(fs []wsman.Field) map[string]any {
	if fs == nil {
		return nil
	}
	m := map[string]any{}
	for _, f := range fs {
		switch v := m[f.Name].(type) {
		case nil:
			m[f.Name] = f.Value
		case string:
			m[f.Name] = []string{v, f.Value}
		case []string:
			m[f.Name] = append(v, f.Value)
		}
	}
	return m
}

func fieldValues(fs []wsman.Field, name string) []string {
	var out []string
	for _, f := range fs {
		if f.Name == name {
			out = append(out, f.Value)
		}
	}
	return out
}

var linkPolicyNames = map[string]string{"1": "S0/AC", "14": "Sx/AC", "16": "S0/DC", "224": "Sx/DC"}

var connTypeNames = map[string]string{"0": "integrated LAN", "1": "discrete LAN", "2": "Thunderbolt dock", "3": "wireless"}

func ipSource(fs []wsman.Field) string {
	switch {
	case wsman.FieldValue(fs, "DHCPEnabled") == "true":
		return "DHCP"
	case wsman.FieldValue(fs, "IpSyncEnabled") == "true":
		return "static, synced from host OS"
	case wsman.FieldValue(fs, "SharedStaticIp") == "true":
		return "static, shared with host"
	default:
		return "static, own address"
	}
}

func printPortConfig(w io.Writer, fs []wsman.Field, err error) {
	if err != nil {
		row(w, "Configuration", "n/a ("+err.Error()+")")
		return
	}
	if fs == nil {
		return
	}
	row(w, "IP Source", ipSource(fs))
	row(w, "Subnet Mask", dash(wsman.FieldValue(fs, "SubnetMask")))
	row(w, "Default Gateway", dash(wsman.FieldValue(fs, "DefaultGateway")))
	row(w, "Primary DNS", dash(wsman.FieldValue(fs, "PrimaryDNS")))
	row(w, "Secondary DNS", dash(wsman.FieldValue(fs, "SecondaryDNS")))
	vlan := wsman.FieldValue(fs, "VLANTag")
	if vlan == "" || vlan == "0" {
		vlan = "none (untagged)"
	}
	row(w, "VLAN Tag", vlan)
	row(w, "Shared MAC", dash(wsman.FieldValue(fs, "SharedMAC")))
	row(w, "Shared Static IP", dash(wsman.FieldValue(fs, "SharedStaticIp")))
	row(w, "Shared Dynamic IP", dash(wsman.FieldValue(fs, "SharedDynamicIP")))
	row(w, "IP Sync", dash(wsman.FieldValue(fs, "IpSyncEnabled")))
	var lp []string
	for _, v := range fieldValues(fs, "LinkPolicy") {
		if n, ok := linkPolicyNames[v]; ok {
			lp = append(lp, n)
		} else {
			lp = append(lp, v)
		}
	}
	row(w, "Link Policy", dash(strings.Join(lp, ", ")))
	if ct := wsman.FieldValue(fs, "PhysicalConnectionType"); ct != "" {
		if n, ok := connTypeNames[ct]; ok {
			ct = n
		}
		row(w, "Connection Type", ct)
	}
}

// ---- lan set ----

func cmdLanSet(o opts, args []string) error {
	if len(args) > 0 && args[0] == "ipv6" {
		return cmdLanSetIPv6(o, args[1:])
	}
	if len(args) == 0 || (args[0] != "dhcp" && args[0] != "static") {
		return usageError("lan set dhcp|static|ipv6 [-n] [ip=..] [netmask=..] [gw=..] [dns1=..] [dns2=..]")
	}
	mode := args[0]
	dry := false
	kv := map[string]string{}
	for _, a := range args[1:] {
		if a == "-n" || a == "--dry-run" {
			dry = true
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok || mode == "dhcp" {
			return usageError("lan set: unexpected argument " + a)
		}
		switch k {
		case "ip", "netmask", "gw", "dns1", "dns2":
			if v != "" && net.ParseIP(v).To4() == nil {
				return usageError(fmt.Sprintf("lan set: %s=%q is not an IPv4 address", k, v))
			}
			kv[k] = v
		default:
			return usageError("lan set: unknown key " + k + " (ip, netmask, gw, dns1, dns2)")
		}
	}

	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	ports, err := enumFields(c, portClass)
	if err != nil {
		return fmt.Errorf("read %s: %w", portClass, err)
	}
	cur := portFor(ports, false)
	if cur == nil {
		return errors.New("no wired AMT port settings found")
	}
	get := func(n string) string { return wsman.FieldValue(cur, n) }

	type setting struct{ name, value string }
	var set []setting
	add := func(n, v string) { set = append(set, setting{n, v}) }
	add("ElementName", get("ElementName"))
	add("InstanceID", get("InstanceID"))
	if v := get("VLANTag"); v != "" {
		add("VLANTag", v)
	}
	add("SharedMAC", get("SharedMAC"))
	add("LinkIsUp", get("LinkIsUp"))
	if mode == "dhcp" {
		add("SharedStaticIp", "false")
		add("IpSyncEnabled", "true")
		add("DHCPEnabled", "true")
	} else {
		pick := func(key, field string) string {
			if v, ok := kv[key]; ok {
				return v
			}
			return get(field)
		}
		ip, mask := pick("ip", "IPAddress"), pick("netmask", "SubnetMask")
		if ip == "" || ip == "0.0.0.0" || mask == "" {
			return usageError("lan set static: ip= and netmask= are required (no current values)")
		}
		add("SharedStaticIp", "false")
		add("IpSyncEnabled", "false")
		add("DHCPEnabled", "false")
		add("IPAddress", ip)
		add("SubnetMask", mask)
		for _, p := range [][2]string{{"gw", "DefaultGateway"}, {"dns1", "PrimaryDNS"}, {"dns2", "SecondaryDNS"}} {
			if v := pick(p[0], p[1]); v != "" {
				add(p[1], v)
			}
		}
	}

	fmt.Printf("current: %s, IP %s/%s, GW %s, DNS %s %s\n", ipSource(cur), dash(get("IPAddress")), dash(get("SubnetMask")),
		dash(get("DefaultGateway")), dash(get("PrimaryDNS")), get("SecondaryDNS"))
	t := table()
	for _, s := range set {
		row(t, s.name, s.value)
	}
	fmt.Println("new settings:")
	t.Flush()
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}

	uri := wsman.ResourceURI(portClass)
	var b strings.Builder
	b.WriteString(`<h:` + portClass + ` xmlns:h="` + uri + `">`)
	for _, s := range set {
		b.WriteString(`<h:` + s.name + `>` + xmlEsc(s.value) + `</h:` + s.name + `>`)
	}
	b.WriteString(`</h:` + portClass + `>`)
	if _, err := c.Put(portClass, wsman.Selectors{"InstanceID": get("InstanceID")}, b.String()); err != nil {
		return fmt.Errorf("put %s: %w", portClass, err)
	}
	fmt.Println("applied. reading back:")

	ports, err = enumFields(c, portClass)
	if err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	t = table()
	if p := portFor(ports, false); p != nil {
		row(t, "IP Address", dash(wsman.FieldValue(p, "IPAddress")))
		printPortConfig(t, p, nil)
	}
	return t.Flush()
}

func xmlEsc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}
