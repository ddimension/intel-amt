package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"amtctl/internal/wsman"
)

// IPv6 lives in IPS_IPv6PortSettings ("Intel(r) IPS IPv6 Settings 0" =
// wired). It is switched on/off via the CIM_ElementSettingData association
// between the AMT ethernet port and these settings: IsCurrent 1 = enabled,
// 2 = disabled (as MeshCommander does it).
const (
	v6Class    = "IPS_IPv6PortSettings"
	v6WiredID  = "Intel(r) IPS IPv6 Settings 0"
	v6Unset    = "::"
	esdClass   = "CIM_ElementSettingData"
	portDevice = "Intel(r) AMT Ethernet Port 0"
)

// Address type and state as reported in CurrentAddressInfo ("addr,type,state").
var v6AddrType = map[string]string{"0": "link-local", "1": "SLAAC (router prefix)", "2": "DHCPv6", "3": "manual", "4": "not owned by AMT"}
var v6AddrState = map[string]string{"0": "DAD in progress", "1": "valid", "2": "deprecated", "3": "preferred/deprecated", "4": "expired", "5": "DAD collision", "6": "not owned by AMT"}
var v6IIDType = map[string]string{"0": "random", "1": "Intel ID", "2": "manual"}

type ipv6Info struct {
	Settings  []wsman.Field
	IsCurrent string // "1" enabled, "2" disabled, "" unknown
}

func (v ipv6Info) enabled() bool { return v.IsCurrent == "1" }

func v6Set(s string) bool { return s != "" && s != v6Unset }

func (v ipv6Info) get(n string) string { return wsman.FieldValue(v.Settings, n) }

// manual reports whether manual addresses (static part) are configured.
func (v ipv6Info) manual() bool {
	return v6Set(v.get("IPv6Address")) || v6Set(v.get("DefaultRouter")) || v6Set(v.get("PrimaryDNS")) || v6Set(v.get("SecondaryDNS"))
}

func (v ipv6Info) mode() string {
	switch {
	case v.IsCurrent == "":
		return "unknown"
	case !v.enabled():
		return "disabled"
	case v.manual():
		return "static (manual address) + automatic"
	}
	return "automatic (link-local, SLAAC, DHCPv6)"
}

type v6Addr struct{ Addr, Type, State string }

func (v ipv6Info) addresses() []v6Addr {
	var out []v6Addr
	for _, s := range fieldValues(v.Settings, "CurrentAddressInfo") {
		p := strings.Split(s, ",")
		for i := 0; i+2 < len(p); i += 3 {
			out = append(out, v6Addr{p[i], dash(v6AddrType[p[i+1]]), dash(v6AddrState[p[i+2]])})
		}
	}
	return out
}

func (v ipv6Info) iid() string {
	t := v.get("InterfaceIDType")
	s := fmt.Sprintf("%s (%s)", dash(v6IIDType[t]), dash(t))
	if t == "2" {
		s += ", ID " + v.get("ManualInterfaceID")
	}
	return s
}

// readIPv6 returns the wired IPv6 settings and whether IPv6 is enabled.
func readIPv6(c *wsman.Client) (ipv6Info, error) {
	var v ipv6Info
	insts, err := enumFields(c, v6Class)
	if err != nil {
		return v, err
	}
	for _, in := range insts {
		if wsman.FieldValue(in, "InstanceID") == v6WiredID {
			v.Settings = in
		}
	}
	if v.Settings == nil {
		return v, errors.New("no wired IPv6 settings (IPv6 not supported?)")
	}
	esds, err := enumFields(c, esdClass)
	if err != nil {
		return v, err
	}
	for _, e := range esds {
		if hasValue(e, "SettingData.", v6WiredID) {
			v.IsCurrent = wsman.FieldValue(e, "IsCurrent")
		}
	}
	return v, nil
}

// ipv6Summary is the one-line form for "info".
func ipv6Summary(v ipv6Info, err error) string {
	if err != nil {
		return "n/a (" + err.Error() + ")"
	}
	if !v.enabled() {
		return v.mode()
	}
	var as []string
	for _, a := range v.addresses() {
		if a.Type != "not owned by AMT" {
			as = append(as, a.Addr)
		}
	}
	if len(as) == 0 {
		return v.mode() + ", no address yet"
	}
	return v.mode() + ", " + strings.Join(as, " ")
}

func printIPv6(w io.Writer, v ipv6Info, err error) {
	if err != nil {
		row(w, "IPv6", "n/a ("+err.Error()+")")
		return
	}
	row(w, "IPv6", v.mode())
	if v.enabled() {
		addrs := v.addresses()
		if len(addrs) == 0 {
			row(w, "IPv6 Address", "- (none yet)")
		}
		for i, a := range addrs {
			k := ""
			if i == 0 {
				k = "IPv6 Address"
			}
			row(w, k, fmt.Sprintf("%s (%s, %s)", a.Addr, a.Type, a.State))
		}
		row(w, "IPv6 Default Router", v6Show(v.get("CurrentDefaultRouter")))
		row(w, "IPv6 Primary DNS", v6Show(v.get("CurrentPrimaryDNS")))
		row(w, "IPv6 Secondary DNS", v6Show(v.get("CurrentSecondaryDNS")))
	}
	row(w, "IPv6 Interface ID", v.iid())
	if v.manual() {
		row(w, "IPv6 Manual Address", v6Show(v.get("IPv6Address")))
		row(w, "IPv6 Manual Router", v6Show(v.get("DefaultRouter")))
		row(w, "IPv6 Manual DNS", v6Show(v.get("PrimaryDNS"))+" "+v6Show(v.get("SecondaryDNS")))
	}
}

func v6Show(s string) string {
	if !v6Set(s) {
		return "-"
	}
	return s
}

func ipv6JSON(v ipv6Info, err error) any {
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	return map[string]any{"enabled": v.enabled(), "mode": v.mode(), "addresses": v.addresses(), "settings": fieldsMap(v.Settings)}
}

// esdSelector addresses the port <-> IPv6 settings association.
func esdSelector() string {
	ref := func(class string, kv ...string) string {
		var s strings.Builder
		s.WriteString(`<a:EndpointReference><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters>`)
		s.WriteString(`<w:ResourceURI>` + xmlEsc(wsman.ResourceURI(class)) + `</w:ResourceURI><w:SelectorSet>`)
		for i := 0; i+1 < len(kv); i += 2 {
			s.WriteString(`<w:Selector Name="` + kv[i] + `">` + xmlEsc(kv[i+1]) + `</w:Selector>`)
		}
		s.WriteString(`</w:SelectorSet></a:ReferenceParameters></a:EndpointReference>`)
		return s.String()
	}
	return `<w:SelectorSet><w:Selector Name="ManagedElement">` +
		ref("CIM_EthernetPort", "CreationClassName", "CIM_EthernetPort", "DeviceID", portDevice,
			"SystemCreationClassName", "CIM_ComputerSystem", "SystemName", "Intel(r) AMT") +
		`</w:Selector><w:Selector Name="SettingData">` + ref(v6Class, "InstanceID", v6WiredID) +
		`</w:Selector></w:SelectorSet>`
}

// setIPv6Enabled flips IsCurrent of the association (1 = on, 2 = off).
func setIPv6Enabled(c *wsman.Client, on bool) error {
	cur := "2"
	if on {
		cur = "1"
	}
	anon := "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
	body := `<h:CIM_ElementSettingData xmlns:h="` + wsman.ResourceURI(esdClass) + `">` +
		`<h:IsCurrent>` + cur + `</h:IsCurrent><h:IsDefault>0</h:IsDefault><h:IsNext>0</h:IsNext>` +
		`<h:ManagedElement>` + wsman.RefBody("CIM_EthernetPort", anon, "CreationClassName", "CIM_EthernetPort",
		"DeviceID", portDevice, "SystemCreationClassName", "CIM_ComputerSystem", "SystemName", "Intel(r) AMT") + `</h:ManagedElement>` +
		`<h:SettingData>` + wsman.RefBody(v6Class, anon, "InstanceID", v6WiredID) + `</h:SettingData>` +
		`</h:CIM_ElementSettingData>`
	_, err := c.PutRaw(esdClass, esdSelector(), body)
	return err
}

// cmdLanSetIPv6 handles "lan set ipv6 off|auto|static [ip=] [gw=] [dns1=] [dns2=] [iid=] [-n]".
func cmdLanSetIPv6(o opts, args []string) error {
	usage := usageError("lan set ipv6 off|auto|static [-n] [ip=ADDR] [gw=ADDR] [dns1=ADDR] [dns2=ADDR] [iid=random|intel|<16 hex>]")
	if len(args) == 0 {
		return usage
	}
	mode, dry := args[0], false
	if mode != "off" && mode != "auto" && mode != "static" {
		return usage
	}
	kv := map[string]string{}
	for _, a := range args[1:] {
		if a == "-n" || a == "--dry-run" {
			dry = true
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok || mode == "off" {
			return usageError("lan set ipv6: unexpected argument " + a)
		}
		switch k {
		case "ip", "gw", "dns1", "dns2":
			if mode != "static" {
				return usageError("lan set ipv6 auto: " + k + "= only with static")
			}
			if ip := net.ParseIP(v); v != "" && (ip == nil || ip.To4() != nil) {
				return usageError(fmt.Sprintf("lan set ipv6: %s=%q is not an IPv6 address", k, v))
			}
			kv[k] = strings.ToLower(v)
		case "iid":
			kv[k] = strings.ToLower(v)
		default:
			return usageError("lan set ipv6: unknown key " + k + " (ip, gw, dns1, dns2, iid)")
		}
	}
	set := map[string]string{}
	switch iid := kv["iid"]; {
	case iid == "":
	case iid == "random":
		set["InterfaceIDType"] = "0"
	case iid == "intel":
		set["InterfaceIDType"] = "1"
	case len(iid) == 16 && strings.Trim(iid, "0123456789abcdef") == "":
		set["InterfaceIDType"], set["ManualInterfaceID"] = "2", iid
	default:
		return usageError("lan set ipv6: iid= must be random, intel or 16 hex digits")
	}

	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	cur, err := readIPv6(c)
	if err != nil {
		return err
	}
	switch mode {
	case "auto": // clear manual addresses, AMT configures itself
		for _, f := range []string{"IPv6Address", "DefaultRouter", "PrimaryDNS", "SecondaryDNS"} {
			set[f] = v6Unset
		}
	case "static":
		for _, p := range [][2]string{{"ip", "IPv6Address"}, {"gw", "DefaultRouter"}, {"dns1", "PrimaryDNS"}, {"dns2", "SecondaryDNS"}} {
			if v, ok := kv[p[0]]; ok {
				if v == "" {
					v = v6Unset
				}
				set[p[1]] = v
			}
		}
		addr := set["IPv6Address"]
		if addr == "" {
			addr = cur.get("IPv6Address")
		}
		if !v6Set(addr) {
			return usageError("lan set ipv6 static: ip= is required (no current manual address)")
		}
	}

	// Send only real changes.
	for k, v := range set {
		if cur.get(k) == v {
			delete(set, k)
		}
	}
	t := table()
	row(t, "current", cur.mode())
	row(t, "new", map[string]string{"off": "disabled", "auto": "automatic", "static": "static (manual address) + automatic"}[mode])
	for _, k := range []string{"IPv6Address", "DefaultRouter", "PrimaryDNS", "SecondaryDNS", "InterfaceIDType", "ManualInterfaceID"} {
		if v, ok := set[k]; ok {
			row(t, k, fmt.Sprintf("%s -> %s", dash(cur.get(k)), v))
		}
	}
	t.Flush()
	on := mode != "off"
	if len(set) == 0 && on == cur.enabled() {
		fmt.Println("nothing to change")
		return nil
	}
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	if len(set) > 0 {
		if _, err := c.Put(v6Class, wsman.Selectors{"InstanceID": v6WiredID}, wsman.InstanceXML(v6Class, cur.Settings, set, nil)); err != nil {
			return fmt.Errorf("put %s: %w", v6Class, err)
		}
	}
	if on != cur.enabled() {
		if err := setIPv6Enabled(c, on); err != nil {
			return fmt.Errorf("switch IPv6 %s: %w", map[bool]string{true: "on", false: "off"}[on], err)
		}
	}
	fmt.Println("applied. reading back:")
	v, err := readIPv6(c)
	t = table()
	printIPv6(t, v, err)
	return t.Flush()
}
