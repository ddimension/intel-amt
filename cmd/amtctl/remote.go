package main

import (
	"errors"
	"fmt"
	"strings"

	"amtctl/internal/wsman"
)

// errLocalOnly is returned by commands that need the local ME (AMTHI/sysfs).
func errLocalOnly(cmd string) error {
	return fmt.Errorf("%s works only locally on the AMT host (needs /dev/mei0), not with -H", cmd)
}

var controlModeNames = map[string]string{"0": "not activated", "1": "client control mode (CCM)", "2": "admin control mode (ACM)"}
var provStateNames = map[string]string{"0": "pre-provisioning", "1": "in provisioning", "2": "post-provisioning"}

// softwareVersions reads CIM_SoftwareIdentity (same data as AMTHI code versions).
func softwareVersions(c *wsman.Client) ([][2]string, error) {
	insts, err := enumFields(c, "CIM_SoftwareIdentity")
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, in := range insts {
		out = append(out, [2]string{wsman.FieldValue(in, "InstanceID"), wsman.FieldValue(in, "VersionString")})
	}
	return out, nil
}

func versionOf(vs [][2]string, id string) string {
	for _, v := range vs {
		if strings.EqualFold(v[0], id) {
			return v[1]
		}
	}
	return ""
}

func cmdRemoteMCInfo(o opts) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	vs, err := softwareVersions(c)
	if err != nil {
		return err
	}
	if o.json {
		m := map[string]string{}
		for _, v := range vs {
			m[v[0]] = v[1]
		}
		return printJSON(m)
	}
	t := table()
	for _, v := range vs {
		row(t, v[0], v[1])
	}
	return t.Flush()
}

func cmdRemoteInfo(o opts) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	res := map[string]any{"host": o.host}
	errs := map[string]string{}
	t := table()
	row(t, "AMT Host", o.host)

	if vs, err := softwareVersions(c); err == nil {
		res["amt_version"], res["amt_build"], res["amt_sku"] = versionOf(vs, "AMT"), versionOf(vs, "Build Number"), versionOf(vs, "Sku")
		row(t, "AMT Version", dash(versionOf(vs, "AMT")))
		row(t, "AMT Build", dash(versionOf(vs, "Build Number")))
		row(t, "AMT SKU", dash(versionOf(vs, "Sku")))
	} else {
		errs["versions"] = err.Error()
		row(t, "AMT Version", "error: "+err.Error())
	}
	if gs, err := one(c, "AMT_GeneralSettings"); err == nil {
		fqdn := wsman.FieldValue(gs, "HostName")
		if d := wsman.FieldValue(gs, "DomainName"); d != "" {
			fqdn += "." + d
		}
		res["amt_fqdn"] = fqdn
		row(t, "AMT FQDN", dash(fqdn))
	}
	if cs, err := one(c, "CIM_ComputerSystemPackage"); err == nil {
		res["platform_guid"] = wsman.FieldValue(cs, "PlatformGUID")
		row(t, "Platform GUID", dash(wsman.FieldValue(cs, "PlatformGUID")))
	}
	if sc, err := one(c, "AMT_SetupAndConfigurationService"); err == nil {
		v := wsman.FieldValue(sc, "ProvisioningState")
		res["provisioning_state"] = provStateNames[v]
		row(t, "Provisioning State", dash(provStateNames[v]))
	}
	if hb, err := one(c, "IPS_HostBasedSetupService"); err == nil {
		v := wsman.FieldValue(hb, "CurrentControlMode")
		res["control_mode"] = controlModeNames[v]
		row(t, "Control Mode", dash(controlModeNames[v]))
	}
	if st, err := powerState(c); err == nil {
		res["power_state"] = powerStateNames[st]
		row(t, "Power State", dash(powerStateNames[st]))
	} else {
		errs["power"] = err.Error()
	}
	if ports, err := enumFields(c, portClass); err == nil {
		for _, w := range []bool{false, true} {
			p := portFor(ports, w)
			if p == nil {
				continue
			}
			name := map[bool]string{false: "wired", true: "wireless"}[w]
			res["lan_"+name] = fieldsMap(p)
			row(t, "LAN ("+name+")", fmt.Sprintf("%s, IP %s, MAC %s, link %s", ipSource(p),
				dash(wsman.FieldValue(p, "IPAddress")), strings.ReplaceAll(dash(wsman.FieldValue(p, "MACAddress")), "-", ":"),
				map[string]string{"true": "up", "false": "down"}[wsman.FieldValue(p, "LinkIsUp")]))
		}
	}
	v6, v6err := readIPv6(c)
	res["ipv6"] = ipv6JSON(v6, v6err)
	row(t, "IPv6 (wired)", ipv6Summary(v6, v6err))
	if sap, err := one(c, kvmSAP); err == nil {
		st := wsman.FieldValue(sap, "EnabledState")
		res["kvm"] = kvmStateNames[st]
		row(t, "KVM", dash(kvmStateNames[st]))
	}
	if o.json {
		if len(errs) > 0 {
			res["errors"] = errs
		}
		return printJSON(res)
	}
	return t.Flush()
}

func cmdRemoteLanPrint(o opts, which string) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	ports, err := enumFields(c, portClass)
	if err != nil {
		return err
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
	var res []any
	t := table()
	n := 0
	for _, w := range ifs {
		p := portFor(ports, w)
		if p == nil {
			continue
		}
		if o.json {
			e := map[string]any{"config": fieldsMap(p)}
			if !w {
				v6, err := readIPv6(c)
				e["ipv6"] = ipv6JSON(v6, err)
			}
			res = append(res, e)
			continue
		}
		if n > 0 {
			fmt.Fprintln(t)
		}
		n++
		row(t, "Interface", map[bool]string{false: "wired", true: "wireless"}[w])
		row(t, "Link", map[string]string{"true": "up", "false": "down"}[wsman.FieldValue(p, "LinkIsUp")])
		row(t, "IP Address", dash(wsman.FieldValue(p, "IPAddress")))
		row(t, "MAC Address", strings.ReplaceAll(dash(wsman.FieldValue(p, "MACAddress")), "-", ":"))
		printPortConfig(t, p, nil)
		if !w {
			v6, err := readIPv6(c)
			printIPv6(t, v6, err)
		}
	}
	if o.json {
		return printJSON(res)
	}
	if n == 0 {
		return errors.New("no matching AMT network interface")
	}
	return t.Flush()
}
