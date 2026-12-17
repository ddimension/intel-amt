package main

import (
	"errors"
	"fmt"
	"strings"

	"amtctl/internal/wsman"
)

const (
	bootSettingClass = "AMT_BootSettingData"
	bootSettingID    = "Intel(r) AMT:BootSettingData 0"
	bootConfigID     = "Intel(r) AMT: Boot Configuration 0"
)

var bootSources = map[string]string{
	"pxe":   "Intel(r) AMT: Force PXE Boot",
	"disk":  "Intel(r) AMT: Force Hard-drive Boot",
	"cdrom": "Intel(r) AMT: Force CD/DVD Boot",
}

func readBootSettings(c *wsman.Client) ([]wsman.Field, error) {
	x, err := c.Get(bootSettingClass, wsman.Selectors{"InstanceID": bootSettingID})
	if err != nil {
		return nil, err
	}
	_, insts := wsman.Instances(x)
	if len(insts) == 0 {
		return nil, errors.New("no AMT_BootSettingData")
	}
	return insts[0], nil
}

var isNextNames = map[string]string{"0": "unknown", "1": "yes (persistent)", "2": "no", "3": "yes (next boot only)"}

var iderDeviceNames = map[string]string{"0": "floppy", "1": "CD/DVD"}

// sourceName maps a CIM_BootSourceSetting InstanceID to the bootdev keyword.
func sourceName(id string) string {
	for k, v := range bootSources {
		if v == id {
			return k
		}
	}
	return id
}

// hasValue reports whether any field named prefix* carries value v.
func hasValue(f []wsman.Field, prefix, v string) bool {
	for _, x := range f {
		if strings.HasPrefix(x.Name, prefix) && x.Value == v {
			return true
		}
	}
	return false
}

// bootOverride returns the boot source AMT forces on the next boot ("" = none)
// and the IsNext state of the AMT boot configuration.
func bootOverride(c *wsman.Client) (source, isNext string, err error) {
	ocs, err := enumFields(c, "CIM_OrderedComponent")
	if err != nil {
		return "", "", err
	}
	for _, oc := range ocs {
		if wsman.FieldValue(oc, "AssignedSequence") == "1" && hasValue(oc, "GroupComponent.", bootConfigID) {
			source = wsman.FieldValue(oc, "PartComponent.ReferenceParameters.SelectorSet.Selector")
		}
	}
	esds, err := enumFields(c, "CIM_ElementSettingData")
	if err != nil {
		return source, "", err
	}
	for _, e := range esds {
		if hasValue(e, "SettingData.", bootConfigID) {
			isNext = wsman.FieldValue(e, "IsNext")
		}
	}
	return source, isNext, nil
}

func bootStatus(o opts, c *wsman.Client, cur []wsman.Field) error {
	source, isNext, err := bootOverride(c)
	if err != nil {
		return err
	}
	v := func(k string) string { return wsman.FieldValue(cur, k) }
	next := "none (BIOS boot order)"
	switch {
	case source != "":
		next = sourceName(source)
	case v("UseIDER") == "true":
		next = "IDE-R " + dash(iderDeviceNames[v("IDERBootDevice")])
	case v("BIOSSetup") == "true":
		next = "bios (setup)"
	case v("BIOSPause") == "true":
		next = "bios pause"
	}
	applied := isNext == "1" || isNext == "3"
	if o.json {
		return printJSON(map[string]any{"next_boot": next, "source": source, "is_next": isNext,
			"is_next_name": isNextNames[isNext], "applies": applied, "settings": fieldsMap(cur)})
	}
	t := table()
	row(t, "Next Boot Device", next)
	row(t, "AMT Boot Config Active", fmt.Sprintf("%s (IsNext %s)", dash(isNextNames[isNext]), dash(isNext)))
	if !applied && next != "none (BIOS boot order)" {
		row(t, "Note", "override is set but AMT boot config is not active for the next boot")
	}
	row(t, "BIOS Output on SOL", dash(v("UseSOL")))
	t.Flush()
	fmt.Println()
	printBootSettings(cur)
	return nil
}

func printBootSettings(f []wsman.Field) {
	t := table()
	for _, k := range []string{"BIOSSetup", "BIOSPause", "UseSOL", "UseIDER", "IDERBootDevice", "LockKeyboard",
		"UserPasswordBypass", "ReflashBIOS", "UseSafeMode", "EnforceSecureBoot", "FirmwareVerbosity", "BootMediaIndex"} {
		if v := wsman.FieldValue(f, k); v != "" {
			row(t, k, v)
		}
	}
	t.Flush()
}

func changeBootOrder(c *wsman.Client, source string) error {
	body := ""
	if source != "" {
		body = `<h:Source>` + wsman.RefBody("CIM_BootSourceSetting", "http://schemas.xmlsoap.org/ws/2004/08/addressing",
			"InstanceID", source) + `</h:Source>`
	}
	x, err := c.Invoke("CIM_BootConfigSetting", "ChangeBootOrder", wsman.Selectors{"InstanceID": bootConfigID}, body)
	if err != nil {
		return fmt.Errorf("ChangeBootOrder: %w", err)
	}
	if rv := wsman.ReturnValue(x); rv != 0 {
		return fmt.Errorf("ChangeBootOrder: ReturnValue %d", rv)
	}
	return nil
}

func setBootConfigRole(c *wsman.Client) error {
	body := `<h:BootConfigSetting>` + wsman.RefBody("CIM_BootConfigSetting", "http://schemas.xmlsoap.org/ws/2004/08/addressing",
		"InstanceID", bootConfigID) + `</h:BootConfigSetting><h:Role>1</h:Role>`
	x, err := c.Invoke("CIM_BootService", "SetBootConfigRole", nil, body)
	if err != nil {
		return fmt.Errorf("SetBootConfigRole: %w", err)
	}
	if rv := wsman.ReturnValue(x); rv != 0 {
		return fmt.Errorf("SetBootConfigRole: ReturnValue %d", rv)
	}
	return nil
}

// cmdBootdev sets a one-time boot override that AMT applies on the next
// AMT-initiated power on / cycle / reset. Optionally triggers that action.
func cmdBootdev(o opts, args []string) error {
	usage := usageError("bootdev [status] | bootdev pxe|disk|cdrom|ider|ider-floppy|bios|none [sol] [cycle|reset|on] | bootdev https <url> [timeout=SEC] [cycle|reset|on] [-n]")
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	cur, err := readBootSettings(c)
	if err != nil {
		return err
	}
	if len(args) == 0 || args[0] == "status" {
		return bootStatus(o, c, cur)
	}
	if args[0] == "https" {
		return bootHTTPS(o, c, cur, args[1:])
	}
	target := args[0]
	source, bios, ider, iderDev := "", false, false, "1" // 1 = CD, 0 = floppy
	switch target {
	case "pxe", "disk", "cdrom":
		source = bootSources[target]
	case "bios":
		bios = true
	case "ider":
		ider = true
	case "ider-floppy":
		ider, iderDev = true, "0"
	case "none":
	default:
		return usage
	}
	sol, action := false, ""
	for _, a := range args[1:] {
		switch a {
		case "sol":
			sol = true
		case "cycle", "reset", "on":
			action = a
		default:
			return usage
		}
	}
	set := map[string]string{
		"BIOSSetup": fmt.Sprint(bios), "BIOSPause": "false", "UseSOL": fmt.Sprint(sol),
		"UseIDER": fmt.Sprint(ider), "IDERBootDevice": map[bool]string{false: "0", true: iderDev}[ider], "UseSafeMode": "false", "ReflashBIOS": "false",
		"LockKeyboard": "false", "UserPasswordBypass": "false", "ConfigurationDataReset": "false",
	}
	// Read-only/status fields are not sent back.
	// Everything else is echoed back as read (the schema requires e.g.
	// RSEPassword and SecureErase on newer releases).
	omit := map[string]bool{"BIOSLastStatus": true, "OptionsCleared": true,
		"UEFIHTTPSBootEnabled": true, "WinREBootEnabled": true, "UEFILocalPBABootEnabled": true}
	if _, err := c.Put(bootSettingClass, wsman.Selectors{"InstanceID": bootSettingID},
		wsman.InstanceXML(bootSettingClass, cur, set, omit)); err != nil {
		return fmt.Errorf("put %s: %w", bootSettingClass, err)
	}
	if err := setBootConfigRole(c); err != nil {
		return err
	}
	if err := changeBootOrder(c, source); err != nil {
		return err
	}
	what := target
	if sol {
		what += " with BIOS output on SOL"
	}
	if action == "" {
		fmt.Printf("next boot: %s (applies only to the next AMT power on/cycle/reset)\n", what)
		return nil
	}
	if err := requestPower(c, powerActions[action]); err != nil {
		return err
	}
	fmt.Printf("next boot: %s; power %s requested\n", what, action)
	return nil
}

func boolArg(v string) (string, error) {
	switch strings.ToLower(v) {
	case "on", "true", "yes", "1":
		return "true", nil
	case "off", "false", "no", "0":
		return "false", nil
	}
	return "", fmt.Errorf("expected on/off, got %q", v)
}

// setBIOSOnSOL switches only UseSOL (BIOS/POST output on SOL for the next
// boot), keeping any boot device override. It reports whether it changed
// anything, so the caller can switch it back.
func setBIOSOnSOL(c *wsman.Client, on bool) (bool, error) {
	cur, err := readBootSettings(c)
	if err != nil {
		return false, err
	}
	want := fmt.Sprint(on)
	if wsman.FieldValue(cur, "UseSOL") == want {
		return false, nil
	}
	omit := map[string]bool{"BIOSLastStatus": true, "OptionsCleared": true,
		"UEFIHTTPSBootEnabled": true, "WinREBootEnabled": true, "UEFILocalPBABootEnabled": true}
	if _, err := c.Put(bootSettingClass, wsman.Selectors{"InstanceID": bootSettingID},
		wsman.InstanceXML(bootSettingClass, cur, map[string]string{"UseSOL": want}, omit)); err != nil {
		return false, fmt.Errorf("put %s: %w", bootSettingClass, err)
	}
	if on {
		if err := setBootConfigRole(c); err != nil {
			return true, err
		}
	}
	return true, nil
}
