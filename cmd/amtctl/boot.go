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
	usage := usageError("bootdev [pxe|disk|cdrom|bios|none] [sol] [cycle|reset|on]")
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	cur, err := readBootSettings(c)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		if o.json {
			return printJSON(fieldsMap(cur))
		}
		printBootSettings(cur)
		return nil
	}
	target := args[0]
	source, bios := "", false
	switch target {
	case "pxe", "disk", "cdrom":
		source = bootSources[target]
	case "bios":
		bios = true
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
		"UseIDER": "false", "IDERBootDevice": "0", "UseSafeMode": "false", "ReflashBIOS": "false",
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
