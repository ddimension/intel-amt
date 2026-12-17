package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"amtctl/internal/wsman"
)

const ocrHTTPSSource = "Intel(r) AMT: Force OCR UEFI HTTPS Boot"

// UEFI boot parameter types (One Click Recovery).
const (
	tlvURL         = 1
	tlvSyncRootCA  = 20
	tlvTimeout     = 30
	tlvHTTPUser    = 40
	tlvHTTPPass    = 41
	tlvIntelVendor = 0x8086
)

type tlvParam struct {
	typ   uint16
	value []byte
}

// encodeTLV builds the UefiBootParametersArray payload: per parameter
// vendor id (LE16, 0x8086), type (LE16), length (LE32), value.
func encodeTLV(ps []tlvParam) []byte {
	var b []byte
	for _, p := range ps {
		b = binary.LittleEndian.AppendUint16(b, tlvIntelVendor)
		b = binary.LittleEndian.AppendUint16(b, p.typ)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(p.value)))
		b = append(b, p.value...)
	}
	return b
}

// httpsBootParams builds the OCR parameters for an HTTPS URL as MeshCommander
// does: URL without credentials, sync root CA = 1, timeout, optional HTTP
// basic-auth user/password taken from the URL.
func httpsBootParams(rawURL string, timeout int) ([]tlvParam, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q", rawURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("the boot URL must start with https://")
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	u.User = nil
	full := u.String()
	if len(full) > 300 {
		return nil, errors.New("URL too long (max 300 characters)")
	}
	if timeout < 0 || timeout > 65535 {
		return nil, errors.New("timeout must be 0..65535 seconds")
	}
	if len(user) > 16 || len(pass) > 16 {
		return nil, errors.New("URL user name and password are limited to 16 characters")
	}
	to := binary.LittleEndian.AppendUint16(nil, uint16(timeout))
	ps := []tlvParam{{tlvURL, []byte(full)}, {tlvSyncRootCA, []byte{1}}, {tlvTimeout, to}}
	if user != "" {
		ps = append(ps, tlvParam{tlvHTTPUser, []byte(user)})
	}
	if pass != "" {
		ps = append(ps, tlvParam{tlvHTTPPass, []byte(pass)})
	}
	return ps, nil
}

// bootHTTPS: bootdev https <url> [timeout=SEC] [cycle|reset|on] [-n]
func bootHTTPS(o opts, c *wsman.Client, cur []wsman.Field, args []string) error {
	usage := usageError("bootdev https <https-url> [timeout=SEC] [cycle|reset|on] [-n]")
	if len(args) == 0 {
		return usage
	}
	rawURL, action, timeout, dry := args[0], "", 0, false
	for _, a := range args[1:] {
		switch {
		case a == "cycle" || a == "reset" || a == "on":
			action = a
		case a == "-n" || a == "--dry-run":
			dry = true
		case strings.HasPrefix(a, "timeout="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "timeout="))
			if err != nil {
				return usage
			}
			timeout = n
		default:
			return usage
		}
	}
	caps, err := one(c, "AMT_BootCapabilities")
	if err != nil || wsman.FieldValue(caps, "ForceUEFIHTTPSBoot") != "true" ||
		wsman.FieldValue(cur, "UEFIHTTPSBootEnabled") == "false" {
		return errors.New("UEFI HTTPS boot (One Click Recovery) not supported/enabled on this platform (AMT_BootCapabilities.ForceUEFIHTTPSBoot / BIOS setting)")
	}
	ps, err := httpsBootParams(rawURL, timeout)
	if err != nil {
		return err
	}
	shown := string(ps[0].value)
	fmt.Printf("HTTPS boot: %s (timeout %ds, %d parameters)\n", shown, timeout, len(ps))
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	// Insert the array before UefiBootNumberOfParams (schema order is alphabetical).
	var fields []wsman.Field
	for _, f := range cur {
		if f.Name == "UefiBootParametersArray" {
			continue
		}
		if f.Name == "UefiBootNumberOfParams" {
			fields = append(fields, wsman.Field{Name: "UefiBootParametersArray"})
		}
		fields = append(fields, f)
	}
	set := map[string]string{
		"UefiBootParametersArray": base64.StdEncoding.EncodeToString(encodeTLV(ps)), "UefiBootNumberOfParams": strconv.Itoa(len(ps)),
		"BootMediaIndex": "0", "BIOSSetup": "false", "BIOSPause": "false", "UseSOL": "false", "UseIDER": "false", "IDERBootDevice": "0",
		"UseSafeMode": "false", "ReflashBIOS": "false", "LockKeyboard": "false", "UserPasswordBypass": "false", "ConfigurationDataReset": "false",
	}
	omit := map[string]bool{"BIOSLastStatus": true, "OptionsCleared": true, "UEFIHTTPSBootEnabled": true,
		"WinREBootEnabled": true, "UEFILocalPBABootEnabled": true, "SecureBootControlEnabled": true, "BootguardStatus": true}
	// Some AMT versions need the boot order cleared first.
	if err := changeBootOrder(c, ""); err != nil {
		return err
	}
	if _, err := c.Put(bootSettingClass, wsman.Selectors{"InstanceID": bootSettingID},
		wsman.InstanceXML(bootSettingClass, fields, set, omit)); err != nil {
		return fmt.Errorf("put %s: %w", bootSettingClass, err)
	}
	if err := setBootConfigRole(c); err != nil {
		return err
	}
	if err := changeBootOrder(c, ocrHTTPSSource); err != nil {
		return err
	}
	if action == "" {
		fmt.Println("next boot: https (applies only to the next AMT power on/cycle/reset)")
		return nil
	}
	if err := requestPower(c, powerActions[action]); err != nil {
		return err
	}
	fmt.Printf("next boot: https; power %s requested\n", action)
	return nil
}
