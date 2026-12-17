package main

import (
	"errors"
	"fmt"

	"amtctl/internal/wsman"
)

var powerStateNames = map[string]string{
	"2": "on (S0)", "3": "sleep light", "4": "sleep deep (S3)", "5": "power cycle (off soft)",
	"6": "off hard", "7": "hibernate (S4)", "8": "off soft (S5)", "9": "power cycle (off hard)",
	"10": "master bus reset", "11": "diagnostic interrupt (NMI)", "12": "off soft graceful",
	"13": "off hard graceful", "14": "master bus reset graceful",
	"15": "power cycle (off soft graceful)", "16": "power cycle (off hard graceful)",
}

var powerActions = map[string]int{"on": 2, "off": 8, "cycle": 5, "reset": 10, "nmi": 11}

var powerReturn = map[int]string{
	1: "not supported", 2: "unknown error", 3: "timeout", 4: "failed", 5: "invalid parameter",
	6: "in use", 0x1000: "method parameters checked - job started",
}

func powerState(c *wsman.Client) (string, error) {
	f, err := enumFields(c, "CIM_AssociatedPowerManagementService")
	if err != nil {
		return "", err
	}
	if len(f) == 0 {
		return "", errors.New("no power management service found")
	}
	return wsman.FieldValue(f[0], "PowerState"), nil
}

// requestPower invokes CIM_PowerManagementService.RequestPowerStateChange.
func requestPower(c *wsman.Client, state int) error {
	body := fmt.Sprintf(`<h:PowerState>%d</h:PowerState><h:ManagedElement>%s</h:ManagedElement>`, state,
		wsman.RefBody("CIM_ComputerSystem", "http://schemas.xmlsoap.org/ws/2004/08/addressing",
			"CreationClassName", "CIM_ComputerSystem", "Name", "ManagedSystem"))
	x, err := c.Invoke("CIM_PowerManagementService", "RequestPowerStateChange", nil, body)
	if err != nil {
		return err
	}
	if rv := wsman.ReturnValue(x); rv != 0 {
		return fmt.Errorf("RequestPowerStateChange(%d): ReturnValue %d (%s)", state, rv, powerReturn[rv])
	}
	return nil
}

func cmdPower(o opts, args []string) error {
	if len(args) == 0 {
		return usageError("power status|on|off|cycle|reset|nmi [-f]")
	}
	force := len(args) > 1 && args[1] == "-f"
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	if args[0] == "status" {
		st, err := powerState(c)
		if err != nil {
			return err
		}
		if o.json {
			return printJSON(map[string]string{"power_state": st, "name": powerStateNames[st]})
		}
		fmt.Printf("Power State : %s (%s)\n", dash(powerStateNames[st]), st)
		return nil
	}
	state, ok := powerActions[args[0]]
	if !ok {
		return usageError("power: unknown action " + args[0])
	}
	if o.host == "" && args[0] == "off" && !force {
		return errors.New("power off via the local ME switches off this very host and it cannot be switched on locally again; use -f to confirm, or -H from another machine")
	}
	if err := requestPower(c, state); err != nil {
		return err
	}
	fmt.Printf("power %s requested\n", args[0])
	return nil
}
