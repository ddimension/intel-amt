package main

import (
	"fmt"
	"strconv"

	"amtctl/internal/wsman"
)

const redirClass = "AMT_RedirectionService"

var redirSel = wsman.Selectors{
	"CreationClassName":       redirClass,
	"Name":                    "Intel(r) AMT Redirection Service",
	"SystemCreationClassName": "CIM_ComputerSystem",
	"SystemName":              "Intel(r) AMT",
}

// setRedirection switches SOL, IDE-R/USB-R (EnabledState 32768 + 1·IDER +
// 2·SOL) and the redirection listener (ports 16994/16995). nil = unchanged.
func setRedirection(o opts, sol, ider, listener *bool, dry bool) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	rs, err := one(c, redirClass)
	if err != nil {
		return err
	}
	cur, err := strconv.Atoi(wsman.FieldValue(rs, "EnabledState"))
	if err != nil || cur < 32768 || cur > 32771 {
		return fmt.Errorf("unexpected redirection state %q", wsman.FieldValue(rs, "EnabledState"))
	}
	curSOL, curIDER := cur&2 != 0, cur&1 != 0
	newSOL, newIDER := curSOL, curIDER
	if sol != nil {
		newSOL = *sol
	}
	if ider != nil {
		newIDER = *ider
	}
	state := 32768
	if newIDER {
		state++
	}
	if newSOL {
		state += 2
	}
	curL := wsman.FieldValue(rs, "ListenerEnabled") == "true"
	newL := curL
	if listener != nil {
		newL = *listener
	}
	t := table()
	row(t, "Redirection", fmt.Sprintf("%s (%d) -> %s (%d)", redirStateNames[strconv.Itoa(cur)], cur, redirStateNames[strconv.Itoa(state)], state))
	row(t, "Listener (16994/16995)", fmt.Sprintf("%t -> %t", curL, newL))
	t.Flush()
	if state == cur && newL == curL {
		fmt.Println("nothing to change")
		return nil
	}
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	if newL != curL {
		set := map[string]string{"ListenerEnabled": strconv.FormatBool(newL)}
		if _, err := c.Put(redirClass, redirSel, wsman.InstanceXML(redirClass, rs, set, nil)); err != nil {
			return fmt.Errorf("put %s: %w", redirClass, err)
		}
	}
	if state != cur {
		x, err := c.Invoke(redirClass, "RequestStateChange", redirSel, fmt.Sprintf("<h:RequestedState>%d</h:RequestedState>", state))
		if err != nil {
			return err
		}
		if rv := wsman.ReturnValue(x); rv != 0 {
			return fmt.Errorf("RequestStateChange(%d): ReturnValue %d", state, rv)
		}
	}
	rs, err = one(c, redirClass)
	if err != nil {
		return err
	}
	st := wsman.FieldValue(rs, "EnabledState")
	fmt.Printf("applied: %s (%s), listener %s\n", redirStateNames[st], st, wsman.FieldValue(rs, "ListenerEnabled"))
	return nil
}

// redirSwitch parses "enable|disable [-n]" or "listener on|off [-n]".
func redirSwitch(o opts, what string, args []string) error {
	usage := usageError(what + " enable|disable [-n] | " + what + " listener on|off [-n]")
	dry := false
	var rest []string
	for _, a := range args {
		if a == "-n" || a == "--dry-run" {
			dry = true
		} else {
			rest = append(rest, a)
		}
	}
	on, off := true, false
	switch {
	case len(rest) == 1 && (rest[0] == "enable" || rest[0] == "disable"):
		v := &on
		if rest[0] == "disable" {
			v = &off
		}
		if what == "sol" {
			return setRedirection(o, v, nil, nil, dry)
		}
		return setRedirection(o, nil, v, nil, dry)
	case len(rest) == 2 && rest[0] == "listener" && (rest[1] == "on" || rest[1] == "off"):
		v := &on
		if rest[1] == "off" {
			v = &off
		}
		return setRedirection(o, nil, nil, v, dry)
	}
	return usage
}
