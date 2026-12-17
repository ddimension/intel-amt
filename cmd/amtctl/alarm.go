package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"amtctl/internal/wsman"
)

const (
	alarmSvc   = "AMT_AlarmClockService"
	alarmOccur = "IPS_AlarmClockOccurrence"
	nsCommon   = "http://schemas.dmtf.org/wbem/wscim/1/common"
	nsIPS      = "http://intel.com/wbem/wscim/1/ips-schema/1/IPS_AlarmClockOccurrence"
)

var errAlarmUnsupported = errors.New("alarm clock occurrences (IPS_AlarmClockOccurrence) not supported on this AMT version (needs AMT 8+)")

// parseAlarmTime accepts YYYY-MM-DDTHH:MM[:SS] in local time.
func parseAlarmTime(s string) (time.Time, error) {
	for _, f := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(f, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid time %q, expected YYYY-MM-DDTHH:MM[:SS] (local time)", s)
}

// parseInterval parses "<n>d|h|m" into minutes.
func parseInterval(s string) (int, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("invalid interval %q, expected e.g. 1d, 12h or 30m", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	mul := map[byte]int{'d': 1440, 'h': 60, 'm': 1}[s[len(s)-1]]
	if err != nil || n < 0 || mul == 0 {
		return 0, fmt.Errorf("invalid interval %q, expected e.g. 1d, 12h or 30m", s)
	}
	return n * mul, nil
}

// cimInterval renders minutes as CIM interval PnDTnHnM.
func cimInterval(min int) string {
	return fmt.Sprintf("P%dDT%dH%dM", min/1440, min/60%24, min%60)
}

// alarmTemplateXML builds the AddAlarm input (AlarmTemplate).
func alarmTemplateXML(name string, start time.Time, intervalMin int, del bool) string {
	return `<h:AlarmTemplate xmlns:s="` + nsIPS + `">` +
		`<s:InstanceID>` + xmlEsc(name) + `</s:InstanceID>` +
		`<s:ElementName>` + xmlEsc(name) + `</s:ElementName>` +
		`<s:StartTime><p:Datetime xmlns:p="` + nsCommon + `">` + start.UTC().Format("2006-01-02T15:04:05Z") + `</p:Datetime></s:StartTime>` +
		`<s:Interval><p:Interval xmlns:p="` + nsCommon + `">` + cimInterval(intervalMin) + `</p:Interval></s:Interval>` +
		`<s:DeleteOnCompletion>` + strconv.FormatBool(del) + `</s:DeleteOnCompletion></h:AlarmTemplate>`
}

// parseCIMInterval turns PnDTnHnMnS into a short text.
func fmtCIMInterval(s string) string {
	if s == "" {
		return "-"
	}
	var parts []string
	num := ""
	date := true
	for _, r := range strings.TrimPrefix(s, "P") {
		switch {
		case r >= '0' && r <= '9':
			num += string(r)
		case r == 'T':
			date = false
		default:
			if n, _ := strconv.Atoi(num); n != 0 {
				u := string(r)
				if date && r == 'M' {
					u = "mo"
				}
				parts = append(parts, strconv.Itoa(n)+strings.ToLower(u))
			}
			num = ""
		}
	}
	if len(parts) == 0 {
		return "one-shot"
	}
	return strings.Join(parts, " ")
}

func localTime(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Local().Format("2006-01-02 15:04:05 MST")
	}
	return dash(s)
}

// cmdAlarm: alarm list | alarm add ... | alarm del ...
func cmdAlarm(o opts, args []string) error {
	usage := usageError("alarm list | alarm add <name> <YYYY-MM-DDTHH:MM[:SS]> [interval=<n>d|h|m] [keep] [-n] | alarm del <name> [-n]")
	if len(args) == 0 {
		return usage
	}
	var pos []string
	dry, keep, interval := false, false, "0m"
	for _, a := range args[1:] {
		switch {
		case a == "-n" || a == "--dry-run":
			dry = true
		case a == "keep":
			keep = true
		case strings.HasPrefix(a, "interval="):
			interval = strings.TrimPrefix(a, "interval=")
		case strings.HasPrefix(a, "-"):
			return usage
		default:
			pos = append(pos, a)
		}
	}
	switch args[0] {
	case "list":
		if len(pos) != 0 {
			return usage
		}
		return alarmList(o)
	case "add":
		if len(pos) != 2 {
			return usage
		}
		if n := pos[0]; n == "" || len(n) > 16 || strings.ContainsAny(n, "<>&\"' ") {
			return usageError("alarm add: name must be 1..16 characters without spaces or XML characters")
		}
		start, err := parseAlarmTime(pos[1])
		if err != nil {
			return err
		}
		min, err := parseInterval(interval)
		if err != nil {
			return err
		}
		return alarmAdd(o, pos[0], start, min, keep, dry)
	case "del":
		if len(pos) != 1 {
			return usage
		}
		return alarmDel(o, pos[0], dry)
	}
	return usage
}

func alarmList(o opts) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	occ, err := enumFields(c, alarmOccur)
	if err != nil {
		var se *wsman.StatusError
		if errors.As(err, &se) && strings.Contains(se.Body, "InvalidResourceURI") {
			// AMT 7: only the service with a single next-alarm time
			svc, serr := one(c, alarmSvc)
			if serr != nil {
				return serr
			}
			v := func(k string) string { return wsman.FieldValue(svc, k) }
			if o.json {
				return printJSON(map[string]string{"next_alarm_time": v("NextAMTAlarmTime"), "interval": v("AMTAlarmClockInterval")})
			}
			t := table()
			row(t, "Next alarm time", localTime(v("NextAMTAlarmTime")))
			row(t, "Interval", fmtCIMInterval(v("AMTAlarmClockInterval")))
			t.Flush()
			fmt.Println("(AMT 7: single alarm only, no named occurrences)")
			return nil
		}
		return err
	}
	if o.json {
		var out []map[string]string
		for _, a := range occ {
			v := func(k string) string { return wsman.FieldValue(a, k) }
			out = append(out, map[string]string{"name": v("InstanceID"), "start": v("StartTime.Datetime"),
				"interval": v("Interval.Interval"), "delete_on_completion": v("DeleteOnCompletion")})
		}
		return printJSON(out)
	}
	if len(occ) == 0 {
		fmt.Println("no alarms set")
		return nil
	}
	t := table()
	fmt.Fprintln(t, "NAME\tSTART (local)\tINTERVAL\tDELETE WHEN DONE")
	for _, a := range occ {
		v := func(k string) string { return wsman.FieldValue(a, k) }
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", v("InstanceID"), localTime(v("StartTime.Datetime")), fmtCIMInterval(v("Interval.Interval")), dash(v("DeleteOnCompletion")))
	}
	return t.Flush()
}

func alarmAdd(o opts, name string, start time.Time, min int, keep, dry bool) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	occ, err := enumFields(c, alarmOccur)
	if err != nil {
		var se *wsman.StatusError
		if errors.As(err, &se) && strings.Contains(se.Body, "InvalidResourceURI") {
			return errAlarmUnsupported
		}
		return err
	}
	for _, a := range occ {
		if wsman.FieldValue(a, "InstanceID") == name {
			return fmt.Errorf("alarm %q already exists (delete it first)", name)
		}
	}
	if !start.After(time.Now()) {
		return errors.New("alarm time is in the past")
	}
	del := min == 0 && !keep
	t := table()
	row(t, "Alarm", name)
	row(t, "Start", start.Format("2006-01-02 15:04:05 MST")+" ("+start.UTC().Format("15:04:05")+" UTC)")
	row(t, "Interval", fmtCIMInterval(cimInterval(min)))
	row(t, "Delete when done", strconv.FormatBool(del))
	t.Flush()
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	x, err := c.Invoke(alarmSvc, "AddAlarm", nil, alarmTemplateXML(name, start, min, del))
	if err != nil {
		return fmt.Errorf("AddAlarm: %w", err)
	}
	if rv := wsman.ReturnValue(x); rv != 0 {
		return fmt.Errorf("AddAlarm: ReturnValue %d", rv)
	}
	fmt.Println("alarm added")
	return nil
}

func alarmDel(o opts, name string, dry bool) error {
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	occ, err := enumFields(c, alarmOccur)
	if err != nil {
		var se *wsman.StatusError
		if errors.As(err, &se) && strings.Contains(se.Body, "InvalidResourceURI") {
			return errAlarmUnsupported
		}
		return err
	}
	found := false
	for _, a := range occ {
		found = found || wsman.FieldValue(a, "InstanceID") == name
	}
	if !found {
		return fmt.Errorf("no alarm named %q", name)
	}
	fmt.Printf("delete alarm %s\n", name)
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	if _, err := c.Delete(alarmOccur, wsman.Selectors{"InstanceID": name}); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	fmt.Println("deleted")
	return nil
}
