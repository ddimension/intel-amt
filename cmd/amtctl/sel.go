package main

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"amtctl/internal/eventlog"
	"amtctl/internal/wsman"
)

const logClass = "AMT_MessageLog"

// readEventLog fetches all records (oldest first).
func readEventLog(o opts) ([]eventlog.Event, error) {
	c, err := wsmanClient(o)
	if err != nil {
		return nil, err
	}
	x, err := c.Invoke(logClass, "PositionToFirstRecord", nil, "")
	if err != nil {
		return nil, fmt.Errorf("PositionToFirstRecord: %w", err)
	}
	if rv := wsman.ReturnValue(x); rv != 0 {
		return nil, fmt.Errorf("PositionToFirstRecord: ReturnValue %d", rv)
	}
	iter := wsman.FindText(x, "IterationIdentifier")
	var evs []eventlog.Event
	for i := 0; i < 1000; i++ {
		x, err = c.Invoke(logClass, "GetRecords", nil,
			"<h:IterationIdentifier>"+iter+"</h:IterationIdentifier><h:MaxReadRecords>390</h:MaxReadRecords>")
		if err != nil {
			return evs, fmt.Errorf("GetRecords: %w", err)
		}
		if rv := wsman.ReturnValue(x); rv != 0 {
			return evs, fmt.Errorf("GetRecords: ReturnValue %d", rv)
		}
		_, insts := wsman.Instances(x)
		for _, in := range insts {
			for _, f := range in {
				if f.Name == "RecordArray" {
					if e, ok := eventlog.ParseRecord(f.Value); ok {
						evs = append(evs, e)
					}
				}
			}
		}
		if wsman.FindText(x, "NoMoreRecords") != "false" {
			break
		}
		// the response names the iterator position for the next call
		if n := wsman.FindText(x, "IterationIdentifier"); n != "" {
			iter = n
		}
	}
	return chronological(evs), nil
}

// chronological orders records oldest first. AMT 12 delivers the newest
// record first, AMT 7 the oldest; records of the same second keep AMT's
// relative order.
func chronological(evs []eventlog.Event) []eventlog.Event {
	if len(evs) > 1 && evs[0].Time.After(evs[len(evs)-1].Time) {
		slices.Reverse(evs)
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Time.Before(evs[j].Time) })
	return evs
}

var overwritePolicies = map[string]string{"0": "unknown", "2": "wraps when full", "7": "never overwrites", "32768": "DMTF reserved"}

// cmdSEL: sel list [-n N] | sel info
func cmdSEL(o opts, args []string) error {
	usage := usageError("sel list [-n N] | sel info")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "info":
		if len(args) != 1 {
			return usage
		}
		c, err := wsmanClient(o)
		if err != nil {
			return err
		}
		l, err := one(c, logClass)
		if err != nil {
			return err
		}
		v := func(k string) string { return wsman.FieldValue(l, k) }
		pol := v("OverwritePolicy")
		if n, ok := overwritePolicies[pol]; ok {
			pol += " (" + n + ")"
		}
		if o.json {
			return printJSON(map[string]string{"entries": v("CurrentNumberOfRecords"), "max_entries": v("MaxNumberOfRecords"),
				"overwrite_policy": v("OverwritePolicy"), "enabled_state": v("EnabledState"), "time_of_last_change": v("TimeOfLastChange")})
		}
		t := table()
		row(t, "Entries", dash(v("CurrentNumberOfRecords")))
		row(t, "Max entries", dash(v("MaxNumberOfRecords")))
		row(t, "Overwrite policy", dash(pol))
		row(t, "Enabled state", dash(v("EnabledState")))
		return t.Flush()
	case "list":
		last := 0
		rest := args[1:]
		for len(rest) > 0 {
			if rest[0] == "-n" && len(rest) > 1 {
				n, err := strconv.Atoi(rest[1])
				if err != nil || n < 1 {
					return usage
				}
				last, rest = n, rest[2:]
			} else {
				return usage
			}
		}
		evs, err := readEventLog(o)
		if err != nil {
			return err
		}
		base := 0 // index offset: entries are numbered 1 = oldest
		if last > 0 && len(evs) > last {
			base = len(evs) - last
			evs = evs[base:]
		}
		total := len(evs)
		if o.json {
			out := make([]eventlog.Event, 0, total)
			for i := total - 1; i >= 0; i-- {
				out = append(out, evs[i])
			}
			return printJSON(out)
		}
		t := table()
		for i := total - 1; i >= 0; i-- {
			e := evs[i]
			fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\n", base+i+1, e.Time.Format("2006-01-02 15:04:05"), e.Severity, strings.TrimSpace(e.Entity), e.Description)
		}
		return t.Flush()
	}
	return usage
}
