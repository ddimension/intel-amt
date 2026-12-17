package main

import (
	"fmt"
	"strconv"
	"time"

	"amtctl/internal/wsman"
)

const timeSvc = "AMT_TimeSynchronizationService"

// amtTime reads AMT's clock (Ta0, unix seconds) and the local clock right after.
func amtTime(c *wsman.Client) (ta0 int64, tm1 int64, err error) {
	x, err := c.Invoke(timeSvc, "GetLowAccuracyTimeSynch", nil, "")
	if err != nil {
		return 0, 0, fmt.Errorf("GetLowAccuracyTimeSynch: %w", err)
	}
	tm1 = time.Now().Unix()
	if rv := wsman.ReturnValue(x); rv != 0 {
		return 0, 0, fmt.Errorf("GetLowAccuracyTimeSynch: ReturnValue %d", rv)
	}
	ta0, err = strconv.ParseInt(wsman.FindText(x, "Ta0"), 10, 64)
	return ta0, tm1, err
}

func fmtDrift(d int64) string {
	switch {
	case d == 0:
		return "0 s"
	case d > 0:
		return fmt.Sprintf("AMT is %s ahead", (time.Duration(d) * time.Second))
	}
	return fmt.Sprintf("AMT is %s behind", (time.Duration(-d) * time.Second))
}

// cmdTime: time [status] | time sync [-n]
func cmdTime(o opts, args []string) error {
	usage := usageError("time [status] | time sync [-n]")
	if len(args) == 0 {
		args = []string{"status"}
	}
	dry := false
	if args[0] == "sync" {
		for _, a := range args[1:] {
			if a != "-n" && a != "--dry-run" {
				return usage
			}
			dry = true
		}
	} else if args[0] != "status" || len(args) > 1 {
		return usage
	}
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	svc, _ := one(c, timeSvc)
	ta0, tm1, err := amtTime(c)
	if err != nil {
		return err
	}
	drift := ta0 - tm1
	amt := time.Unix(ta0, 0)
	srcNames := map[string]string{"0": "unknown/not set by configuration software", "1": "set to UTC by configuration software"}
	if args[0] == "status" {
		if o.json {
			return printJSON(map[string]any{"amt_time": amt.UTC().Format(time.RFC3339), "local_time": time.Unix(tm1, 0).UTC().Format(time.RFC3339),
				"drift_seconds": drift, "local_time_sync_enabled": wsman.FieldValue(svc, "LocalTimeSyncEnabled"), "time_source": wsman.FieldValue(svc, "TimeSource")})
		}
		t := table()
		row(t, "AMT time", amt.UTC().Format("2006-01-02 15:04:05 UTC")+"  ("+amt.Local().Format("15:04:05 MST")+")")
		row(t, "Local time", time.Unix(tm1, 0).Format("2006-01-02 15:04:05 MST"))
		row(t, "Drift", fmtDrift(drift))
		if v := wsman.FieldValue(svc, "LocalTimeSyncEnabled"); v != "" {
			// 0 = default true, 1 = configured true, 2 = false ($$OsAdmin may set the clock unless 2)
			row(t, "Local time sync", map[string]string{"0": "allowed (default)", "1": "allowed (configured)", "2": "not allowed"}[v]+" ("+v+")")
		}
		if v := wsman.FieldValue(svc, "TimeSource"); v != "" {
			n := srcNames[v]
			row(t, "Time source", v+" ("+dash(n)+")")
		}
		return t.Flush()
	}
	fmt.Printf("AMT time %s, local time %s, drift: %s\n", amt.UTC().Format("2006-01-02 15:04:05 UTC"),
		time.Unix(tm1, 0).UTC().Format("15:04:05 UTC"), fmtDrift(drift))
	fmt.Printf("SetHighAccuracyTimeSynch Ta0=%d Tm1=%d Tm2=%d\n", ta0, tm1, tm1)
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	tm2 := time.Now().Unix()
	x, err := c.Invoke(timeSvc, "SetHighAccuracyTimeSynch", nil,
		fmt.Sprintf("<h:Ta0>%d</h:Ta0><h:Tm1>%d</h:Tm1><h:Tm2>%d</h:Tm2>", ta0, tm1, tm2))
	if err != nil {
		return fmt.Errorf("SetHighAccuracyTimeSynch: %w", err)
	}
	if rv := wsman.ReturnValue(x); rv != 0 {
		return fmt.Errorf("SetHighAccuracyTimeSynch: ReturnValue %d", rv)
	}
	ta0, tm1, err = amtTime(c)
	if err != nil {
		return err
	}
	fmt.Printf("applied. drift now: %s\n", fmtDrift(ta0-tm1))
	return nil
}
