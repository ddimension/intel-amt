package main

import (
	"strings"
	"testing"
	"time"
)

func TestAlarm(t *testing.T) {
	if m, err := parseInterval("2d"); err != nil || m != 2880 {
		t.Fatal(m, err)
	}
	if _, err := parseInterval("5x"); err == nil {
		t.Fatal("bad unit accepted")
	}
	if got := cimInterval(1500); got != "P1DT1H0M" {
		t.Fatal(got)
	}
	if got := fmtCIMInterval("P1DT1H30M"); got != "1d 1h 30m" {
		t.Fatal(got)
	}
	st := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	x := alarmTemplateXML("wake", st, 0, true)
	for _, w := range []string{"<s:InstanceID>wake</s:InstanceID>", ">2030-01-02T03:04:05Z</p:Datetime>", ">P0DT0H0M</p:Interval>", "<s:DeleteOnCompletion>true<"} {
		if !strings.Contains(x, w) {
			t.Errorf("missing %s in %s", w, x)
		}
	}
	if _, err := parseAlarmTime("2030-01-02T03:04"); err != nil {
		t.Fatal(err)
	}
}
