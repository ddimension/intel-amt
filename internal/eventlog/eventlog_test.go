package eventlog

import (
	"encoding/base64"
	"strings"
	"testing"
)

func rec(ts uint32, sensor, offset, sev, entity byte, data [8]byte) string {
	b := []byte{byte(ts), byte(ts >> 8), byte(ts >> 16), byte(ts >> 24), 0x20, sensor, 0x6f, offset, 0, sev, 1, entity, 0}
	b = append(b, data[:]...)
	return base64.StdEncoding.EncodeToString(b)
}

func TestParse(t *testing.T) {
	e, ok := ParseRecord(rec(1700000000, 37, 0, 2, 34, [8]byte{}))
	if !ok || e.Time.Unix() != 1700000000 || e.Severity != "information" || e.Entity != "BIOS" || !strings.HasPrefix(e.Description, "System firmware started") {
		t.Fatalf("%+v ok=%v", e, ok)
	}
	if _, ok := ParseRecord(rec(0, 37, 0, 2, 0, [8]byte{})); ok {
		t.Fatal("ts 0 must be skipped")
	}
	if _, ok := ParseRecord(rec(0xFFFFFFFF, 37, 0, 2, 0, [8]byte{})); ok {
		t.Fatal("ts max must be skipped")
	}
	if _, ok := ParseRecord("!!"); ok {
		t.Fatal("bad base64")
	}
}

func TestDescribe(t *testing.T) {
	cases := []struct {
		s, o byte
		d    [8]byte
		want string
	}{
		{15, 0, [8]byte{0, 1}, "No system memory is physically installed in the system."},
		{15, 5, [8]byte{170, 48, 3}, "One Click Recovery: HTTPS connected successfully"},
		{15, 5, [8]byte{170, 48, 1, 2}, "One Click Recovery: CSME Boot Option 2:HTTPS added successfully"},
		{15, 3, [8]byte{170, 48, 5}, "One Click Recovery: HTTPS TLS Auth failed"},
		{18, 0, [8]byte{170, 4, 3, 2, 1, 6, 5, 8}, "Agent watchdog 01020304-0506-... changed to Expired"},
		{6, 0, [8]byte{0, 3, 1}, "Authentication failed 259 times. The system may be under attack."},
		{36, 0, [8]byte{0xAA, 0xFF, 0xFF, 0xFF, 0xFD}, "All received packet filter was matched on wired interface."},
		{192, 0, [8]byte{170, 48, 0}, "A remote Serial Over LAN session was established."},
		{99, 0, [8]byte{}, "Unknown Sensor Type #99"},
	}
	for _, c := range cases {
		if got := Describe(c.s, c.o, c.d); got != c.want {
			t.Errorf("sensor %d: %q want %q", c.s, got, c.want)
		}
	}
}
