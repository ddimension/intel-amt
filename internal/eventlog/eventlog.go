// Package eventlog decodes AMT_MessageLog records (ported from MeshCommander).
package eventlog

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"
)

// Event is one decoded 21-byte AMT event log record.
type Event struct {
	Time            time.Time `json:"time"`
	DeviceAddress   int       `json:"device_address"`
	EventSensorType int       `json:"sensor_type"`
	EventType       int       `json:"event_type"`
	EventOffset     int       `json:"event_offset"`
	EventSourceType int       `json:"source_type"`
	EventSeverity   int       `json:"severity_code"`
	Severity        string    `json:"severity"`
	SensorNumber    int       `json:"sensor_number"`
	Entity          string    `json:"entity"`
	EntityCode      int       `json:"entity_code"`
	EntityInstance  int       `json:"entity_instance"`
	EventData       [8]byte   `json:"-"`
	Description     string    `json:"description"`
}

var watchdogStates = map[byte]string{1: "Not Started", 2: "Stopped", 4: "Running", 8: "Expired", 16: "Suspended"}

var ocrProgress = []string{"Boot parameters received from CSME", "CSME Boot Option % added successfully", "HTTPS URI name resolved", "HTTPS connected successfully", "HTTPSBoot download is completed", "Attempt to boot", "Exit boot services"}
var ocrError = []string{"", "No network connection available", "Name resolution of URI failed", "Connect to URI failed", "OEM app not found at local URI", "HTTPS TLS Auth failed", "HTTPS Digest Auth failed", "Verified boot failed (bad image)", "HTTPS Boot File not found"}
var ocrSource = map[byte]string{1: "", 2: "HTTPS", 4: "Local PBA", 8: "WinRE"}

// SeverityName maps the PET severity code.
func SeverityName(s int) string {
	switch s {
	case 0x01:
		return "monitor"
	case 0x02:
		return "information"
	case 0x04:
		return "ok"
	case 0x08:
		return "non-critical"
	case 0x10:
		return "critical"
	case 0x20:
		return "non-recoverable"
	}
	return fmt.Sprintf("0x%02x", s)
}

func idx(t []string, i byte) string {
	if int(i) < len(t) {
		return t[i]
	}
	return fmt.Sprintf("unknown (%d)", i)
}

// ParseRecord decodes one base64 record. ok=false for empty/invalid slots.
func ParseRecord(b64 string) (Event, bool) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) < 21 {
		return Event{}, false
	}
	ts := binary.LittleEndian.Uint32(b)
	if ts == 0 || ts == 0xFFFFFFFF {
		return Event{}, false
	}
	e := Event{
		Time: time.Unix(int64(ts), 0), DeviceAddress: int(b[4]), EventSensorType: int(b[5]),
		EventType: int(b[6]), EventOffset: int(b[7]), EventSourceType: int(b[8]), EventSeverity: int(b[9]),
		SensorNumber: int(b[10]), EntityCode: int(b[11]), EntityInstance: int(b[12]),
	}
	copy(e.EventData[:], b[13:21])
	e.Severity = SeverityName(e.EventSeverity)
	e.Entity = "Unknown"
	if e.EntityCode < len(entityTypes) {
		e.Entity = entityTypes[e.EntityCode]
	}
	e.Description = Describe(byte(e.EventSensorType), byte(e.EventOffset), e.EventData)
	return e, true
}

// Describe is MeshCommander's _GetEventDetailStr.
func Describe(sensor, offset byte, d [8]byte) string {
	switch sensor {
	case 15:
		if d[0] == 235 {
			return "Invalid Data"
		}
		switch offset {
		case 0:
			return idx(firmwareError, d[1])
		case 3:
			if d[0] == 170 && d[1] == 48 {
				return "One Click Recovery: " + idx(ocrError, d[2])
			} else if d[0] == 170 && d[1] == 64 {
				switch d[2] {
				case 1:
					return "Got an error erasing Device SSD"
				case 2:
					return "Erasing Device TPM is not supported"
				case 3:
					return "Reached Max Counter"
				}
				return "Secure erase error"
			}
			return "OEM Specific Firmware Error event"
		case 5:
			if d[0] == 170 && d[1] == 48 {
				if d[2] == 1 {
					return fmt.Sprintf("One Click Recovery: CSME Boot Option %d:%s added successfully", d[3], ocrSource[d[3]])
				} else if d[2] < 7 {
					return "One Click Recovery: " + ocrProgress[d[2]]
				}
				return fmt.Sprintf("One Click Recovery: Unknown progress event %d", d[2])
			} else if d[0] == 170 && d[1] == 64 {
				names := map[byte]string{2: "SSD", 3: "TPM", 5: "BIOS Reload of Golden Config"}
				switch d[2] {
				case 1:
					if n, ok := names[d[3]]; ok {
						return "Started erasing Device " + n
					}
				case 2:
					if n, ok := names[d[3]]; ok {
						return "Erasing Device " + n + " ended successfully"
					}
				case 3:
					return "Beginning Platform Erase"
				case 4:
					return "Clear Reserved Parameters"
				case 5:
					return "All setting decremented"
				}
				return "Secure erase progress event"
			}
			return "OEM Specific Firmware Progress event"
		}
		return idx(firmwareProgress, d[1])
	case 18:
		if d[0] == 170 {
			return fmt.Sprintf("Agent watchdog %02x%02x%02x%02x-%02x%02x-... changed to %s",
				d[4], d[3], d[2], d[1], d[6], d[5], watchdogStates[d[7]])
		}
	case 5:
		if offset == 0 {
			return "Case intrusion"
		}
	case 36:
		handle := uint32(d[1])<<24 | uint32(d[2])<<16 | uint32(d[3])<<8 | uint32(d[4])
		nic := fmt.Sprintf("#%d", d[0])
		if d[0] == 0xAA {
			nic = "wired"
		}
		switch handle {
		case 4294967293:
			return "All received packet filter was matched on " + nic + " interface."
		case 4294967292:
			return "All outbound packet filter was matched on " + nic + " interface."
		case 4294967290:
			return "Spoofed packet filter was matched on " + nic + " interface."
		}
		return fmt.Sprintf("Filter %d was matched on %s interface.", handle, nic)
	case 6:
		return fmt.Sprintf("Authentication failed %d times. The system may be under attack.", int(d[1])+int(d[2])<<8)
	case 30:
		return "No bootable media"
	case 32:
		return "Operating system lockup or power interrupt"
	case 35:
		if d[0] == 64 {
			return "BIOS POST (Power On Self-Test) Watchdog Timeout."
		}
		return "System boot failure"
	case 37:
		return "System firmware started (at least one CPU is properly executing)."
	}
	if sensor == 192 {
		if offset == 0 && d[0] == 170 && d[1] == 48 {
			switch d[2] {
			case 0:
				return "A remote Serial Over LAN session was established."
			case 1:
				return "Remote Serial Over LAN session finished. User control was restored."
			case 2:
				return "A remote IDE-Redirection session was established."
			case 3:
				return "Remote IDE-Redirection session finished. User control was restored."
			}
		}
		switch d[2] {
		case 0:
			return "Security policy invoked. Some or all network traffic (TX) was stopped."
		case 2:
			return "Security policy invoked. Some or all network traffic (RX) was stopped."
		}
		return "Security policy invoked."
	}
	if sensor == 193 {
		switch {
		case d[0] == 0xAA && d[1] == 0x30 && d[2] == 0 && d[3] == 0:
			return "User request for remote connection."
		case d[0] == 0xAA && d[1] == 0x20 && d[2] == 3 && d[3] == 1:
			return "EAC error: attempt to get posture while NAC in Intel AMT is disabled."
		case d[0] == 0xAA && d[1] == 0x20 && d[2] == 4 && d[3] == 0:
			return "HWA Error: general error"
		}
	}
	return fmt.Sprintf("Unknown Sensor Type #%d", sensor)
}
