// Package fwsts reads and decodes the ME firmware status registers that the
// Linux mei driver exposes in sysfs. No ME communication is needed.
package fwsts

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Info is what sysfs knows about one MEI device.
type Info struct {
	Device     string   `json:"device"`
	FWVersions []string `json:"fw_versions"`
	HFSTS      []uint32 `json:"hfsts"`
	HFSTS1     *HFSTS1  `json:"hfsts1,omitempty"`
}

// HFSTS1 is the decoded first host firmware status register.
type HFSTS1 struct {
	WorkingState      string `json:"working_state"`
	ManufacturingMode bool   `json:"manufacturing_mode"`
	FPTBad            bool   `json:"fpt_bad"`
	OperationState    uint32 `json:"operation_state"`
	InitComplete      bool   `json:"init_complete"`
	UpdateInProgress  bool   `json:"update_in_progress"`
	ErrorCode         string `json:"error_code"`
	OperationMode     string `json:"operation_mode"`
}

func name(v uint32, m map[uint32]string) string {
	if s, ok := m[v]; ok {
		return s
	}
	return fmt.Sprintf("unknown (%d)", v)
}

// DecodeHFSTS1 decodes the register (layout common to ME 6 .. 12+).
func DecodeHFSTS1(v uint32) HFSTS1 {
	return HFSTS1{
		WorkingState: name(v&0xf, map[uint32]string{
			0: "Reset", 1: "Initializing", 2: "Recovery", 3: "Test",
			4: "Disabled", 5: "Normal", 6: "Disable Wait", 7: "Transition", 8: "Invalid CPU",
		}),
		ManufacturingMode: v&(1<<4) != 0,
		FPTBad:            v&(1<<5) != 0,
		OperationState:    (v >> 6) & 7,
		InitComplete:      v&(1<<9) != 0,
		UpdateInProgress:  v&(1<<11) != 0,
		ErrorCode: name((v>>12)&0xf, map[uint32]string{
			0: "No Error", 1: "Uncategorized Failure", 2: "Disabled", 3: "Image Failure", 4: "Debug Failure",
		}),
		OperationMode: name((v>>16)&0xf, map[uint32]string{
			0: "Normal", 2: "Debug", 3: "Soft Temporary Disable",
			4: "Security Override (jumper)", 5: "Security Override (MEI message)", 6: "Enhanced Debug",
		}),
	}
}

func lines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

// Read collects sysfs data for dev (e.g. /dev/mei0).
func Read(dev string) (Info, error) {
	base := filepath.Join("/sys/class/mei", filepath.Base(dev))
	info := Info{Device: dev}
	fv, err := lines(filepath.Join(base, "fw_ver"))
	if err != nil {
		return info, err
	}
	for _, l := range fv {
		// Format "<platform>:<maj>.<min>.<hotfix>.<build>"; skip zero entries.
		if i := strings.IndexByte(l, ':'); i >= 0 {
			l = l[i+1:]
		}
		if l != "0.0.0.0" && !slices.Contains(info.FWVersions, l) {
			info.FWVersions = append(info.FWVersions, l)
		}
	}
	st, err := lines(filepath.Join(base, "fw_status"))
	if err != nil {
		return info, err
	}
	for _, l := range st {
		v, err := strconv.ParseUint(l, 16, 32)
		if err != nil {
			return info, fmt.Errorf("fw_status: %w", err)
		}
		info.HFSTS = append(info.HFSTS, uint32(v))
	}
	if len(info.HFSTS) > 0 {
		h := DecodeHFSTS1(info.HFSTS[0])
		info.HFSTS1 = &h
	}
	return info, nil
}
