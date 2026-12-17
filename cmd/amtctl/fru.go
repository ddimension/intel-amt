package main

import (
	"fmt"
	"strconv"
	"strings"

	"amtctl/internal/wsman"
)

var memTypes = []string{"Unknown", "Other", "DRAM", "Synchronous DRAM", "Cache DRAM", "EDO", "EDRAM", "VRAM", "SRAM", "RAM", "ROM", "Flash", "EEPROM", "FEPROM", "EPROM", "CDRAM", "3DRAM", "SDRAM", "SGRAM", "RDRAM", "DDR", "DDR-2", "BRAM", "FB-DIMM", "DDR3", "FBD2", "DDR4", "LPDDR", "LPDDR2", "LPDDR3", "LPDDR4"}
var memForm = []string{"", "Other", "Unknown", "SIMM", "SIP", "Chip", "DIP", "ZIP", "Proprietary Card", "DIMM", "TSOP", "Row of chips", "RIMM", "SODIMM", "SRIMM", "FB-DIM"}
var cpuStatus = []string{"Unknown", "Enabled", "Disabled by user", "Disabled by BIOS (POST error)", "Idle", "Other"}

func enumName(tbl []string, v string, extra map[int]string) string {
	n, err := strconv.Atoi(v)
	if err != nil {
		return v
	}
	if s, ok := extra[n]; ok {
		return s
	}
	if n >= 0 && n < len(tbl) && tbl[n] != "" {
		return tbl[n]
	}
	return v
}

// guidFromHex turns CIM PlatformGUID hex (32 chars) into the usual dashed form.
func guidFromHex(h string) string {
	h = strings.ToLower(h)
	if len(h) != 32 {
		return h
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

type fruSection struct {
	Title string
	Rows  [][2]string
}

// cmdFRU prints the hardware inventory (gathered by the BIOS at boot).
func cmdFRU(o opts, args []string) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "print" {
		return usageError("fru [print]")
	}
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	var skipped []string
	get := func(class string) [][]wsman.Field {
		f, err := enumFields(c, class)
		if err != nil {
			skipped = append(skipped, class+": "+err.Error())
			return nil
		}
		return f
	}
	val := func(f []wsman.Field, k string) string { return wsman.FieldValue(f, k) }
	first := func(fs [][]wsman.Field) []wsman.Field {
		if len(fs) > 0 {
			return fs[0]
		}
		return nil
	}
	var secs []fruSection
	add := func(title string, rows ...[2]string) {
		var r [][2]string
		for _, x := range rows {
			if x[1] != "" {
				r = append(r, x)
			}
		}
		if len(r) > 0 {
			secs = append(secs, fruSection{title, r})
		}
	}
	kv := func(k, v string) [2]string { return [2]string{k, v} }

	pkg := first(get("CIM_ComputerSystemPackage"))
	ch := first(get("CIM_Chassis"))
	add("Platform", kv("Manufacturer", val(ch, "Manufacturer")), kv("Model", val(ch, "Model")), kv("Version", val(ch, "Version")),
		kv("Serial number", val(ch, "SerialNumber")), kv("Asset tag", val(ch, "Tag")), kv("System ID", guidFromHex(val(pkg, "PlatformGUID"))))
	if bb := first(get("CIM_Card")); bb != nil {
		fru := ""
		if v := val(bb, "CanBeFRUed"); v != "" {
			fru = map[string]string{"true": "yes", "false": "no"}[v]
		}
		add("Baseboard", kv("Manufacturer", val(bb, "Manufacturer")), kv("Product", val(bb, "Model")), kv("Version", val(bb, "Version")),
			kv("Serial number", val(bb, "SerialNumber")), kv("Asset tag", val(bb, "Tag")), kv("Replaceable", fru))
	}
	if b := first(get("CIM_BIOSElement")); b != nil {
		date := strings.TrimSuffix(strings.SplitN(val(b, "ReleaseDate.Datetime"), "T", 2)[0], "Z")
		add("BIOS", kv("Vendor", val(b, "Manufacturer")), kv("Version", val(b, "Version")), kv("Release date", date))
	}
	procs, chips := get("CIM_Processor"), get("CIM_Chip")
	for i, p := range procs {
		var q []wsman.Field
		for _, ch := range chips { // match chip to CPU by Tag = DeviceID, else by position
			if val(ch, "Tag") == val(p, "DeviceID") {
				q = ch
			}
		}
		if q == nil && i < len(chips) {
			q = chips[i]
		}
		mhz := func(k string) string {
			if v := val(p, k); v != "" {
				return v + " MHz"
			}
			return ""
		}
		add(fmt.Sprintf("Processor %d", i+1), kv("Manufacturer", val(q, "Manufacturer")), kv("Version", val(q, "Version")),
			kv("Max clock", mhz("MaxClockSpeed")), kv("Current clock", mhz("CurrentClockSpeed")),
			kv("Status", enumName(cpuStatus, val(p, "CPUStatus"), nil)), kv("Family code", val(p, "Family")), kv("Stepping", val(p, "Stepping")))
	}
	for i, m := range get("CIM_PhysicalMemory") {
		size := val(m, "Capacity")
		if n, err := strconv.ParseUint(size, 10, 64); err == nil {
			if n%(1<<30) == 0 {
				size = fmt.Sprintf("%d GiB", n>>30)
			} else {
				size = fmt.Sprintf("%d MiB", n>>20)
			}
		}
		speed := val(m, "ConfiguredMemoryClockSpeed")
		if speed == "" || speed == "0" {
			speed = val(m, "Speed")
		}
		if speed != "" && speed != "0" {
			speed += " MHz"
			if mx := val(m, "MaxMemorySpeed"); mx != "" && mx != "0" {
				speed += " (max " + mx + ")"
			}
		} else {
			speed = ""
		}
		add(fmt.Sprintf("Memory module %d", i+1), kv("Bank", val(m, "BankLabel")), kv("Manufacturer", val(m, "Manufacturer")),
			kv("Part number", val(m, "PartNumber")), kv("Serial number", val(m, "SerialNumber")), kv("Size", size),
			kv("Type", enumName(memTypes, val(m, "MemoryType"), map[int]string{34: "DDR5", 35: "LPDDR5"})),
			kv("Form factor", enumName(memForm, val(m, "FormFactor"), nil)), kv("Speed", speed))
	}
	// Drives: CIM_MediaAccessDevice (size) pairs by index with the storage packages (PackageType 15).
	var storage [][]wsman.Field
	for _, p := range get("CIM_PhysicalPackage") {
		if val(p, "PackageType") == "15" {
			storage = append(storage, p)
		}
	}
	media := get("CIM_MediaAccessDevice")
	for i := 0; i < len(media) || i < len(storage); i++ {
		var m, s []wsman.Field
		if i < len(media) {
			m = media[i]
		}
		if i < len(storage) {
			s = storage[i]
		}
		size := ""
		if n, err := strconv.ParseUint(val(m, "MaxMediaSize"), 10, 64); err == nil && n > 0 {
			size = fmt.Sprintf("%.1f GB", float64(n)/1e6) // MaxMediaSize is in kB
		}
		add(fmt.Sprintf("Storage media %d", i+1), kv("Model", val(s, "Model")), kv("Serial number", val(s, "SerialNumber")), kv("Size", size))
	}
	if b := first(get("CIM_Battery")); b != nil {
		add("Battery", kv("Device", val(b, "DeviceID")), kv("Design capacity", val(b, "DesignCapacity")), kv("Design voltage", val(b, "DesignVoltage")))
	}
	if len(secs) == 0 && len(skipped) > 0 {
		return fmt.Errorf("no hardware inventory available: %s", strings.Join(skipped, "; "))
	}
	if o.json {
		out := map[string]any{}
		for _, s := range secs {
			m := map[string]string{}
			for _, r := range s.Rows {
				m[r[0]] = r[1]
			}
			out[s.Title] = m
		}
		if len(skipped) > 0 {
			out["_skipped"] = skipped
		}
		return printJSON(out)
	}
	for i, s := range secs {
		if i > 0 {
			fmt.Println()
		}
		fmt.Println(s.Title)
		t := table()
		for _, r := range s.Rows {
			row(t, "  "+r[0], r[1])
		}
		t.Flush()
	}
	for _, s := range skipped {
		fmt.Println("skipped", s)
	}
	return nil
}
