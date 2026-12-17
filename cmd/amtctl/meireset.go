package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"amtctl/internal/amthi"
	"amtctl/internal/mei"
)

// meiSysfs returns the class directory (/sys/class/mei/meiN), the PCI
// device path and the bound driver of the given /dev/meiN.
func meiSysfs(dev string) (class, pciDev, driver string, err error) {
	class = filepath.Join("/sys/class/mei", filepath.Base(dev))
	if pciDev, err = filepath.EvalSymlinks(filepath.Join(class, "device")); err != nil {
		return "", "", "", fmt.Errorf("%s: no sysfs entry (%w)", dev, err)
	}
	drv, err := filepath.EvalSymlinks(filepath.Join(pciDev, "driver"))
	if err != nil {
		return class, pciDev, "", nil
	}
	return class, pciDev, filepath.Base(drv), nil
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

// meiUsers lists processes that have the device open.
func meiUsers(dev string) []string {
	var users []string
	procs, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	seen := map[string]bool{}
	for _, fd := range procs {
		if t, err := os.Readlink(fd); err == nil && t == dev {
			pid := strings.Split(fd, "/")[2]
			if !seen[pid] {
				seen[pid] = true
				users = append(users, pid+" ("+readTrim("/proc/"+pid+"/comm")+")")
			}
		}
	}
	return users
}

// probeClients tries to connect AMTHI and LME and reports the result.
func probeClients(dev string) map[string]error {
	res := map[string]error{}
	for name, guid := range map[string]string{"AMTHI": mei.GUIDAMTHI, "LME": mei.GUIDLME} {
		m, err := mei.Open(dev, guid)
		if err == nil {
			if name == "AMTHI" {
				_, err = (&amthi.Client{T: m}).ProvisioningState()
			}
			m.Close()
		}
		res[name] = err
	}
	return res
}

func printProbe(t interface{ Write([]byte) (int, error) }, res map[string]error) {
	for _, n := range []string{"AMTHI", "LME"} {
		v := "ok"
		if res[n] != nil {
			v = res[n].Error()
		}
		row(t, "Client "+n, v)
	}
}

// cmdMEI: mei status | mei reset [-n] [-f]
func cmdMEI(o opts, args []string) error {
	usage := usageError("mei status | mei reset [-n] [-f]")
	if o.host != "" {
		return errors.New("mei works only locally (host-ME interface of this machine)")
	}
	if len(args) == 0 {
		args = []string{"status"}
	}
	class, pciDev, driver, err := meiSysfs(o.device)
	if err != nil {
		return err
	}
	switch args[0] {
	case "status":
		if len(args) > 1 {
			return usage
		}
		t := table()
		row(t, "Device", o.device+" (PCI "+filepath.Base(pciDev)+", driver "+dash(driver)+")")
		row(t, "State", dash(readTrim(filepath.Join(class, "dev_state"))))
		row(t, "FW status", dash(readTrim(filepath.Join(class, "fw_status"))))
		row(t, "HBM version", dash(readTrim(filepath.Join(class, "hbm_ver")))+" (driver "+dash(readTrim(filepath.Join(class, "hbm_ver_drv")))+")")
		users := meiUsers(o.device)
		row(t, "Open by", dash(strings.Join(users, ", ")))
		printProbe(t, probeClients(o.device))
		return t.Flush()
	case "reset":
	default:
		return usage
	}

	dry, force := false, false
	for _, a := range args[1:] {
		switch a {
		case "-n", "--dry-run":
			dry = true
		case "-f", "--force":
			force = true
		default:
			return usage
		}
	}
	if driver == "" {
		return fmt.Errorf("%s: no driver bound to PCI %s", o.device, filepath.Base(pciDev))
	}
	addr := filepath.Base(pciDev)
	before := probeClients(o.device)
	t := table()
	row(t, "Device", o.device+" (PCI "+addr+", driver "+driver+")")
	printProbe(t, before)
	t.Flush()
	if before["AMTHI"] == nil && before["LME"] == nil && !force {
		fmt.Println("AMTHI and LME answer, nothing to repair (use -f to reset anyway)")
		return nil
	}
	if users := meiUsers(o.device); len(users) > 0 && !force {
		return fmt.Errorf("%s is open by %s; stop it first or use -f", o.device, strings.Join(users, ", "))
	}
	drvDir := filepath.Join("/sys/bus/pci/drivers", driver)
	fmt.Printf("plan: echo %s > %s/unbind; echo %s > %s/bind\n", addr, drvDir, addr, drvDir)
	fmt.Println("      (re-initialises the host-ME interface; ME firmware and AMT keep running,")
	fmt.Println("       mei sub-drivers such as mei_hdcp/mei_pxp/mei_wdt are re-probed)")
	if dry {
		fmt.Println("dry run, nothing changed")
		return nil
	}
	if err := os.WriteFile(filepath.Join(drvDir, "unbind"), []byte(addr), 0); err != nil {
		return fmt.Errorf("unbind %s: %w", addr, err)
	}
	// The ME needs a moment after the unbind: on an AMT 7 test host the first
	// bind failed with "HBM haven't started", the next one worked.
	time.Sleep(2 * time.Second)
	for try := 1; ; try++ {
		err := os.WriteFile(filepath.Join(drvDir, "bind"), []byte(addr), 0)
		if err == nil {
			break
		}
		if try == 3 {
			return fmt.Errorf("bind %s: %w (driver is now unbound; retry 'echo %s > %s/bind' or reboot)", addr, err, addr, drvDir)
		}
		fmt.Printf("bind attempt %d failed (%v), retrying in 5 s\n", try, err)
		time.Sleep(5 * time.Second)
	}
	// The device node is recreated; wait for it and for an enabled interface.
	deadline := time.Now().Add(20 * time.Second)
	for {
		dev := ""
		if ds, _ := filepath.Glob(filepath.Join(pciDev, "mei", "mei*")); len(ds) > 0 {
			dev = "/dev/" + filepath.Base(ds[0])
			if readTrim(filepath.Join(ds[0], "dev_state")) == "ENABLED" {
				if _, err := os.Stat(dev); err == nil {
					if dev != o.device {
						fmt.Printf("note: the device is now %s\n", dev)
					}
					o.device = dev
					break
				}
			}
		}
		if time.Now().After(deadline) {
			return errors.New("interface did not come back as ENABLED within 20 s (see dmesg)")
		}
		time.Sleep(250 * time.Millisecond)
	}
	var after map[string]error
	for i := 0; i < 10; i++ { // clients are enumerated shortly after ENABLED
		if after = probeClients(o.device); after["AMTHI"] == nil && after["LME"] == nil {
			break
		}
		time.Sleep(time.Second)
	}
	fmt.Println("after reset:")
	t = table()
	printProbe(t, after)
	t.Flush()
	if after["AMTHI"] != nil || after["LME"] != nil {
		return errors.New("ME clients still do not answer; a host reboot (or full power off) may be needed")
	}
	return nil
}
