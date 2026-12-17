// Package hostnet maps AMT MAC addresses to host network devices using sysfs.
package hostnet

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Port describes how the host OS sees the NIC behind an AMT interface.
type Port struct {
	MAC     string   `json:"mac"`
	Netdevs []string `json:"netdevs,omitempty"` // physical netdevs with this (permanent) MAC
	Uppers  []string `json:"uppers,omitempty"`  // bridges/bonds/vlans currently carrying this MAC
	PCI     string   `json:"pci,omitempty"`
	PCIID   string   `json:"pci_id,omitempty"`
	Driver  string   `json:"driver,omitempty"` // "" = no driver bound
	Guess   bool     `json:"pci_guess,omitempty"`
}

const netRoot = "/sys/class/net"

func read(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func base(link string) string {
	t, err := os.Readlink(link)
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// Lookup finds host devices for mac. When no netdev owns the MAC, it falls back
// to onboard (bus 00) Intel Ethernet controllers, where AMT's NIC normally lives.
func Lookup(mac string) Port {
	mac = strings.ToLower(mac)
	p := Port{MAC: mac}
	ents, _ := os.ReadDir(netRoot)
	for _, e := range ents {
		n := e.Name()
		dir := filepath.Join(netRoot, n)
		addr := read(filepath.Join(dir, "address"))
		perm := read(filepath.Join(dir, "bonding_slave", "perm_hwaddr"))
		if addr != mac && perm != mac {
			continue
		}
		if dev := base(filepath.Join(dir, "device")); dev != "" {
			// A bond slave keeps its own MAC as perm_hwaddr; only that counts.
			if perm != "" && perm != mac {
				continue
			}
			p.Netdevs = append(p.Netdevs, n)
			if p.PCI == "" {
				p.PCI = dev
				fillPCI(&p, filepath.Join(dir, "device"))
			}
		} else {
			p.Uppers = append(p.Uppers, n)
		}
	}
	sort.Strings(p.Netdevs)
	sort.Strings(p.Uppers)
	if len(p.Netdevs) == 0 {
		p.Uppers = nil
		if nic := onboardIntelNIC(); nic != "" {
			p.PCI, p.Guess = filepath.Base(nic), true
			fillPCI(&p, nic)
		}
	}
	return p
}

func fillPCI(p *Port, dev string) {
	v := strings.TrimPrefix(read(filepath.Join(dev, "vendor")), "0x")
	d := strings.TrimPrefix(read(filepath.Join(dev, "device")), "0x")
	if v != "" && d != "" {
		p.PCIID = v + ":" + d
	}
	p.Driver = base(filepath.Join(dev, "driver"))
}

// onboardIntelNIC returns the sysfs path of the first Intel Ethernet
// controller on PCI bus 00 (chipset-integrated, i.e. AMT-capable LAN).
func onboardIntelNIC() string {
	ms, _ := filepath.Glob("/sys/bus/pci/devices/0000:00:*")
	sort.Strings(ms)
	for _, d := range ms {
		if read(filepath.Join(d, "vendor")) == "0x8086" && strings.HasPrefix(read(filepath.Join(d, "class")), "0x0200") {
			return d
		}
	}
	return ""
}

// Summary is a one-line human description.
func (p Port) Summary() string {
	if len(p.Netdevs) > 0 {
		s := "host netdev " + strings.Join(p.Netdevs, ",")
		if len(p.Uppers) > 0 {
			s += " (via " + strings.Join(p.Uppers, ",") + ")"
		}
		return s
	}
	if p.PCI == "" {
		return "not visible to host OS"
	}
	drv := "no driver bound"
	if p.Driver != "" {
		drv = "driver " + p.Driver + ", no netdev"
	}
	return "not used by host OS (PCI " + p.PCI + " " + p.PCIID + ", " + drv + ")"
}
