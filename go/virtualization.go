package licenserail

import (
	"os"
	"runtime"
	"strings"
)

// Best-effort virtual machine and container detection (no admin rights). Sent as "virtualMachine" with activations,
// floating checkouts and trials.

var vmMarkers = []string{"vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve", "amazon ec2",
	"google compute engine", "openstack", "digitalocean", "hetzner", "nutanix", "cloudstack"}

var containerMarkers = []string{"docker", "kubepods", "containerd", "lxc", "libpod", "podman"}

// IsVMVendor reports whether a system manufacturer/model pair (Win32_ComputerSystem, /sys/class/dmi/id/sys_vendor and
// product_name) names a hypervisor or cloud VM. Hyper-V: "Microsoft Corporation" + "Virtual Machine".
func IsVMVendor(manufacturer, model string) bool {
	maker, mod := strings.ToLower(strings.TrimSpace(manufacturer)), strings.ToLower(strings.TrimSpace(model))
	text := maker + " " + mod
	for _, m := range vmMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return strings.Contains(maker, "microsoft") && strings.Contains(mod, "virtual machine")
}

// CPUInfoHasHypervisor reports whether a /proc/cpuinfo "flags" line has the "hypervisor" flag.
func CPUInfoHasHypervisor(cpuinfo string) bool {
	for _, line := range strings.Split(cpuinfo, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if n := strings.ToLower(strings.TrimSpace(name)); n == "flags" || n == "features" {
			for _, f := range strings.Fields(value) {
				if f == "hypervisor" {
					return true
				}
			}
		}
	}
	return false
}

// CgroupIsContainer reports whether /proc/1/cgroup names a container runtime.
func CgroupIsContainer(cgroup string) bool {
	text := strings.ToLower(cgroup)
	for _, m := range containerMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// SysctlIsVM reads macOS "sysctl -n kern.hv_vmm_present": "1" inside a virtual machine.
func SysctlIsVM(value string) bool { return strings.TrimSpace(value) == "1" }

// ParseWindowsSystem splits the "Manufacturer|Model" line the Windows probe prints.
func ParseWindowsSystem(output string) (manufacturer, model string) {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		maker, mod, _ := strings.Cut(line, "|")
		return strings.TrimSpace(maker), strings.TrimSpace(mod)
	}
	return "", ""
}

func readText(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// DetectVirtualMachine reports whether this process runs in a virtual machine or a container (Windows, macOS, Linux).
func DetectVirtualMachine() bool {
	switch runtime.GOOS {
	case "windows":
		return IsVMVendor(ParseWindowsSystem(run("powershell", "-NoProfile", "-Command",
			`$c = Get-CimInstance Win32_ComputerSystem; "{0}|{1}" -f $c.Manufacturer, $c.Model`)))
	case "darwin":
		return SysctlIsVM(run("sysctl", "-n", "kern.hv_vmm_present"))
	default:
		if exists("/.dockerenv") || exists("/run/.containerenv") || CgroupIsContainer(readText("/proc/1/cgroup")) {
			return true
		}
		if IsVMVendor(readText("/sys/class/dmi/id/sys_vendor"), readText("/sys/class/dmi/id/product_name")) {
			return true
		}
		return CPUInfoHasHypervisor(readText("/proc/cpuinfo"))
	}
}
