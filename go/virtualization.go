package licenserail

import (
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Best-effort virtual machine and container detection (no admin rights). Sent as "virtualMachine" with activations,
// floating checkouts and trials. The rules are the same in every LicenseRail SDK (license-rules.md, "Virtual machine
// detection"): a false positive refuses a paying customer, so they are narrow. Cloud vendor names are not on the list (they
// also sell bare metal), and WSL is not virtual.

// VMNames are the hypervisor names, matched case-insensitively as whole words against "manufacturer model".
var VMNames = []string{"VMware", "VirtualBox", "innotek", "QEMU", "KVM", "Xen", "HVM domU", "Parallels", "Bochs", "bhyve"}

var containerMarkers = []string{"docker", "kubepods", "containerd", "lxc"}

var (
	vmNamePattern = func() *regexp.Regexp {
		quoted := make([]string, len(VMNames))
		for i, n := range VMNames {
			quoted[i] = regexp.QuoteMeta(n)
		}
		return regexp.MustCompile(`(?i)\b(?:` + strings.Join(quoted, "|") + `)\b`)
	}()
	hyperVModel = regexp.MustCompile(`(?i)\bvirtual machine\b`)
)

// IsVMVendor reports whether a system manufacturer/model pair (Win32_ComputerSystem, /sys/class/dmi/id/sys_vendor and
// product_name) names a hypervisor. Hyper-V guest: manufacturer "Microsoft Corporation" and model "Virtual Machine".
func IsVMVendor(manufacturer, model string) bool {
	maker, mod := strings.TrimSpace(manufacturer), strings.TrimSpace(model)
	if vmNamePattern.MatchString(maker + " " + mod) {
		return true
	}
	return strings.EqualFold(maker, "Microsoft Corporation") && hyperVModel.MatchString(mod)
}

// CPUInfoHasHypervisor reports whether a /proc/cpuinfo "flags" line has the "hypervisor" flag.
func CPUInfoHasHypervisor(cpuinfo string) bool {
	for _, line := range strings.Split(cpuinfo, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.ToLower(strings.TrimSpace(name)) != "flags" {
			continue
		}
		for _, f := range strings.Fields(value) {
			if f == "hypervisor" {
				return true
			}
		}
	}
	return false
}

// CgroupIsContainer reports whether /proc/1/cgroup names a container runtime (docker, kubepods, containerd, lxc).
func CgroupIsContainer(cgroup string) bool {
	text := strings.ToLower(cgroup)
	for _, m := range containerMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// IsWSL reports whether /proc/sys/kernel/osrelease is a WSL kernel ("microsoft" or "WSL"); WSL is not reported as virtual.
func IsWSL(osrelease string) bool {
	text := strings.ToLower(osrelease)
	return strings.Contains(text, "microsoft") || strings.Contains(text, "wsl")
}

// LinuxIsVirtual is the Linux rule on already-read files: a container file (/.dockerenv, /run/.containerenv) or a container
// cgroup is virtual, also on WSL (a Docker container on a Docker Desktop host runs on the WSL2 kernel); otherwise WSL itself is
// not virtual, and a hypervisor name or the hypervisor CPU flag is.
func LinuxIsVirtual(osrelease string, containerFile bool, cgroup, sysVendor, productName, cpuinfo string) bool {
	if containerFile || CgroupIsContainer(cgroup) {
		return true
	}
	if IsWSL(osrelease) {
		return false
	}
	return IsVMVendor(sysVendor, productName) || CPUInfoHasHypervisor(cpuinfo)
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

// vmProbeTimeout is how long a caller waits for the probe (the probe's process is killed after the same 5 seconds).
var vmProbeTimeout = 5 * time.Second

// vmProbe runs a detection once, in the background, and lets callers wait for it up to a timeout.
type vmProbe struct {
	once   sync.Once
	done   chan struct{}
	result *bool
	run    func() *bool
}

func newVMProbe(run func() *bool) *vmProbe { return &vmProbe{done: make(chan struct{}), run: run} }

// start begins the probe on its own goroutine (once; later calls do nothing).
func (p *vmProbe) start() {
	p.once.Do(func() {
		go func() {
			defer close(p.done)
			p.result = p.run()
		}()
	})
}

// wait starts the probe if needed and returns its answer, or nil when it hasn't finished within timeout.
func (p *vmProbe) wait(timeout time.Duration) *bool {
	p.start()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-p.done:
		return p.result
	case <-t.C:
		return nil
	}
}

// processProbe is the one probe of this process; the first activation or trial (or WarmUpVirtualMachineDetection) starts it.
var processProbe = newVMProbe(probeVirtualMachine)

// probeVirtualMachine is the detection itself: nil when it can't be told (an error or the 5-second timeout).
func probeVirtualMachine() (result *bool) {
	defer func() {
		if recover() != nil { // best effort: never fails the caller
			result = nil
		}
	}()
	var v bool
	switch runtime.GOOS {
	case "windows":
		out, err := runProbe("powershell", "-NoProfile", "-NonInteractive", "-Command",
			`$c = Get-CimInstance Win32_ComputerSystem; "{0}|{1}" -f $c.Manufacturer, $c.Model`)
		maker, model := ParseWindowsSystem(out)
		if err != nil || (maker == "" && model == "") {
			return nil
		}
		v = IsVMVendor(maker, model)
	case "darwin":
		out, err := runProbe("sysctl", "-n", "kern.hv_vmm_present")
		if err != nil || strings.TrimSpace(out) == "" {
			return nil
		}
		v = SysctlIsVM(out)
	default:
		v = LinuxIsVirtual(readText("/proc/sys/kernel/osrelease"), exists("/.dockerenv") || exists("/run/.containerenv"),
			readText("/proc/1/cgroup"), readText("/sys/class/dmi/id/sys_vendor"), readText("/sys/class/dmi/id/product_name"),
			readText("/proc/cpuinfo"))
	}
	return &v
}

// detectVirtualMachine waits for the process's probe (started in the background, once per process) at most 5 seconds.
func detectVirtualMachine() *bool { return processProbe.wait(vmProbeTimeout) }

// DetectVirtualMachine reports whether this process runs in a virtual machine or a container (Windows, macOS, Linux).
// Detected once per process in the background (waits at most 5 seconds); false when it can't be told (the client then
// sends nothing).
func DetectVirtualMachine() bool {
	v := detectVirtualMachine()
	return v != nil && *v
}
