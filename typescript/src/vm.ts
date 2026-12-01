import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { platform } from 'node:os'

// Best-effort detection of virtual machines and containers, without admin rights or dependencies. Products can refuse new
// activations and trials on virtual machines; the client sends the result as `virtualMachine`. The parsers are exported so
// they can be tested with sample text.

const VIRTUAL_VENDOR =
  /vmware|virtualbox|innotek|\bqemu\b|\bkvm\b|\bxen\b|hvm domu|parallels|\bbochs\b|\bbhyve\b|amazon ec2|google compute engine|openstack|\bnutanix\b|cloud hypervisor/i
const CONTAINER_CGROUP = /docker|kubepods|containerd|\blxc\b|libpod|podman/i

/**
 * Whether a system manufacturer and model (Windows Win32_ComputerSystem; Linux /sys/class/dmi/id sys_vendor and product_name)
 * name a hypervisor or a cloud VM.
 */
export function isVirtualHardware(manufacturer: string | null | undefined, model: string | null | undefined): boolean {
  const m = (manufacturer ?? '').trim()
  const p = (model ?? '').trim()
  if (!m && !p) return false
  if (/microsoft corporation/i.test(m) && /virtual machine/i.test(p)) return true
  return VIRTUAL_VENDOR.test(`${m} | ${p}`)
}

/** Whether /proc/cpuinfo lists the "hypervisor" CPU flag. */
export function cpuInfoHasHypervisor(cpuinfo: string | null | undefined): boolean {
  return !!cpuinfo && cpuinfo.split('\n').some((l) => l.startsWith('flags') && /\bhypervisor\b/.test(l))
}

/** Whether /proc/1/cgroup shows a container runtime (Docker, Kubernetes, containerd, LXC, Podman). */
export function cgroupIsContainer(cgroup: string | null | undefined): boolean {
  return !!cgroup && CONTAINER_CGROUP.test(cgroup)
}

/** macOS `sysctl -n kern.hv_vmm_present`: "1" in a virtual machine. */
export function sysctlSaysVirtual(output: string | null | undefined): boolean {
  return output?.trim() === '1'
}

function run(cmd: string, args: string[]): string | null {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', timeout: 5000, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] })
  } catch {
    return null
  }
}

function read(path: string): string | null {
  try {
    return existsSync(path) ? readFileSync(path, 'utf8') : null
  } catch {
    return null
  }
}

let cached: boolean | null = null

/** Whether this process runs in a virtual machine or a container (detected once per process; false when unsure). */
export function isVirtualMachine(): boolean {
  if (cached !== null) return cached
  try {
    const os = platform()
    if (os === 'win32') {
      const out = run('powershell', ['-NoProfile', '-Command', '$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model']) ?? ''
      const [manufacturer, model] = out.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
      cached = isVirtualHardware(manufacturer, model)
    } else if (os === 'darwin') {
      cached = sysctlSaysVirtual(run('sysctl', ['-n', 'kern.hv_vmm_present']))
    } else {
      cached = isVirtualHardware(read('/sys/class/dmi/id/sys_vendor'), read('/sys/class/dmi/id/product_name'))
        || cpuInfoHasHypervisor(read('/proc/cpuinfo'))
        || existsSync('/.dockerenv') || existsSync('/run/.containerenv')
        || cgroupIsContainer(read('/proc/1/cgroup'))
    }
  } catch {
    cached = false
  }
  return cached
}
