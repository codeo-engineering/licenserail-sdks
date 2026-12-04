import { execFileSync, spawn } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { platform } from 'node:os'

// Best-effort detection of virtual machines and containers, without admin rights or dependencies. Products can refuse new
// activations and trials on virtual machines; the client sends the result as `virtualMachine`. The rules are the same in every
// LicenseRail SDK (license-rules.md, "Virtual machine detection") and deliberately narrow: a false positive refuses a paying
// customer. The parsers are exported so they can be tested with sample text.

/** How long the probe (PowerShell on Windows, sysctl on macOS) may run before it is killed. */
export const VM_PROBE_TIMEOUT_MS = 5000

const HYPERVISOR_NAME = /\b(?:vmware|virtualbox|innotek|qemu|kvm|xen|hvm domu|parallels|bochs|bhyve)\b/i
const HYPER_V_GUEST = /\bvirtual machine\b/i
const CONTAINER_CGROUP = ['docker', 'kubepods', 'containerd', 'lxc']
const WINDOWS_PROBE = ['-NoProfile', '-NonInteractive', '-Command', '$c = Get-CimInstance Win32_ComputerSystem; $c.Manufacturer; $c.Model']

/**
 * Whether a system manufacturer and model (Windows Win32_ComputerSystem; Linux /sys/class/dmi/id sys_vendor and product_name)
 * name a hypervisor: VMware, VirtualBox, innotek, QEMU, KVM, Xen, HVM domU, Parallels, Bochs or bhyve as whole words
 * (case-insensitive), or "Virtual Machine" made by "Microsoft Corporation" (a Hyper-V guest). Cloud vendor names are not on the
 * list: they also sell bare metal.
 */
export function isVirtualHardware(manufacturer: string | null | undefined, model: string | null | undefined): boolean {
  const m = (manufacturer ?? '').trim()
  const p = (model ?? '').trim()
  if (!m && !p) return false
  if (m.toLowerCase() === 'microsoft corporation' && HYPER_V_GUEST.test(p)) return true
  return HYPERVISOR_NAME.test(m) || HYPERVISOR_NAME.test(p)
}

/**
 * The Windows probe's output (Win32_ComputerSystem Manufacturer, then Model, one per line); null when there is no output (the
 * probe failed). Windows hosts with Hyper-V or VBS enabled report their real maker and model, so they don't match.
 */
export function parseWindowsComputerSystem(output: string | null | undefined): boolean | null {
  const lines = (output ?? '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
  return lines.length === 0 ? null : isVirtualHardware(lines[0], lines[1])
}

/** Whether /proc/sys/kernel/osrelease is a WSL kernel (contains "microsoft" or "WSL"). WSL is not a virtual machine. */
export function isWsl(osrelease: string | null | undefined): boolean {
  return !!osrelease && /microsoft|wsl/i.test(osrelease)
}

/** Whether /proc/cpuinfo lists the "hypervisor" CPU flag. */
export function cpuInfoHasHypervisor(cpuinfo: string | null | undefined): boolean {
  return !!cpuinfo && cpuinfo.split('\n').some((l) => l.startsWith('flags') && /\bhypervisor\b/.test(l))
}

/** Whether /proc/1/cgroup shows a container runtime (docker, kubepods, containerd or lxc). */
export function cgroupIsContainer(cgroup: string | null | undefined): boolean {
  const c = (cgroup ?? '').toLowerCase()
  return CONTAINER_CGROUP.some((w) => c.includes(w))
}

/** macOS `sysctl -n kern.hv_vmm_present`: "1" in a virtual machine. */
export function sysctlSaysVirtual(output: string | null | undefined): boolean {
  return output?.trim() === '1'
}

/** The Linux files the rule reads; `containerFile`: /.dockerenv or /run/.containerenv exists. */
export interface LinuxProbe {
  osrelease?: string | null
  sysVendor?: string | null
  productName?: string | null
  cpuinfo?: string | null
  containerFile?: boolean
  cgroup?: string | null
}

/**
 * The Linux rule: true when the process runs in a container, also on a WSL kernel (a Docker Desktop container runs on one);
 * otherwise false under WSL, and true when the DMI vendor or product names a hypervisor or the CPU has the `hypervisor` flag.
 */
export function linuxIsVirtual(p: LinuxProbe): boolean {
  if (p.containerFile || cgroupIsContainer(p.cgroup)) return true
  if (isWsl(p.osrelease)) return false
  return isVirtualHardware(p.sysVendor, p.productName) || cpuInfoHasHypervisor(p.cpuinfo)
}

function read(path: string): string | null {
  try {
    return existsSync(path) ? readFileSync(path, 'utf8') : null
  } catch {
    return null
  }
}

function linuxProbe(): boolean {
  return linuxIsVirtual({
    osrelease: read('/proc/sys/kernel/osrelease'),
    sysVendor: read('/sys/class/dmi/id/sys_vendor'),
    productName: read('/sys/class/dmi/id/product_name'),
    cpuinfo: read('/proc/cpuinfo'),
    containerFile: existsSync('/.dockerenv') || existsSync('/run/.containerenv'),
    cgroup: read('/proc/1/cgroup'),
  })
}

/** Runs a probe without a window; resolves null on error, a non-zero exit or the timeout (the process is killed). */
function run(cmd: string, args: string[]): Promise<string | null> {
  return new Promise((resolve) => {
    let out = ''
    let done = false
    const finish = (value: string | null) => {
      if (done) return
      done = true
      clearTimeout(timer)
      resolve(value)
    }
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(cmd, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] })
    } catch {
      resolve(null)
      return
    }
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL') } catch { /* already gone */ }
      finish(null)
    }, VM_PROBE_TIMEOUT_MS)
    timer.unref?.()
    child.stdout?.setEncoding('utf8')
    child.stdout?.on('data', (d: string) => { out += d })
    child.on('error', () => finish(null))
    child.on('close', (code) => finish(code === 0 ? out : null))
  })
}

function runSync(cmd: string, args: string[]): string | null {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', timeout: VM_PROBE_TIMEOUT_MS, killSignal: 'SIGKILL', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] })
  } catch {
    return null
  }
}

let cached: Promise<boolean | null> | null = null
let settled: boolean | null | undefined

async function detectNow(): Promise<boolean | null> {
  try {
    const os = platform()
    if (os === 'win32') return parseWindowsComputerSystem(await run('powershell.exe', WINDOWS_PROBE))
    if (os === 'darwin') {
      const out = await run('sysctl', ['-n', 'kern.hv_vmm_present'])
      return out === null ? null : sysctlSaysVirtual(out)
    }
    return linuxProbe()
  } catch {
    return null
  }
}

/**
 * Whether this process runs in a virtual machine or a container: detected once per process without blocking (the probe runs
 * as a child process with a 5-second limit and no window). null when it couldn't be detected (error or timeout). Nothing runs at
 * import time: the probe starts on the first call (the client calls it at the first activate, checkout or trial, or from
 * warmUpVirtualMachineDetection()).
 */
export function detectVirtualMachine(): Promise<boolean | null> {
  if (!cached) {
    cached = detectNow()
    void cached.then((v) => { settled = v })
  }
  return cached
}

/**
 * Synchronous form of detectVirtualMachine() (false when not detected). It never starts a second probe: once detection has
 * finished it returns the cached result; while the asynchronous probe is still running it returns false at once (the answer
 * isn't known yet; await detectVirtualMachine() for it). Only before the first detection has started does it run the probe
 * itself and block the event loop until it ends (up to 5 seconds, once per process); that result is then cached for both forms.
 * @deprecated Use detectVirtualMachine().
 */
export function isVirtualMachine(): boolean {
  if (settled !== undefined) return settled === true
  if (cached) return false   // the async probe is running: don't start a second one or block on it
  let value: boolean | null
  try {
    const os = platform()
    value = os === 'win32'
      ? parseWindowsComputerSystem(runSync('powershell.exe', WINDOWS_PROBE))
      : os === 'darwin'
        ? (() => { const out = runSync('sysctl', ['-n', 'kern.hv_vmm_present']); return out === null ? null : sysctlSaysVirtual(out) })()
        : linuxProbe()
  } catch {
    value = null
  }
  settled = value
  cached = Promise.resolve(value)
  return value === true
}

/** Whether detection has started in this process (for tests: the probe never starts at import or client construction). */
export function virtualMachineDetectionStarted(): boolean {
  return cached !== null
}
