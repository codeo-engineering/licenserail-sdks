import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Best-effort virtual machine detection, no admin rights and no child processes, the same rules in every LicenseRail SDK
/// (docs/saas/license-rules.md, "Virtual machine detection"): macOS `kern.hv_vmm_present` (sysctl), the iOS simulator, on Linux DMI
/// vendor/product against hypervisor names, the cpuinfo hypervisor flag and container markers (WSL is not virtual). The result is
/// sent as `virtualMachine` with activations, floating checkouts and trials; vendors can refuse those on virtual machines. A false
/// positive refuses a paying customer, so only hypervisor names count (cloud vendor names don't: they also sell bare metal).
public enum VirtualMachine {
    /// Hypervisor names, case-insensitive whole words.
    private static let hypervisor = try! NSRegularExpression(pattern: #"\b(?:VMware|VirtualBox|innotek|QEMU|KVM|Xen|HVM domU|Parallels|Bochs|bhyve)\b"#,
                                                             options: [.caseInsensitive])
    private static let microsoft = try! NSRegularExpression(pattern: #"\bMicrosoft Corporation\b"#, options: [.caseInsensitive])
    private static let virtualMachine = try! NSRegularExpression(pattern: #"\bVirtual Machine\b"#, options: [.caseInsensitive])
    private static let hypervisorFlag = try! NSRegularExpression(pattern: #"\bhypervisor\b"#)
    private static let containers = ["docker", "kubepods", "containerd", "lxc"]

    private static func has(_ regex: NSRegularExpression, _ text: String) -> Bool {
        regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
    }

    /// True in the iOS, tvOS, watchOS or visionOS simulator.
    public static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    /// Detected once per process (a sysctl or a few file reads, no child process), on first use; nil when it can't be told.
    /// Reading it runs the probe on the calling thread if it hasn't run yet: prefer `detectAsync()`.
    public static let detected: Bool? = probe()

    /// Whether this device is a virtual machine, a container or a simulator (once per process); nil when nothing could be read.
    /// Synchronous: runs the probe on the calling thread if it hasn't run yet.
    public static func detect() -> Bool? { detected }

    /// The longest `detectAsync()` waits for the probe.
    public static let probeTimeout: TimeInterval = 5

    /// The probe, started on first use off the caller's thread (never at app start).
    private static let probeTask = Task.detached(priority: .utility) { detected }

    /// Starts the probe in the background (once per process) and returns at once. LicenseClient calls it through
    /// `warmUpVirtualMachineDetection()`; activations, checkouts and trials start it themselves when it hasn't run.
    public static func warmUp() { _ = probeTask }

    /// `detect()` off the calling thread, waiting at most `timeout` seconds (nil after that: "not detected"). Holds no lock.
    public static func detectAsync(timeout: TimeInterval = probeTimeout) async -> Bool? {
        let task = probeTask
        return await withCheckedContinuation { (c: CheckedContinuation<Bool?, Never>) in
            let once = ResumeOnce(c)
            Task.detached { once.resume(await task.value) }
            Task.detached {
                try? await Task.sleep(nanoseconds: UInt64(max(0, timeout) * 1_000_000_000))
                once.resume(nil)
            }
        }
    }

    /// Resumes a continuation with the first answer only (the probe or the timeout).
    private final class ResumeOnce: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Bool?, Never>?
        init(_ c: CheckedContinuation<Bool?, Never>) { continuation = c }
        func resume(_ value: Bool?) {
            lock.lock()
            let c = continuation
            continuation = nil
            lock.unlock()
            c?.resume(returning: value)
        }
    }

    private static func probe() -> Bool? {
        #if targetEnvironment(simulator)
        return true
        #elseif os(macOS)
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname("kern.hv_vmm_present", &value, &size, nil, 0) == 0 else { return nil }
        return value == 1
        #elseif os(Linux)
        func file(_ path: String) -> String? { try? String(contentsOfFile: path, encoding: .utf8) }
        let marker = FileManager.default.fileExists(atPath: "/.dockerenv") || FileManager.default.fileExists(atPath: "/run/.containerenv")
        return fromLinux(sysVendor: file("/sys/class/dmi/id/sys_vendor"), productName: file("/sys/class/dmi/id/product_name"),
                         cpuinfo: file("/proc/cpuinfo"), containerMarker: marker, cgroup: file("/proc/1/cgroup"),
                         osRelease: file("/proc/sys/kernel/osrelease"))
        #else
        return nil
        #endif
    }

    /// Manufacturer and model naming a hypervisor, or "Virtual Machine" by "Microsoft Corporation" (a Hyper-V guest; a Windows host
    /// with Hyper-V or VBS reports its own hardware).
    public static func isVirtualHardware(manufacturer: String?, model: String?) -> Bool {
        let m = (manufacturer ?? "").trimmingCharacters(in: .whitespacesAndNewlines), p = (model ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if has(microsoft, m) && has(virtualMachine, p) { return true }
        return has(hypervisor, m) || has(hypervisor, p)
    }

    /// `/proc/cpuinfo` has the "hypervisor" CPU flag.
    public static func hasHypervisorFlag(_ cpuinfo: String?) -> Bool {
        for line in (cpuinfo ?? "").split(whereSeparator: \.isNewline) {
            let l = line.lowercased()
            guard l.hasPrefix("flags"), let colon = l.firstIndex(of: ":") else { continue }
            if has(hypervisorFlag, String(l[l.index(after: colon)...])) { return true }
        }
        return false
    }

    /// A container marker file (/.dockerenv, /run/.containerenv), or docker, kubepods, containerd or lxc in /proc/1/cgroup.
    public static func isContainer(markerFile: Bool, cgroup: String?) -> Bool {
        if markerFile { return true }
        let c = (cgroup ?? "").lowercased()
        return containers.contains { c.contains($0) }
    }

    /// `/proc/sys/kernel/osrelease` of WSL (contains "microsoft" or "WSL"): Windows' own Linux, not a virtual machine.
    public static func isWSL(_ osRelease: String?) -> Bool {
        let r = (osRelease ?? "").lowercased()
        return r.contains("microsoft") || r.contains("wsl")
    }

    /// Linux: a container is virtual, also on WSL (a Docker container on a Docker Desktop host runs on the WSL2 kernel); otherwise
    /// false under WSL, and a hypervisor name in DMI or the hypervisor CPU flag is virtual.
    public static func fromLinux(sysVendor: String?, productName: String?, cpuinfo: String?, containerMarker: Bool, cgroup: String?,
                                 osRelease: String? = nil) -> Bool {
        if isContainer(markerFile: containerMarker, cgroup: cgroup) { return true }
        if isWSL(osRelease) { return false }
        return isVirtualHardware(manufacturer: sysVendor, model: productName) || hasHypervisorFlag(cpuinfo)
    }

    /// `sysctl -n kern.hv_vmm_present` output: 1 inside a virtual machine.
    public static func fromSysctl(_ output: String?) -> Bool {
        let t = (output ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard let last = t.split(whereSeparator: { $0 == " " || $0 == ":" }).last else { return false }
        return last == "1"
    }
}
