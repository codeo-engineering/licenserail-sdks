import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Best-effort virtual machine detection, no admin rights: macOS `kern.hv_vmm_present`; on iOS the simulator counts as one.
/// The result is sent as `virtualMachine` with activations, floating checkouts and trials; vendors can refuse those on virtual machines.
public enum VirtualMachine {
    private static let vendors = ["vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve", "amazon ec2",
                                  "google compute engine", "openstack", "hvm domu"]
    private static let containers = ["docker", "kubepods", "containerd", "lxc", "libpod"]

    /// True in the iOS, tvOS, watchOS or visionOS simulator.
    public static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    /// Detects on this device; false when nothing points to a virtual machine (or nothing can be read).
    public static func detect() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #elseif os(macOS)
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname("kern.hv_vmm_present", &value, &size, nil, 0) == 0 else { return false }
        return value == 1
        #elseif os(Linux)
        func file(_ path: String) -> String? { try? String(contentsOfFile: path, encoding: .utf8) }
        let marker = FileManager.default.fileExists(atPath: "/.dockerenv") || FileManager.default.fileExists(atPath: "/run/.containerenv")
        return fromLinux(sysVendor: file("/sys/class/dmi/id/sys_vendor"), productName: file("/sys/class/dmi/id/product_name"),
                         cpuinfo: file("/proc/cpuinfo"), containerMarker: marker, cgroup: file("/proc/1/cgroup"))
        #else
        return false
        #endif
    }

    /// SMBIOS manufacturer and model naming a hypervisor or a cloud VM (VMware, VirtualBox, QEMU, KVM, Xen, Parallels, Hyper-V, EC2, GCE...).
    public static func isVirtualHardware(manufacturer: String?, model: String?) -> Bool {
        let m = (manufacturer ?? "").lowercased(), p = (model ?? "").lowercased()
        if m.contains("microsoft") && p.contains("virtual machine") { return true }  // Hyper-V, Azure
        let both = m + " " + p
        return vendors.contains { both.contains($0) }
    }

    /// `/proc/cpuinfo` has the "hypervisor" CPU flag.
    public static func hasHypervisorFlag(_ cpuinfo: String?) -> Bool {
        for line in (cpuinfo ?? "").split(whereSeparator: \.isNewline) {
            let l = line.lowercased()
            guard l.hasPrefix("flags"), let colon = l.firstIndex(of: ":") else { continue }
            let flags = " " + String(l[l.index(after: colon)...]).replacingOccurrences(of: "\t", with: " ") + " "
            if flags.contains(" hypervisor ") { return true }
        }
        return false
    }

    /// A container marker file (/.dockerenv, /run/.containerenv), or a container runtime in /proc/1/cgroup.
    public static func isContainer(markerFile: Bool, cgroup: String?) -> Bool {
        if markerFile { return true }
        let c = (cgroup ?? "").lowercased()
        return containers.contains { c.contains($0) }
    }

    public static func fromLinux(sysVendor: String?, productName: String?, cpuinfo: String?, containerMarker: Bool, cgroup: String?) -> Bool {
        isVirtualHardware(manufacturer: sysVendor, model: productName) || hasHypervisorFlag(cpuinfo) || isContainer(markerFile: containerMarker, cgroup: cgroup)
    }

    /// `sysctl -n kern.hv_vmm_present` output: 1 inside a virtual machine.
    public static func fromSysctl(_ output: String?) -> Bool {
        let t = (output ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard let last = t.split(whereSeparator: { $0 == " " || $0 == ":" }).last else { return false }
        return last == "1"
    }
}
