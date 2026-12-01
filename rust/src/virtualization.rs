//! Best-effort virtual machine and container detection (no admin rights). Sent as `virtualMachine` with activations,
//! floating checkouts and trials.

use std::process::Command;

const VM_MARKERS: &[&str] = &[
    "vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve", "amazon ec2", "google compute engine",
    "openstack", "digitalocean", "hetzner", "nutanix", "cloudstack",
];

const CONTAINER_MARKERS: &[&str] = &["docker", "kubepods", "containerd", "lxc", "libpod", "podman"];

/// Whether a system manufacturer/model pair (Win32_ComputerSystem, /sys/class/dmi/id/sys_vendor and product_name) names a
/// hypervisor or cloud VM. Hyper-V: "Microsoft Corporation" + "Virtual Machine".
pub fn is_vm_vendor(manufacturer: &str, model: &str) -> bool {
    let maker = manufacturer.trim().to_lowercase();
    let model = model.trim().to_lowercase();
    let text = format!("{maker} {model}");
    VM_MARKERS.iter().any(|m| text.contains(*m)) || (maker.contains("microsoft") && model.contains("virtual machine"))
}

/// Whether a /proc/cpuinfo "flags" line has the "hypervisor" flag.
pub fn cpuinfo_has_hypervisor(cpuinfo: &str) -> bool {
    cpuinfo.lines().any(|line| match line.split_once(':') {
        Some((name, value)) => {
            let name = name.trim().to_lowercase();
            (name == "flags" || name == "features") && value.split_whitespace().any(|f| f == "hypervisor")
        }
        None => false,
    })
}

/// Whether /proc/1/cgroup names a container runtime.
pub fn cgroup_is_container(cgroup: &str) -> bool {
    let text = cgroup.to_lowercase();
    CONTAINER_MARKERS.iter().any(|m| text.contains(*m))
}

/// macOS `sysctl -n kern.hv_vmm_present`: "1" inside a virtual machine.
pub fn sysctl_is_vm(value: &str) -> bool {
    value.trim() == "1"
}

/// Splits the "Manufacturer|Model" line the Windows probe prints.
pub fn parse_windows_system(output: &str) -> (String, String) {
    let line = output.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let (maker, model) = line.split_once('|').unwrap_or((line, ""));
    (maker.trim().to_string(), model.trim().to_string())
}

fn run(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Whether this process runs in a virtual machine or a container (Windows, macOS, Linux).
pub fn detect_virtual_machine() -> bool {
    if cfg!(windows) {
        let out = run("powershell", &["-NoProfile", "-Command", "$c = Get-CimInstance Win32_ComputerSystem; \"{0}|{1}\" -f $c.Manufacturer, $c.Model"]);
        let (maker, model) = parse_windows_system(&out);
        is_vm_vendor(&maker, &model)
    } else if cfg!(target_os = "macos") {
        sysctl_is_vm(&run("sysctl", &["-n", "kern.hv_vmm_present"]))
    } else {
        std::path::Path::new("/.dockerenv").exists()
            || std::path::Path::new("/run/.containerenv").exists()
            || cgroup_is_container(&read("/proc/1/cgroup"))
            || is_vm_vendor(&read("/sys/class/dmi/id/sys_vendor"), &read("/sys/class/dmi/id/product_name"))
            || cpuinfo_has_hypervisor(&read("/proc/cpuinfo"))
    }
}
