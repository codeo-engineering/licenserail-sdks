//! Best-effort virtual machine and container detection (no admin rights). Sent as `virtualMachine` with activations,
//! floating checkouts and trials.
//!
//! The rules are the same in every LicenseRail SDK (license-rules.md, "Virtual machine detection"): a false positive refuses
//! a paying customer, so they are narrow. Cloud vendor names are not on the list (they also sell bare metal), and WSL is not
//! virtual.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

/// Hypervisor names, matched case-insensitively as whole words against "manufacturer model".
pub const VM_NAMES: &[&str] = &["VMware", "VirtualBox", "innotek", "QEMU", "KVM", "Xen", "HVM domU", "Parallels", "Bochs", "bhyve"];

const CONTAINER_MARKERS: &[&str] = &["docker", "kubepods", "containerd", "lxc"];

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether `name` occurs in `text` as a whole word (ASCII case-insensitive, like the regex `\bname\b`).
fn contains_word(text: &str, name: &str) -> bool {
    let (text, name) = (text.to_ascii_lowercase(), name.to_ascii_lowercase());
    let (t, n) = (text.as_bytes(), name.as_bytes());
    if n.is_empty() || n.len() > t.len() {
        return false;
    }
    (0..=t.len() - n.len()).any(|i| {
        &t[i..i + n.len()] == n && (i == 0 || !is_word_char(t[i - 1])) && (i + n.len() == t.len() || !is_word_char(t[i + n.len()]))
    })
}

/// Whether a system manufacturer/model pair (Win32_ComputerSystem, /sys/class/dmi/id/sys_vendor and product_name) names a
/// hypervisor. Hyper-V guest: manufacturer "Microsoft Corporation" and model "Virtual Machine".
pub fn is_vm_vendor(manufacturer: &str, model: &str) -> bool {
    let (maker, model) = (manufacturer.trim(), model.trim());
    let text = format!("{maker} {model}");
    VM_NAMES.iter().any(|n| contains_word(&text, n))
        || (maker.eq_ignore_ascii_case("Microsoft Corporation") && contains_word(model, "Virtual Machine"))
}

/// Whether a /proc/cpuinfo "flags" line has the "hypervisor" flag.
pub fn cpuinfo_has_hypervisor(cpuinfo: &str) -> bool {
    cpuinfo.lines().any(|line| match line.split_once(':') {
        Some((name, value)) => name.trim().eq_ignore_ascii_case("flags") && value.split_whitespace().any(|f| f == "hypervisor"),
        None => false,
    })
}

/// Whether /proc/1/cgroup names a container runtime (docker, kubepods, containerd, lxc).
pub fn cgroup_is_container(cgroup: &str) -> bool {
    let text = cgroup.to_lowercase();
    CONTAINER_MARKERS.iter().any(|m| text.contains(*m))
}

/// Whether /proc/sys/kernel/osrelease is a WSL kernel ("microsoft" or "WSL"); WSL is not reported as virtual.
pub fn is_wsl(osrelease: &str) -> bool {
    let text = osrelease.to_lowercase();
    text.contains("microsoft") || text.contains("wsl")
}

/// The Linux rule on already-read files: WSL is never virtual; a container file (/.dockerenv, /run/.containerenv), a container
/// cgroup, a hypervisor name or the hypervisor CPU flag is.
pub fn linux_is_virtual(osrelease: &str, container_file: bool, cgroup: &str, sys_vendor: &str, product_name: &str, cpuinfo: &str) -> bool {
    if is_wsl(osrelease) {
        return false;
    }
    container_file || cgroup_is_container(cgroup) || is_vm_vendor(sys_vendor, product_name) || cpuinfo_has_hypervisor(cpuinfo)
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

/// Runs a system command without a console window (Windows) and kills it after 5 seconds. None on an error, a failure exit
/// code or the timeout.
pub(crate) fn run_probe(cmd: &str, args: &[&str]) -> Option<String> {
    let mut command = Command::new(cmd);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let out = rx.recv_timeout(Duration::from_secs(1)).ok()?;
    status.success().then(|| String::from_utf8_lossy(&out).into_owned())
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn detect() -> Option<bool> {
    if cfg!(windows) {
        let out = run_probe(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", "$c = Get-CimInstance Win32_ComputerSystem; \"{0}|{1}\" -f $c.Manufacturer, $c.Model"],
        )?;
        let (maker, model) = parse_windows_system(&out);
        if maker.is_empty() && model.is_empty() {
            return None;
        }
        Some(is_vm_vendor(&maker, &model))
    } else if cfg!(target_os = "macos") {
        let out = run_probe("sysctl", &["-n", "kern.hv_vmm_present"]).filter(|o| !o.trim().is_empty())?;
        Some(sysctl_is_vm(&out))
    } else {
        let container_file = std::path::Path::new("/.dockerenv").exists() || std::path::Path::new("/run/.containerenv").exists();
        Some(linux_is_virtual(
            &read("/proc/sys/kernel/osrelease"),
            container_file,
            &read("/proc/1/cgroup"),
            &read("/sys/class/dmi/id/sys_vendor"),
            &read("/sys/class/dmi/id/product_name"),
            &read("/proc/cpuinfo"),
        ))
    }
}

static DETECTED: OnceLock<Option<bool>> = OnceLock::new();

/// Detected once per process: None when it can't be told (an error or the timeout; then nothing is sent).
pub(crate) fn detect_cached() -> Option<bool> {
    *DETECTED.get_or_init(detect)
}

/// Whether this process runs in a virtual machine or a container (Windows, macOS, Linux). Detected once per process; false
/// when it can't be told (the client then sends no `virtualMachine`).
pub fn detect_virtual_machine() -> bool {
    detect_cached().unwrap_or(false)
}
