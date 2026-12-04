use crate::virtualization::run_probe as run;
use crate::{hash_component, Fingerprint};

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &text[text.find(marker)? + marker.len()..];
    let rest = rest.trim_start_matches(|c: char| c == ' ' || c == '=' || c == '"' || c == ':');
    rest.split(|c: char| c == '"' || c == '\n' || c == '\r').next().map(str::trim).filter(|s| !s.is_empty())
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// The device of the root mount in /proc/self/mountinfo (mount point "/", the source two fields after "-"), as Go and .NET read it.
pub(crate) fn root_device(mountinfo: &str) -> Option<String> {
    mountinfo.lines().find_map(|line| {
        let f: Vec<&str> = line.split(' ').collect();
        let dash = f.iter().position(|v| *v == "-")?;
        (f.len() > 4 && f[4] == "/" && dash > 0 && dash + 2 < f.len()).then(|| f[dash + 2].to_string())
    })
}

/// Linux disk id: the filesystem UUID of the root device (`blkid -s UUID -o value`, stdout only), like Go and .NET.
fn linux_root_uuid() -> Option<String> {
    let dev = root_device(&std::fs::read_to_string("/proc/self/mountinfo").ok()?)?;
    run("blkid", &["-s", "UUID", "-o", "value", &dev]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Hashes this device's identifiers for `product` (Windows, macOS, Linux).
pub fn collect_fingerprint(vendor: &str, product: &str) -> Fingerprint {
    let host = std::env::var("COMPUTERNAME").ok().or_else(|| read("/etc/hostname")).or_else(|| run("hostname", &[]).map(|s| s.trim().to_string()));
    let (machine, disk, board, os): (Option<String>, Option<String>, Option<String>, &str) = if cfg!(windows) {
        let reg = run("reg", &["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"]).unwrap_or_default();
        let machine = reg.split_whitespace().skip_while(|w| *w != "REG_SZ").nth(1).map(str::to_string);
        let serial = |drive: &str| {
            let vol = run("cmd", &["/c", "vol", drive]).unwrap_or_default();
            vol.split_whitespace().last().map(|s| s.replace('-', "").to_uppercase()).filter(|s| s.len() == 8)
        };
        // C: first, so devices registered with it keep the same value; the system drive only when C: gives no serial.
        let disk = serial("C:").or_else(|| {
            let system = std::env::var("SystemDrive").unwrap_or_default();
            let valid = system.len() == 2 && system.as_bytes()[0].is_ascii_alphabetic() && system.as_bytes()[1] == b':';
            if valid && !system.eq_ignore_ascii_case("C:") { serial(&system) } else { None }
        });
        let board = run("powershell", &["-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID"]).map(|s| s.trim().to_string());
        (machine, disk, board, "windows")
    } else if cfg!(target_os = "macos") {
        let io = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]).unwrap_or_default();
        let disk = run("diskutil", &["info", "/"]).and_then(|d| after(&d, "Volume UUID").map(str::to_string));
        (after(&io, "\"IOPlatformSerialNumber\"").map(str::to_string), disk, after(&io, "\"IOPlatformUUID\"").map(str::to_string), "macos")
    } else {
        (read("/etc/machine-id").or_else(|| read("/var/lib/dbus/machine-id")), linux_root_uuid(), read("/sys/class/dmi/id/product_uuid"), "linux")
    };
    let board = board.filter(|b| !b.replace('-', "").chars().all(|c| c == '0' || c == 'F' || c == 'f'));
    Fingerprint {
        machine_id: hash_component(vendor, product, "machine", machine.as_deref()),
        disk_id: hash_component(vendor, product, "disk", disk.as_deref()),
        host_name: hash_component(vendor, product, "host", host.as_deref()),
        board_id: hash_component(vendor, product, "board", board.as_deref()),
        os: Some(os.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::root_device;

    #[test]
    fn root_device_from_mountinfo() {
        let info = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n23 22 0:21 / /proc rw - proc proc rw\n";
        assert_eq!(root_device(info).as_deref(), Some("/dev/sda2"));
        assert_eq!(root_device("23 22 0:21 / /proc rw - proc proc rw\n"), None);
        // a container's overlay root: blkid then gives nothing, so the disk id stays "none"
        assert_eq!(root_device("1 0 0:1 / / rw - overlay overlay rw\n").as_deref(), Some("overlay"));
    }
}
