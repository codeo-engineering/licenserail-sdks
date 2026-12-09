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

/// The commands, files, environment and platform fingerprint collection uses (tests pass fakes).
pub(crate) trait Sources {
    /// A command's stdout; None when it can't run.
    fn run(&self, cmd: &str, args: &[&str]) -> Option<String>;
    /// A file's trimmed content; None when missing, unreadable or empty.
    fn read(&self, path: &str) -> Option<String>;
    fn env(&self, name: &str) -> Option<String>;
    /// "windows", "macos" or "linux".
    fn os(&self) -> &'static str;
}

/// This device.
pub(crate) struct System;

impl Sources for System {
    fn run(&self, cmd: &str, args: &[&str]) -> Option<String> {
        run(cmd, args)
    }
    fn read(&self, path: &str) -> Option<String> {
        read(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    fn os(&self) -> &'static str {
        if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" }
    }
}

/// Linux disk id: the filesystem UUID of the root device (`blkid -s UUID -o value`, stdout only), like Go and .NET.
fn linux_root_uuid(src: &dyn Sources) -> Option<String> {
    let dev = root_device(&src.read("/proc/self/mountinfo")?)?;
    src.run("blkid", &["-s", "UUID", "-o", "value", &dev]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Hashes this device's identifiers for `product` (Windows, macOS, Linux).
pub fn collect_fingerprint(vendor: &str, product: &str) -> Fingerprint {
    collect_fingerprint_with(vendor, product, true, true)
}

/// Like `collect_fingerprint`, but with `include_disk_id` / `include_board_id` false that identifier isn't collected or sent (no
/// command runs and no file is read just for it; on macOS the system query that gives the serial number also returns the board
/// id, and it is discarded) and is sent as the placeholder `UNAVAILABLE` ("none"). See `Options::include_disk_id`.
pub fn collect_fingerprint_with(vendor: &str, product: &str, include_disk_id: bool, include_board_id: bool) -> Fingerprint {
    collect_from(&System, vendor, product, include_disk_id, include_board_id)
}

pub(crate) fn collect_from(src: &dyn Sources, vendor: &str, product: &str, include_disk_id: bool, include_board_id: bool) -> Fingerprint {
    let host = src.env("COMPUTERNAME").or_else(|| src.read("/etc/hostname")).or_else(|| src.run("hostname", &[]).map(|s| s.trim().to_string()));
    let os = src.os();
    let (machine, disk, board): (Option<String>, Option<String>, Option<String>) = if os == "windows" {
        let reg = src.run("reg", &["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"]).unwrap_or_default();
        let machine = reg.split_whitespace().skip_while(|w| *w != "REG_SZ").nth(1).map(str::to_string);
        let serial = |drive: &str| {
            let vol = src.run("cmd", &["/c", "vol", drive]).unwrap_or_default();
            vol.split_whitespace().last().map(|s| s.replace('-', "").to_uppercase()).filter(|s| s.len() == 8)
        };
        // C: first, so devices registered with it keep the same value; the system drive only when C: gives no serial.
        let disk = if !include_disk_id { None } else {
            serial("C:").or_else(|| {
                let system = src.env("SystemDrive").unwrap_or_default();
                let valid = system.len() == 2 && system.as_bytes()[0].is_ascii_alphabetic() && system.as_bytes()[1] == b':';
                if valid && !system.eq_ignore_ascii_case("C:") { serial(&system) } else { None }
            })
        };
        let board = if !include_board_id { None } else {
            src.run("powershell", &["-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID"]).map(|s| s.trim().to_string())
        };
        (machine, disk, board)
    } else if os == "macos" {
        // Also gives the machine id (serial number), so it runs with the board id off too; the UUID in it is then discarded.
        let io = src.run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]).unwrap_or_default();
        let disk = if !include_disk_id { None } else { src.run("diskutil", &["info", "/"]).and_then(|d| after(&d, "Volume UUID").map(str::to_string)) };
        let board = if !include_board_id { None } else { after(&io, "\"IOPlatformUUID\"").map(str::to_string) };
        (after(&io, "\"IOPlatformSerialNumber\"").map(str::to_string), disk, board)
    } else {
        let disk = if include_disk_id { linux_root_uuid(src) } else { None };
        let board = if include_board_id { src.read("/sys/class/dmi/id/product_uuid") } else { None };
        (src.read("/etc/machine-id").or_else(|| src.read("/var/lib/dbus/machine-id")), disk, board)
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
pub(crate) mod tests {
    use super::{collect_from, root_device, Sources};
    use crate::UNAVAILABLE;
    use std::cell::RefCell;

    /// Canned command output and files for one platform; records every command run and file read.
    pub(crate) struct Fake {
        pub os: &'static str,
        pub touched: RefCell<Vec<String>>,
    }

    impl Fake {
        pub fn new(os: &'static str) -> Self {
            Fake { os, touched: RefCell::new(Vec::new()) }
        }
        /// The first command or file only the disk or board id needs; None when none was touched.
        pub fn disk_or_board_touched(&self) -> Option<String> {
            const DISK_OR_BOARD: [&str; 6] = ["cmd", "diskutil", "blkid", "powershell", "/proc/self/mountinfo", "/sys/class/dmi/id/product_uuid"];
            self.touched.borrow().iter().find(|v| DISK_OR_BOARD.contains(&v.as_str())).cloned()
        }
    }

    impl Sources for Fake {
        fn run(&self, cmd: &str, _args: &[&str]) -> Option<String> {
            self.touched.borrow_mut().push(cmd.to_string());
            match cmd {
                "reg" => Some("    MachineGuid    REG_SZ    abc-123".into()),
                "cmd" => Some(" Volume Serial Number is ABCD-1234".into()),
                "powershell" => Some("4C4C4544-0031-3510-8052-B4C04F333232".into()),
                "ioreg" => Some("\"IOPlatformSerialNumber\" = \"C02X\"\n\"IOPlatformUUID\" = \"4C4C4544-0031-3510-8052-B4C04F333232\"".into()),
                "diskutil" => Some("Volume UUID: 1234ABCD-0000-1111-2222-333344445555".into()),
                "blkid" => Some("1234abcd-0000".into()),
                "hostname" => Some("host-1".into()),
                _ => None,
            }
        }
        fn read(&self, path: &str) -> Option<String> {
            self.touched.borrow_mut().push(path.to_string());
            match path {
                "/etc/machine-id" => Some("mid".into()),
                "/proc/self/mountinfo" => Some("36 35 98:0 / / rw - ext4 /dev/sda1 rw".into()),
                "/sys/class/dmi/id/product_uuid" => Some("4C4C4544-0031-3510-8052-B4C04F333232".into()),
                _ => None,
            }
        }
        fn env(&self, _name: &str) -> Option<String> {
            None
        }
        fn os(&self) -> &'static str {
            self.os
        }
    }

    #[test]
    fn disk_and_board_ids_can_be_left_out() {
        for os in ["windows", "macos", "linux"] {
            let all = collect_from(&Fake::new(os), "ten_x", "app", true, true);
            assert!(all.disk_id != UNAVAILABLE && all.board_id != UNAVAILABLE && all.host_name != UNAVAILABLE, "{os}: defaults {all:?}");
            let off = Fake::new(os);
            let none = collect_from(&off, "ten_x", "app", false, false);
            assert_eq!((none.disk_id.as_str(), none.board_id.as_str()), (UNAVAILABLE, UNAVAILABLE), "{os}");
            assert_eq!((&none.machine_id, &none.host_name), (&all.machine_id, &all.host_name), "{os}");
            assert_eq!(off.disk_or_board_touched(), None, "{os}: an excluded id was read");
            let disk_only = collect_from(&Fake::new(os), "ten_x", "app", true, false);
            assert_eq!((&disk_only.disk_id, disk_only.board_id.as_str()), (&all.disk_id, UNAVAILABLE), "{os}");
            let board_only = collect_from(&Fake::new(os), "ten_x", "app", false, true);
            assert_eq!((board_only.disk_id.as_str(), &board_only.board_id), (UNAVAILABLE, &all.board_id), "{os}");
        }
    }

    #[test]
    fn root_device_from_mountinfo() {
        let info = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n23 22 0:21 / /proc rw - proc proc rw\n";
        assert_eq!(root_device(info).as_deref(), Some("/dev/sda2"));
        assert_eq!(root_device("23 22 0:21 / /proc rw - proc proc rw\n"), None);
        // a container's overlay root: blkid then gives nothing, so the disk id stays "none"
        assert_eq!(root_device("1 0 0:1 / / rw - overlay overlay rw\n").as_deref(), Some("overlay"));
    }
}
