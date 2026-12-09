package licenserail

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

func run(name string, args ...string) string {
	out, err := runProbe(name, args...)
	if err != nil {
		return ""
	}
	return out
}

// runProbe runs a system command without a console window; it is killed after 5 seconds.
func runProbe(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	cmd.WaitDelay = time.Second // don't wait on pipes a killed process's children still hold
	out, err := cmd.Output()
	return string(out), err
}

func find(text, pattern string) string {
	m := regexp.MustCompile(`(?i)` + pattern).FindStringSubmatch(text)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func readFirst(paths ...string) string {
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// volumeSerial is the "XXXX-XXXX" serial "vol" prints for a drive, without the dash and in upper case; "" when unreadable.
func volumeSerial(run func(string, ...string) string, drive string) string {
	if m := regexp.MustCompile(`(?i)([0-9A-F]{4})-([0-9A-F]{4})`).FindStringSubmatch(run("cmd", "/c", "vol", drive)); len(m) == 3 {
		return strings.ToUpper(m[1] + m[2])
	}
	return ""
}

var placeholder = regexp.MustCompile(`(?i)^[0F]*$`)

// FingerprintOptions leave identifiers out of the collected fingerprint. An excluded identifier isn't collected or sent (no
// command runs and no file is read just for it; on macOS the system query that gives the serial number also returns the
// board ID, and it is discarded) and its part is Unavailable. See Options.ExcludeDiskID and Options.ExcludeBoardID.
type FingerprintOptions struct {
	ExcludeDiskID  bool
	ExcludeBoardID bool
}

// fingerprintRun and fingerprintRead run the commands and read the files fingerprint collection uses (replaced in tests).
var (
	fingerprintRun  = run
	fingerprintRead = readFirst
)

// CollectFingerprint hashes this device's identifiers for product (Windows, macOS, Linux).
func CollectFingerprint(vendor, product string) Fingerprint {
	return CollectFingerprintWith(vendor, product, FingerprintOptions{})
}

// CollectFingerprintWith is CollectFingerprint with identifiers left out as o says.
func CollectFingerprintWith(vendor, product string, o FingerprintOptions) Fingerprint {
	run, readFirst := fingerprintRun, fingerprintRead
	host, _ := os.Hostname()
	var machine, disk, board, osName string
	switch runtime.GOOS {
	case "windows":
		osName = "windows"
		machine = find(run("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid", "/reg:64"), `MachineGuid\s+REG_SZ\s+(\S+)`)
		if !o.ExcludeDiskID {
			disk = volumeSerial(run, "C:")
			// C: first, so the value of registered devices stays the same; the system drive only when C: has no serial (Windows on
			// another drive and no C: volume).
			if sys := strings.TrimSpace(os.Getenv("SystemDrive")); disk == "" && sys != "" && !strings.EqualFold(sys, "C:") {
				disk = volumeSerial(run, sys)
			}
		}
		if !o.ExcludeBoardID {
			board = strings.TrimSpace(run("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystemProduct).UUID"))
		}
	case "darwin":
		osName = "macos"
		io := run("ioreg", "-rd1", "-c", "IOPlatformExpertDevice") // also gives the machine id (serial number)
		machine = find(io, `"IOPlatformSerialNumber"\s*=\s*"([^"]+)"`)
		if !o.ExcludeBoardID {
			board = find(io, `"IOPlatformUUID"\s*=\s*"([^"]+)"`)
		}
		if !o.ExcludeDiskID {
			disk = find(run("diskutil", "info", "/"), `Volume UUID:\s*([0-9A-F-]+)`)
		}
		if h := strings.TrimSpace(run("scutil", "--get", "LocalHostName")); h != "" {
			host = h
		}
	default:
		osName = "linux"
		machine = readFirst("/etc/machine-id", "/var/lib/dbus/machine-id")
		if !o.ExcludeBoardID {
			board = readFirst("/sys/class/dmi/id/product_uuid")
		}
		if !o.ExcludeDiskID {
			for _, line := range strings.Split(readFirst("/proc/self/mountinfo"), "\n") {
				f := strings.Fields(line)
				for i, v := range f {
					if v == "-" && len(f) > 4 && f[4] == "/" && i+2 < len(f) {
						disk = strings.TrimSpace(run("blkid", "-s", "UUID", "-o", "value", f[i+2]))
					}
				}
			}
		}
	}
	if placeholder.MatchString(strings.ReplaceAll(board, "-", "")) {
		board = ""
	}
	return Fingerprint{
		MachineID: HashComponent(vendor, product, "machine", machine),
		DiskID:    HashComponent(vendor, product, "disk", disk),
		HostName:  HashComponent(vendor, product, "host", host),
		BoardID:   HashComponent(vendor, product, "board", board),
		OS:        osName,
	}
}
