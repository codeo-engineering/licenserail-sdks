"""Best-effort virtual machine and container detection (no admin rights). Sent as `virtualMachine` with activations and trials.

The rules are the same in every LicenseRail SDK (license-rules.md, "Virtual machine detection"): a false positive refuses a
paying customer, so they are narrow. Cloud vendor names are not on the list (they also sell bare metal), and WSL is not virtual.
"""
from __future__ import annotations

import os
import platform
import re
import subprocess
import threading
from pathlib import Path
from typing import Optional

#: Hypervisor names, matched case-insensitively as whole words against "manufacturer model".
VM_NAMES = ("VMware", "VirtualBox", "innotek", "QEMU", "KVM", "Xen", "HVM domU", "Parallels", "Bochs", "bhyve")

#: /proc/1/cgroup words of container runtimes.
CONTAINER_MARKERS = ("docker", "kubepods", "containerd", "lxc")

_VM_NAME = re.compile(r"\b(?:" + "|".join(re.escape(n) for n in VM_NAMES) + r")\b", re.IGNORECASE | re.ASCII)
_HYPER_V_MODEL = re.compile(r"\bvirtual machine\b", re.IGNORECASE | re.ASCII)

#: Windows: don't flash a console window from a GUI app (CREATE_NO_WINDOW).
CREATE_NO_WINDOW = 0x08000000


def is_vm_vendor(manufacturer: Optional[str], model: Optional[str]) -> bool:
    """True when a system manufacturer/model pair names a hypervisor (Hyper-V guest: Microsoft Corporation + Virtual Machine)."""
    maker, mod = (manufacturer or "").strip(), (model or "").strip()
    if _VM_NAME.search(f"{maker} {mod}"):
        return True
    return maker.lower() == "microsoft corporation" and bool(_HYPER_V_MODEL.search(mod))


def cpuinfo_has_hypervisor(cpuinfo: Optional[str]) -> bool:
    """True when a /proc/cpuinfo "flags" line has the "hypervisor" flag (set by every hypervisor on x86)."""
    for line in (cpuinfo or "").splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() == "flags" and "hypervisor" in value.split():
            return True
    return False


def cgroup_is_container(cgroup: Optional[str]) -> bool:
    """True when /proc/1/cgroup names a container runtime (docker, kubepods, containerd, lxc)."""
    text = (cgroup or "").lower()
    return any(m in text for m in CONTAINER_MARKERS)


def is_wsl(osrelease: Optional[str]) -> bool:
    """True when /proc/sys/kernel/osrelease is a WSL kernel ("microsoft" or "WSL"); WSL is not reported as virtual."""
    text = (osrelease or "").lower()
    return "microsoft" in text or "wsl" in text


def sysctl_is_vm(value: Optional[str]) -> bool:
    """macOS `sysctl -n kern.hv_vmm_present`: "1" inside a virtual machine."""
    return (value or "").strip() == "1"


def parse_windows_system(output: Optional[str]) -> tuple[str, str]:
    """Splits the "Manufacturer|Model" line the Windows probe prints."""
    first = next((line for line in (output or "").splitlines() if line.strip()), "")
    maker, _, model = first.partition("|")
    return maker.strip(), model.strip()


def linux_is_virtual(osrelease: Optional[str], container_file: bool, cgroup: Optional[str], sys_vendor: Optional[str],
                     product_name: Optional[str], cpuinfo: Optional[str]) -> bool:
    """The Linux rule on already-read files: a container is virtual, also on a WSL kernel (a Docker Desktop container runs on
    one); otherwise WSL is never virtual, and a hypervisor name or the hypervisor flag is."""
    if container_file or cgroup_is_container(cgroup):
        return True
    if is_wsl(osrelease):
        return False
    return is_vm_vendor(sys_vendor, product_name) or cpuinfo_has_hypervisor(cpuinfo)


def _run(cmd: list[str]) -> Optional[str]:
    """Runs a probe without a console window and with a 5-second timeout (the process is killed on timeout)."""
    flags = CREATE_NO_WINDOW if os.name == "nt" else 0
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False, creationflags=flags,
                            stdin=subprocess.DEVNULL)
    return result.stdout


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def _detect() -> Optional[bool]:
    try:
        system = platform.system()
        if system == "Windows":
            out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        '$c = Get-CimInstance Win32_ComputerSystem; "{0}|{1}" -f $c.Manufacturer, $c.Model'])
            maker, model = parse_windows_system(out)
            if not maker and not model:
                return None
            return is_vm_vendor(maker, model)
        if system == "Darwin":
            out = _run(["sysctl", "-n", "kern.hv_vmm_present"])
            return sysctl_is_vm(out) if out and out.strip() else None
        return linux_is_virtual(_read("/proc/sys/kernel/osrelease"),
                                os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"),
                                _read("/proc/1/cgroup"), _read("/sys/class/dmi/id/sys_vendor"),
                                _read("/sys/class/dmi/id/product_name"), _read("/proc/cpuinfo"))
    except Exception:  # noqa: BLE001 - detection is best effort: an error or timeout means "not detected"
        return None


#: How long a caller waits for the probe (the probe's own processes are killed after the same time).
PROBE_TIMEOUT = 5.0


class _Probe:
    """One background detection per process: started by start_detection() (the client's
    warm_up_virtual_machine_detection()) or by the first detect_virtual_machine() (activate, checkout, trial), awaited by
    detect_virtual_machine() for at most PROBE_TIMEOUT."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.done = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.result: Optional[bool] = None

    def start(self) -> None:
        with self.lock:
            if self.thread is None:
                self.thread = threading.Thread(target=self._run, name="licenserail-vm-probe", daemon=True)
                self.thread.start()

    def _run(self) -> None:
        try:
            self.result = _detect()
        finally:
            self.done.set()


_probe = _Probe()


def start_detection() -> None:
    """Starts the once-per-process detection on a background thread (no-op when it already started)."""
    _probe.start()


def detect_virtual_machine(timeout: Optional[float] = None) -> Optional[bool]:
    """True in a virtual machine or a container, False when not, None when it can't be told (error or timeout; then nothing is
    sent). Runs once per process on a background thread; waits for it at most `timeout` seconds (default 5); never raises."""
    probe = _probe
    probe.start()
    if not probe.done.wait(PROBE_TIMEOUT if timeout is None else timeout):
        return None
    return probe.result


__all__ = ["cgroup_is_container", "cpuinfo_has_hypervisor", "detect_virtual_machine", "is_vm_vendor", "is_wsl", "linux_is_virtual",
           "parse_windows_system", "start_detection", "sysctl_is_vm"]
