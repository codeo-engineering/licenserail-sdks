"""Best-effort virtual machine and container detection (no admin rights). Sent as `virtualMachine` with activations and trials."""
from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path
from typing import Optional

#: Manufacturer/model words of hypervisors and clouds (Win32_ComputerSystem, /sys/class/dmi/id/sys_vendor + product_name).
VM_MARKERS = ("vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve", "amazon ec2",
              "google compute engine", "openstack", "digitalocean", "hetzner", "nutanix", "cloudstack")

#: /proc/1/cgroup words of container runtimes.
CONTAINER_MARKERS = ("docker", "kubepods", "containerd", "lxc", "libpod", "podman")


def is_vm_vendor(manufacturer: Optional[str], model: Optional[str]) -> bool:
    """True when a system manufacturer/model pair names a hypervisor or cloud VM (Hyper-V: Microsoft Corporation + Virtual Machine)."""
    maker, mod = (manufacturer or "").strip().lower(), (model or "").strip().lower()
    text = f"{maker} {mod}"
    if any(m in text for m in VM_MARKERS):
        return True
    return "microsoft" in maker and "virtual machine" in mod


def cpuinfo_has_hypervisor(cpuinfo: Optional[str]) -> bool:
    """True when a /proc/cpuinfo "flags" line has the "hypervisor" flag (set by every hypervisor on x86)."""
    for line in (cpuinfo or "").splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() in ("flags", "features") and "hypervisor" in value.split():
            return True
    return False


def cgroup_is_container(cgroup: Optional[str]) -> bool:
    """True when /proc/1/cgroup names a container runtime."""
    text = (cgroup or "").lower()
    return any(m in text for m in CONTAINER_MARKERS)


def sysctl_is_vm(value: Optional[str]) -> bool:
    """macOS `sysctl -n kern.hv_vmm_present`: "1" inside a virtual machine."""
    return (value or "").strip() == "1"


def parse_windows_system(output: Optional[str]) -> tuple[str, str]:
    """Splits the "Manufacturer|Model" line the Windows probe prints."""
    first = next((line for line in (output or "").splitlines() if line.strip()), "")
    maker, _, model = first.partition("|")
    return maker.strip(), model.strip()


def _run(cmd: list[str]) -> Optional[str]:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def detect_virtual_machine() -> bool:
    """True when this process runs in a virtual machine or a container (Windows, macOS, Linux). Never raises."""
    try:
        system = platform.system()
        if system == "Windows":
            out = _run(["powershell", "-NoProfile", "-Command",
                        '$c = Get-CimInstance Win32_ComputerSystem; "{0}|{1}" -f $c.Manufacturer, $c.Model'])
            return is_vm_vendor(*parse_windows_system(out))
        if system == "Darwin":
            return sysctl_is_vm(_run(["sysctl", "-n", "kern.hv_vmm_present"]))
        if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv") or cgroup_is_container(_read("/proc/1/cgroup")):
            return True
        if is_vm_vendor(_read("/sys/class/dmi/id/sys_vendor"), _read("/sys/class/dmi/id/product_name")):
            return True
        return cpuinfo_has_hypervisor(_read("/proc/cpuinfo"))
    except Exception:  # noqa: BLE001 - detection is best effort
        return False


__all__ = ["cgroup_is_container", "cpuinfo_has_hypervisor", "detect_virtual_machine", "is_vm_vendor", "parse_windows_system", "sysctl_is_vm"]
