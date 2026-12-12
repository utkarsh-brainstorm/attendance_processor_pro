"""
device_module/fk_client.py
==========================
Cross-platform client wrapper for Secureye / WitEasy FKAttend devices.
Includes concurrent multi-IP probing (.1 .. .5 sibling octets) so dynamic IPs
such as 192.168.000.001..005 are tested simultaneously and resolved immediately
when any host responds live.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from . import fk_protocol


def resource_path(*parts: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, *parts)


def user_config_dir() -> str:
    if os.name == "nt":
        root = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(root, "EasyWay")
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(xdg, "EasyWay")


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(user_config_dir(), "config.json")
CREATE_NO_WINDOW = 0x08000000

_VIRTUAL_ADAPTER_KEYWORDS = (
    "vethernet",
    "hyper-v",
    "wsl",
    "vmware",
    "virtualbox",
    "vbox",
    "loopback",
    "bluetooth",
    "teredo",
    "isatap",
)

_LINUX_VIRTUAL_IFACES = (
    "lo",
    "docker",
    "veth",
    "virbr",
    "lxcbr",
    "lxdbr",
    "incusbr",
    "podman",
    "cni",
    "br-",
    "tun",
    "tap",
    "wg",
    "tailscale",
)


def _subproc_kwargs() -> Dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": CREATE_NO_WINDOW}
    return {}


def default_config() -> Dict[str, Any]:
    downloads = os.path.join(os.path.expanduser("~"), "Downloads")
    export_dir = downloads if os.path.isdir(downloads) else os.path.expanduser("~")
    return {
        "host": "192.168.000.002",
        "port": 5005,
        "machine_no": 1,
        "password": 0,
        "export_dir": export_dir,
    }


def load_config() -> Dict[str, Any]:
    cfg = default_config()
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                for k in cfg:
                    if k in loaded and loaded[k] not in (None, ""):
                        cfg[k] = loaded[k]
        except Exception:
            pass
    return cfg


def save_config(new_cfg: Dict[str, Any]) -> Dict[str, Any]:
    cfg = load_config()
    for key in ("host", "export_dir"):
        if key in new_cfg and new_cfg[key] is not None:
            cfg[key] = str(new_cfg[key]).strip()
    for key in ("port", "machine_no", "password"):
        if key in new_cfg and new_cfg[key] not in (None, ""):
            cfg[key] = int(new_cfg[key])
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    return cfg


def normalize_ip_literal(host: str) -> Optional[str]:
    """Normalize dotted-quad IPv4 literals including zero-padded octets like 192.168.000.002."""
    cleaned = (host or "").strip()
    match = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", cleaned)
    if not match:
        return None
    octets: List[str] = []
    for part in match.groups():
        val = int(part, 10)
        if val < 0 or val > 255:
            return None
        octets.append(str(val))
    return ".".join(octets)


def expand_candidate_ips(resolved_ip: str) -> List[str]:
    """
    Build candidate IPs around resolved_ip, trying 5 sibling IPs with last octet
    set to 1, 2, 3, 4, 5 (and 6 if resolved_ip is already within 1..5).
    Preserves order and deduplicates.
    """
    parts = resolved_ip.split(".")
    candidates: List[str] = [resolved_ip]
    if len(parts) == 4:
        prefix = ".".join(parts[:3])
        for last in (1, 2, 3, 4, 5):
            ip = f"{prefix}.{last}"
            if ip not in candidates:
                candidates.append(ip)
        # If the initial IP was already in .1..5, add .6 so we probe at least 5 extra IPs too
        if len(candidates) < 6:
            extra = f"{prefix}.6"
            if extra not in candidates:
                candidates.append(extra)
    return candidates


def resolve_host(host: str, port: int = 5005) -> Tuple[Optional[str], Optional[str]]:
    """Resolve an IPv4 address (including zero-padded) or device hostname to an IPv4 string."""
    cleaned = (host or "").strip()
    if not cleaned:
        return None, "Please enter the machine's IP address or device name."

    normalized_ip = normalize_ip_literal(cleaned)
    if normalized_ip:
        return normalized_ip, None

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.version == 4:
            return str(ip_obj), None
    except ValueError:
        pass

    candidates = [cleaned]
    if "." not in cleaned:
        candidates.append(f"{cleaned}.local")

    last_err = None
    for candidate in candidates:
        try:
            infos = socket.getaddrinfo(candidate, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
            if infos:
                return infos[0][4][0], None
        except OSError as exc:
            last_err = exc

    return None, (
        f"Could not find an IP address for '{cleaned}' ({last_err}). "
        "Make sure your computer and the attendance machine are on the same Wi-Fi/LAN, or click 'Scan Wi-Fi'."
    )


def get_active_wifi_ssid() -> str:
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                text=True,
                errors="replace",
                timeout=5,
                **_subproc_kwargs(),
            )
            state_m = re.search(r"^\s*State\s*:\s*(.+)$", out, re.MULTILINE | re.IGNORECASE)
            ssid_m = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.MULTILINE | re.IGNORECASE)
            if state_m and "connected" in state_m.group(1).lower() and ssid_m:
                return ssid_m.group(1).strip()
        except Exception:
            pass
        return ""

    for cmd in (["iwgetid", "-r"], ["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"]):
        try:
            out = subprocess.check_output(cmd, text=True, errors="replace", timeout=4).strip()
            if cmd[0] == "iwgetid" and out:
                return out.splitlines()[0].strip()
            for line in out.splitlines():
                if line.startswith("yes:"):
                    return line.split(":", 1)[1].strip()
        except Exception:
            pass
    return ""


def _windows_physical_interfaces() -> List[Dict[str, str]]:
    adapters: List[Dict[str, str]] = []
    try:
        out = subprocess.check_output(
            ["ipconfig"],
            text=True,
            errors="replace",
            timeout=5,
            **_subproc_kwargs(),
        )
    except Exception:
        return adapters

    current_name = ""
    current_ip = ""
    current_mask = ""

    def flush() -> None:
        if not current_ip:
            return
        if current_ip.startswith("127.") or current_ip.startswith("169.254."):
            return
        lower_name = current_name.lower()
        if any(k in lower_name for k in _VIRTUAL_ADAPTER_KEYWORDS):
            return
        mask = current_mask or "255.255.255.0"
        try:
            net = ipaddress.ip_network(f"{current_ip}/{mask}", strict=False)
            scan_net = ipaddress.ip_network(f"{current_ip}/24", strict=False) if net.prefixlen < 24 else net
        except ValueError:
            scan_net = ipaddress.ip_network(f"{current_ip}/24", strict=False)
            net = scan_net
        adapters.append(
            {
                "name": current_name,
                "ip": current_ip,
                "mask": mask,
                "network": str(net),
                "scan_subnet": str(scan_net),
            }
        )

    for raw_line in out.splitlines():
        if not raw_line.strip():
            continue
        if not raw_line.startswith(" ") and raw_line.rstrip().endswith(":"):
            flush()
            current_name = raw_line.strip().rstrip(":")
            current_ip = ""
            current_mask = ""
            continue
        ip_m = re.search(r"IPv4 Address[.\s]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", raw_line, re.IGNORECASE)
        if ip_m:
            current_ip = ip_m.group(1)
            continue
        mask_m = re.search(r"Subnet Mask[.\s]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", raw_line, re.IGNORECASE)
        if mask_m:
            current_mask = mask_m.group(1)

    flush()
    return adapters


def _posix_physical_interfaces() -> List[Dict[str, str]]:
    adapters: List[Dict[str, str]] = []
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "up", "scope", "global"], text=True, timeout=4)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            iface = parts[1]
            if any(iface.startswith(prefix) for prefix in _LINUX_VIRTUAL_IFACES):
                continue
            cidr = parts[3]
            try:
                iface_ip = ipaddress.ip_interface(cidr)
                net = iface_ip.network
                scan_net = ipaddress.ip_network(f"{iface_ip.ip}/24", strict=False) if net.prefixlen < 24 else net
                adapters.append(
                    {
                        "name": iface,
                        "ip": str(iface_ip.ip),
                        "mask": str(net.netmask),
                        "network": str(net),
                        "scan_subnet": str(scan_net),
                    }
                )
            except ValueError:
                continue
    except Exception:
        pass

    if not adapters:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect(("8.8.8.8", 80))
            local_ip = sock.getsockname()[0]
            sock.close()
            if local_ip and not local_ip.startswith("127."):
                scan_net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
                adapters.append(
                    {
                        "name": "default",
                        "ip": local_ip,
                        "mask": "255.255.255.0",
                        "network": str(scan_net),
                        "scan_subnet": str(scan_net),
                    }
                )
        except Exception:
            pass

    return adapters


def _physical_ipv4_interfaces() -> List[Dict[str, str]]:
    return _windows_physical_interfaces() if os.name == "nt" else _posix_physical_interfaces()


def get_network_summary() -> Dict[str, Any]:
    adapters = _physical_ipv4_interfaces()
    ssid = get_active_wifi_ssid()
    local_ips = [a["ip"] for a in adapters]
    subnets = sorted({a["scan_subnet"] for a in adapters})
    return {
        "platform": sys.platform,
        "ssid": ssid,
        "adapters": adapters,
        "local_ips": local_ips,
        "subnets": subnets,
    }


def _enrich_connection_error(res: Dict[str, Any], resolved_ip: str, port: int) -> Dict[str, Any]:
    net_info = get_network_summary()
    ssid = net_info.get("ssid") or ""
    adapters = net_info.get("adapters") or []

    same_subnet = False
    try:
        target_addr = ipaddress.ip_address(resolved_ip)
        for adapter in adapters:
            if target_addr in ipaddress.ip_network(adapter["network"], strict=False):
                same_subnet = True
                break
    except ValueError:
        pass

    hints: List[str] = []
    if not adapters:
        hints.append("No active Wi-Fi or Ethernet network was detected on this machine.")
    elif not same_subnet:
        current_desc = (
            f"Wi-Fi '{ssid}' ({', '.join(a['ip'] for a in adapters)})"
            if ssid
            else ", ".join(f"{a['name']} ({a['ip']})" for a in adapters)
        )
        hints.append(
            f"Your computer is currently on {current_desc}, which is a different network from {resolved_ip}. "
            "Connect to the same Wi-Fi/router as the attendance machine and try again."
        )

    if hints:
        base_err = res.get("error") or f"Could not reach {resolved_ip}:{port}."
        res["error"] = f"{base_err} {' '.join(hints)}"
    res["network"] = net_info
    return res


def _probe_tcp(ip: str, port: int, timeout: float) -> Optional[Dict[str, Any]]:
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip, port))
        if err == 0:
            rtt_ms = round((time.perf_counter() - start) * 1000, 1)
            hostname = ""
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = ""
            return {"ip": ip, "port": port, "hostname": hostname, "rtt_ms": rtt_ms}
    except OSError:
        return None
    finally:
        sock.close()
    return None


def scan_network(port: int = 5005, timeout: float = 0.35) -> Dict[str, Any]:
    """Scan physical Wi-Fi / LAN subnets for devices listening on TCP port (default 5005)."""
    net_info = get_network_summary()
    adapters = net_info["adapters"]
    local_ips = net_info["local_ips"]
    ssid = net_info["ssid"]

    if not local_ips:
        return {
            "ok": False,
            "ssid": ssid,
            "local_ips": [],
            "subnets": [],
            "devices": [],
            "error": "No active Wi-Fi or Ethernet IPv4 network detected.",
        }

    targets: List[str] = []
    seen_subnets = set()
    local_ip_set = set(local_ips)
    for adapter in adapters:
        subnet_str = adapter["scan_subnet"]
        if subnet_str in seen_subnets:
            continue
        seen_subnets.add(subnet_str)
        net = ipaddress.ip_network(subnet_str, strict=False)
        for host in net.hosts():
            ip_str = str(host)
            if ip_str not in local_ip_set:
                targets.append(ip_str)

    found: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        futures = [pool.submit(_probe_tcp, ip, int(port), timeout) for ip in targets]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res is not None:
                found.append(res)

    found.sort(key=lambda item: tuple(int(part) for part in item["ip"].split(".")))
    return {
        "ok": True,
        "ssid": ssid,
        "local_ips": local_ips,
        "subnets": sorted(seen_subnets),
        "devices": found,
    }


def _try_single_test(ip: str, port: int, machine_no: int, password: int, timeout: float) -> Dict[str, Any]:
    try:
        res = fk_protocol.test_device(
            host=ip,
            port=port,
            machine_no=machine_no,
            password=password,
            timeout=timeout,
        )
        res["resolved_ip"] = ip
        return res
    except fk_protocol.FkProtocolError as exc:
        return {"ok": False, "error_code": exc.code, "error": str(exc), "resolved_ip": ip}
    except Exception as exc:
        return {"ok": False, "error_code": -1, "error": str(exc), "resolved_ip": ip}


def _probe_candidates_concurrently(
    candidates: List[str],
    port: int,
    machine_no: int,
    password: int,
    timeout: float = 2.5,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Probe all candidate IPs concurrently at once and return IMMEDIATELY as soon as any IP
    succeeds (live device found), stopping without blocking on remaining offline IPs.
    """
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(candidates)))
    fut_to_ip = {
        pool.submit(_try_single_test, ip, port, machine_no, password, timeout): ip
        for ip in candidates
    }
    pending = set(fut_to_ip.keys())
    failures: List[Dict[str, Any]] = []
    winner: Optional[Dict[str, Any]] = None

    try:
        while pending:
            done, pending = concurrent.futures.wait(
                pending, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for fut in done:
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {"ok": False, "error": str(exc), "resolved_ip": fut_to_ip[fut]}
                if res.get("ok"):
                    winner = res
                    # Stop immediately once a live IP responds
                    for p in pending:
                        p.cancel()
                    pool.shutdown(wait=False, cancel_futures=True)
                    return winner, failures
                else:
                    failures.append(res)
    finally:
        if winner is None:
            pool.shutdown(wait=False, cancel_futures=True)

    return None, failures


def test_connection(
    host: str,
    port: int = 5005,
    machine_no: int = 1,
    password: int = 0,
    probe_siblings: bool = True,
    timeout: float = 2.5,
) -> Dict[str, Any]:
    """
    Test device connectivity. When `probe_siblings=True` (default), simultaneously checks
    the entered IP plus .1/.2/.3/.4/.5 on the same /24 subnet and stops as soon as any
    host responds live.
    """
    host_str = (host or "").strip()
    candidates: List[str] = []

    if host_str:
        resolved_ip, err = resolve_host(host_str, int(port))
        if err or not resolved_ip:
            return {"ok": False, "error": err or "Invalid host."}
        candidates = expand_candidate_ips(resolved_ip) if probe_siblings else [resolved_ip]
    else:
        # No host entered yet — derive .1..5 candidates from active physical interfaces
        net_info = get_network_summary()
        for ip in net_info.get("local_ips") or []:
            parts = ip.split(".")
            if len(parts) == 4:
                prefix = ".".join(parts[:3])
                for last in (1, 2, 3, 4, 5):
                    cand = f"{prefix}.{last}"
                    if cand not in candidates:
                        candidates.append(cand)
        if not candidates:
            return {"ok": False, "error": "Please enter the machine's IP address."}
        resolved_ip = candidates[0]

    winner, failures = _probe_candidates_concurrently(
        candidates=candidates,
        port=int(port),
        machine_no=int(machine_no),
        password=int(password),
        timeout=timeout,
    )

    if winner is not None:
        live_ip = winner["resolved_ip"]
        winner["host"] = live_ip
        winner["entered_host"] = host_str or live_ip
        winner["port"] = int(port)
        winner["probed_ips"] = candidates
        winner["switched_ip"] = bool(resolved_ip and live_ip != resolved_ip)
        winner["network"] = get_network_summary()
        return winner

    # Pick most informative error (auth failure takes priority over timeout)
    best_fail = next(
        (f for f in failures if f.get("error_code") == -3),
        next((f for f in failures if f.get("resolved_ip") == resolved_ip), failures[0] if failures else {"ok": False, "error": "No device responded."}),
    )
    res = dict(best_fail)
    res["ok"] = False
    res["host"] = host_str
    res["resolved_ip"] = resolved_ip
    res["port"] = int(port)
    res["probed_ips"] = candidates
    res = _enrich_connection_error(res, resolved_ip, int(port))
    return res


def fetch_raw(
    host: str,
    port: int = 5005,
    machine_no: int = 1,
    password: int = 0,
    new_only: bool = False,
    probe_siblings: bool = True,
) -> Dict[str, Any]:
    """
    Fetch employees & punch logs from the biometric terminal.
    If the initial IP is unreachable and `probe_siblings=True`, automatically probes
    .1..5 on the same subnet to locate the live device IP first.
    """
    host_str = (host or "").strip()
    if not host_str:
        probe = test_connection("", port=port, machine_no=machine_no, password=password, probe_siblings=True)
        if not probe.get("ok"):
            return probe
        resolved_ip = probe["resolved_ip"]
    else:
        resolved_ip, err = resolve_host(host_str, int(port))
        if err or not resolved_ip:
            return {"ok": False, "error": err or "Invalid host."}

    candidates = expand_candidate_ips(resolved_ip) if probe_siblings else [resolved_ip]
    target_ip = resolved_ip

    try:
        res = fk_protocol.fetch_employees_and_punches(
            host=target_ip,
            port=int(port),
            machine_no=int(machine_no),
            password=int(password),
            new_only=new_only,
        )
    except fk_protocol.FkProtocolError as exc:
        if exc.code == -2 and probe_siblings and len(candidates) > 1:
            # Entered IP wasn't reachable — concurrently test sibling .1..5 IPs
            other_ips = [ip for ip in candidates if ip != target_ip]
            winner, _ = _probe_candidates_concurrently(
                candidates=other_ips,
                port=int(port),
                machine_no=int(machine_no),
                password=int(password),
                timeout=2.0,
            )
            if winner is not None:
                target_ip = winner["resolved_ip"]
                try:
                    res = fk_protocol.fetch_employees_and_punches(
                        host=target_ip,
                        port=int(port),
                        machine_no=int(machine_no),
                        password=int(password),
                        new_only=new_only,
                    )
                except fk_protocol.FkProtocolError as exc2:
                    res = {"ok": False, "error_code": exc2.code, "error": str(exc2)}
            else:
                res = {"ok": False, "error_code": exc.code, "error": str(exc)}
        else:
            res = {"ok": False, "error_code": exc.code, "error": str(exc)}

    res["host"] = target_ip if res.get("ok") else host_str
    res["resolved_ip"] = target_ip
    res["port"] = int(port)
    res["probed_ips"] = candidates
    if not res.get("ok"):
        res = _enrich_connection_error(res, target_ip, int(port))
    else:
        res["network"] = get_network_summary()
    return res
