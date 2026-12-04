"""
REI - Parsers Puros para Salidas CLI Cisco IOS / IOS-XE (plugins/switches/cisco_parsers.py)

Módulo desacoplado de funciones puras sin estado y regex precompiladas a nivel de
módulo para optimizar CPU y memoria en Raspberry Pi Zero 2 W. Todas las funciones
se re-exportan desde `plugins/switches/cisco_ios.py` por retrocompatibilidad.
"""

from collections import defaultdict
import re
from typing import Any, Dict, Final, List, Optional, Sequence, Set, Tuple

from .base import regex_first_group

# =============================================================================
# PATRONES REGEX PRECOMPILADOS (CPU-friendly en Raspberry Pi Zero 2 W)
# =============================================================================

_CRITICAL_LOG_PATTERNS: Final[Tuple[re.Pattern, ...]] = (
    re.compile(r"%PM-4-ERR_DISABLE|%ERRDISABLE", re.IGNORECASE),
    re.compile(r"%ILPOWER-[0-4]-", re.IGNORECASE),
    re.compile(r"%PLATFORM_ENV-[0-4]-|%ENV_MON-[0-4]-", re.IGNORECASE),
    re.compile(r"%SPANTREE-[0-4]-", re.IGNORECASE),
    re.compile(r"%SYS-[0-3]-", re.IGNORECASE),
    re.compile(r"%LINK-3-UPDOWN", re.IGNORECASE),
    re.compile(r"DUPLEX_MISMATCH", re.IGNORECASE),
    re.compile(r"%PORT_SECURITY-2-", re.IGNORECASE),
    re.compile(r"MACFLAP|%SW_MATM-4-MACFLAP", re.IGNORECASE),
    re.compile(r"NATIVE_VLAN_MISMATCH", re.IGNORECASE),
    re.compile(r"%DHCP_SNOOPING-[0-4]-|%SW_DAI-[0-4]-", re.IGNORECASE),
    re.compile(r"%EC-[0-5]-", re.IGNORECASE),
)

_IOS_CLI_ERROR_TOKENS: Final[Tuple[str, ...]] = (
    "% invalid input detected",
    "% incomplete command",
    "% ambiguous command",
    "command authorization failed",
    "% lldp is not enabled",
    "% spanning tree is not enabled",
    "% dom is not supported",
    "optical monitoring is not available",
    "[error ejecutando",
)

_STACK_MEMBER_RE = re.compile(
    r"^\*?\s*\d+\s+\d+\s+(WS-C[A-Za-z0-9\-]+|C\d{4}[A-Za-z0-9\-]*)",
    re.MULTILINE,
)
_ENV_TABLE_PSU_RE = re.compile(
    r"^\s*\d+\s+Built-in\s+.*?\b(Good|OK|Faulty|Fail(?:ed)?|Bad|Not\s+Present)\b",
    re.IGNORECASE | re.MULTILINE,
)
_CPU_LINE_RE = re.compile(
    r"five\s+seconds:\s*(\d+)%(?:/(\d+)%)?;\s*one\s+minute:\s*(\d+)%;\s*five\s+minutes:\s*(\d+)%",
    re.IGNORECASE,
)
_MEMORY_LINE_RE = re.compile(
    r"Processor\s+Pool\s+Total:\s*(\d+)\s+Used:\s*(\d+)\s+Free:\s*(\d+)",
    re.IGNORECASE,
)
_POE_SUMMARY_RE = re.compile(
    r"^\s*\d+\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*$",
    re.MULTILINE,
)
_POE_PORT_RE = re.compile(
    r"^([A-Za-z]{2}\d+(?:/\d+){1,2})\s+(auto|static|off)\s+"
    r"(on|off|faulty|power-deny|err-disable)\s+(\d+(?:\.\d+)?)\s+(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
_IFACE_STATUS_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth|Po)\d+(?:/\d+)*)\s+.*?"
    r"\b(connected|notconnect|disabled|err-disabled|sfpAbsent|inactive)\b"
    r"\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$",
    re.IGNORECASE,
)
_IP_INT_BRIEF_RE = re.compile(
    r"^(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+"
    r"(up|down|administratively\s+down)\s+(up|down)",
    re.IGNORECASE,
)
_IFACE_ERRORS_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth|Po)\d+(?:/\d+)*)\s+([\d\s]+)$"
)
_ERR_DISABLED_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth|Po)\d+(?:/\d+)*)\s+.*?\berr-disabled\b\s+(\S+)",
    re.IGNORECASE,
)
_VLAN_BRIEF_RE = re.compile(
    r"^(\d{1,4})\s+(\S+)\s+(active|act/unsup|suspend)\b(.*)$",
    re.IGNORECASE,
)
_STP_TOTAL_RE = re.compile(
    r"^\s*Total\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
    re.MULTILINE | re.IGNORECASE,
)
_CDP_ROW_RE = re.compile(
    r"^(\S+)?\s*((?:Gig|Fas|Ten|Twe|Eth)\s*\d+(?:/\d+)*)\s+\d+\s+"
    r"[A-Z ]{1,12}\s+(\S+)\s+((?:Gig|Fas|Ten|Twe|Eth)\s*\d+(?:/\d+)*)",
    re.IGNORECASE,
)
_LLDP_ROW_RE = re.compile(
    r"^(\S+)?\s*((?:Gi|Fa|Te|Tw|Fo|Eth|Gig|Fas|Ten)\d+(?:/\d+)*)\s+"
    r"(\d+)\s+([A-Z,/\-]+)\s+(\S+)\s*$",
    re.IGNORECASE,
)
_TRUNK_MODE_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth|Po)\d+(?:/\d+)*)\s+"
    r"(on|desirable|auto|off|n-isl|nonegotiate)\s+"
    r"(\S+)\s+(trunking|not-trunking|other)\s+(\d+)\s*$",
    re.IGNORECASE,
)
_TRUNK_VLAN_LIST_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth|Po)\d+(?:/\d+)*)\s+([\d,\-]+|none)\s*$",
    re.IGNORECASE,
)
_MAC_ENTRY_RE = re.compile(
    r"^\s*(\d{1,4}|All)\s+"
    r"([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+"
    r"(DYNAMIC|STATIC|SELF|SECURE|CPU)\s+(\S+)",
    re.IGNORECASE,
)
_PORT_SEC_ROW_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth|Po)\d+(?:/\d+)*)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*$",
    re.IGNORECASE,
)
_STP_ROOT_ROW_RE = re.compile(
    r"^(VLAN\d{1,4}|\d{1,4})\s+(\d+)\s+([0-9a-fA-F.:-]+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s*(\S*)\s*$",
    re.IGNORECASE,
)
_STP_INCONSISTENT_ROW_RE = re.compile(
    r"^(VLAN\d{1,4}|MST\d+)\s+(\S+)\s+(.+?)\s*$",
    re.IGNORECASE,
)
_STP_DETAIL_VLAN_RE = re.compile(
    r"^\s*(VLAN\d{1,4}|MST\d+)\s+is\s+executing\b",
    re.IGNORECASE,
)
_STP_DETAIL_TCN_RE = re.compile(
    r"Number\s+of\s+topology\s+changes\s+(\d+)\s+last\s+change\s+occurred\s+(\S+)\s+ago",
    re.IGNORECASE,
)
_STP_DETAIL_FROM_RE = re.compile(
    r"^\s*from\s+(\S+)",
    re.IGNORECASE,
)
_PORT_CANON_RE = re.compile(
    r"^(GigabitEthernet|FastEthernet|TenGigabitEthernet|TwoGigabitEthernet|"
    r"FortyGigabitEthernet|Port-channel|Ethernet|Gig|Fas|Ten|Twe|Gi|Fa|Te|Tw|Fo|Po|Eth)"
    r"\s*(\d+(?:/\d+)*)$",
    re.IGNORECASE,
)

_PORT_PREFIX_MAP: Final[Dict[str, str]] = {
    "gigabitethernet": "Gi",
    "gig": "Gi",
    "gi": "Gi",
    "fastethernet": "Fa",
    "fas": "Fa",
    "fa": "Fa",
    "tengigabitethernet": "Te",
    "ten": "Te",
    "te": "Te",
    "twogigabitethernet": "Tw",
    "twe": "Tw",
    "tw": "Tw",
    "fortygigabitethernet": "Fo",
    "fo": "Fo",
    "port-channel": "Po",
    "po": "Po",
    "ethernet": "Eth",
    "eth": "Eth",
}


def is_ios_cli_error(output: str) -> bool:
    """Detecta si Cisco IOS rechazó el comando por sintaxis, privilegios o soporte."""
    low = (output or "").strip().lower()
    if not low:
        return False
    return any(tok in low for tok in _IOS_CLI_ERROR_TOKENS)


# Alias retrocompatible para consumidores internos existentes
_is_ios_cli_error = is_ios_cli_error


def canonicalize_cisco_port(port_name: str) -> str:
    """Normaliza nombres de interfaz Cisco (ej. 'GigabitEthernet1/0/3' -> 'Gi1/0/3')."""
    raw = (port_name or "").strip()
    m = _PORT_CANON_RE.match(raw)
    if not m:
        return raw
    prefix = _PORT_PREFIX_MAP.get(m.group(1).lower(), m.group(1))
    return f"{prefix}{m.group(2)}"


def vlan_id_in_spec(vlan_id: int, spec: str) -> bool:
    """Comprueba eficientemente si un ID de VLAN pertenece a una lista tipo '1,10-20,99'."""
    cleaned = (spec or "").strip().lower()
    if not cleaned or cleaned == "none":
        return False
    for token in cleaned.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if bounds[0].isdigit() and bounds[1].isdigit():
                lo, hi = int(bounds[0]), int(bounds[1])
                if lo <= vlan_id <= hi:
                    return True
        elif part.isdigit() and int(part) == vlan_id:
            return True
    return False


def parse_ios_age_to_seconds(age_str: str) -> Optional[int]:
    """
    Convierte una edad CLI de Cisco IOS a segundos.
    Soporta formatos 'HH:MM:SS' (ej. '00:02:15'), 'XdYh' (ej. '5d12h') y 'XwYd' (ej. '2w3d').
    """
    tok = (age_str or "").strip().lower()
    if not tok:
        return None
    hms = re.match(r"^(\d+):(\d{1,2}):(\d{1,2})$", tok)
    if hms:
        return int(hms.group(1)) * 3600 + int(hms.group(2)) * 60 + int(hms.group(3))

    total = 0
    matched = False
    for val_s, unit in re.findall(r"(\d+)([ywdhms])", tok):
        matched = True
        val = int(val_s)
        if unit == "y":
            total += val * 365 * 86400
        elif unit == "w":
            total += val * 7 * 86400
        elif unit == "d":
            total += val * 86400
        elif unit == "h":
            total += val * 3600
        elif unit == "m":
            total += val * 60
        elif unit == "s":
            total += val
    return total if matched else None


# =============================================================================
# PARSERS BASE (PROBLEMAS GENERALES)
# =============================================================================

def parse_show_version(text: str) -> Dict[str, Any]:
    """Parsea la salida de 'show version' en Cisco IOS / IOS-XE."""
    out = text or ""
    hostname = regex_first_group(r"^([A-Za-z0-9._\-]+)\s+uptime\s+is\b", out, re.MULTILINE)
    uptime = regex_first_group(r"uptime\s+is\s+(.+)", out, re.IGNORECASE)
    ios_version = regex_first_group(r"Version\s+([0-9A-Za-z.()\-]+)", out, re.IGNORECASE)
    reload_reason = regex_first_group(r"System\s+returned\s+to\s+ROM\s+by\s+(.+)", out, re.IGNORECASE)
    if not reload_reason:
        reload_reason = regex_first_group(r"Last\s+reload\s+reason\s*:\s*(.+)", out, re.IGNORECASE)

    model = regex_first_group(r"Model\s+number\s*:\s*([A-Za-z0-9\-_/]+)", out, re.IGNORECASE)
    if not model:
        model = regex_first_group(r"cisco\s+(WS-C[A-Za-z0-9\-]+|C\d{4}[A-Za-z0-9\-]*)", out, re.IGNORECASE)

    serial_number = regex_first_group(r"System\s+serial\s+number\s*:\s*([A-Za-z0-9]+)", out, re.IGNORECASE)
    if not serial_number:
        serial_number = regex_first_group(r"Processor\s+board\s+ID\s+([A-Za-z0-9]+)", out, re.IGNORECASE)

    stack_members = _STACK_MEMBER_RE.findall(out)

    return {
        "hostname": hostname,
        "model": model or "Cisco Catalyst",
        "serial_number": serial_number,
        "ios_version": ios_version,
        "uptime": uptime,
        "reload_reason": reload_reason,
        "stack_count": len(stack_members) if stack_members else 1,
    }


def parse_show_env(text: str) -> Dict[str, Any]:
    """Parsea la salida de 'show env all' (ventiladores, temperatura, PSU)."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "fan_status": "N/D",
            "temperature_status": "N/D",
            "temperature_c": None,
            "psu_status": "N/D",
            "issues": [],
        }

    fan_status = regex_first_group(r"FAN(?:\s+\d+)?\s+is\s+([A-Za-z0-9 \-]+)", out, re.IGNORECASE) or "OK"
    temp_status = regex_first_group(r"TEMPERATURE\s+is\s+([A-Za-z0-9 \-]+)", out, re.IGNORECASE) or "OK"
    temp_val_str = regex_first_group(r"Temperature\s+Value\s*:\s*(\d+)\s*Degree\s*Celsius", out, re.IGNORECASE)
    temp_c: Optional[int] = int(temp_val_str) if temp_val_str.isdigit() else None

    psu_matches = re.findall(r"POWER\s+is\s+([A-Za-z0-9 \-]+)", out, re.IGNORECASE)
    if psu_matches:
        psu_status = psu_matches[0].strip()
    else:
        table_psu = _ENV_TABLE_PSU_RE.search(out)
        psu_status = table_psu.group(1).strip() if table_psu else "OK"

    issues: List[str] = []
    for label, val in (("Ventilador", fan_status), ("Temperatura", temp_status), ("Fuente PSU", psu_status)):
        up = val.upper()
        if any(bad in up for bad in ("FAULT", "FAIL", "RED", "CRIT", "BAD")):
            issues.append(f"{label}: {val}")
        elif "YELLOW" in up or "WARN" in up:
            issues.append(f"{label}: {val}")

    if temp_c is not None and temp_c >= 65:
        issues.append(f"Temperatura elevada ({temp_c} C)")

    return {
        "fan_status": fan_status.strip(),
        "temperature_status": temp_status.strip(),
        "temperature_c": temp_c,
        "psu_status": psu_status.strip(),
        "issues": issues,
    }


def parse_cpu(text: str) -> Dict[str, Any]:
    """Parsea 'show processes cpu | include CPU'."""
    match = _CPU_LINE_RE.search(text or "")
    if not match:
        return {"cpu_5s": None, "cpu_1m": None, "cpu_5m": None}
    return {
        "cpu_5s": int(match.group(1)),
        "cpu_1m": int(match.group(3)),
        "cpu_5m": int(match.group(4)),
    }


def parse_memory(text: str) -> Dict[str, Any]:
    """Parsea 'show processes memory summary' o 'show processes memory'."""
    match = _MEMORY_LINE_RE.search(text or "")
    if not match:
        return {"total_bytes": None, "used_bytes": None, "free_bytes": None, "usage_pct": None}
    total = int(match.group(1))
    used = int(match.group(2))
    free = int(match.group(3))
    pct = round((used / float(total)) * 100.0, 1) if total > 0 else 0.0
    return {
        "total_bytes": total,
        "used_bytes": used,
        "free_bytes": free,
        "usage_pct": pct,
    }


def parse_power_inline(text: str) -> Dict[str, Any]:
    """
    Parsea 'show power inline' (crucial en Cisco Catalyst 2960-S PoE).
    Extrae presupuesto total, usado, disponible, puertos alimentados y fallas PoE.
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "supported": False,
            "budget_watts": None,
            "used_watts": None,
            "remaining_watts": None,
            "usage_pct": None,
            "active_ports": 0,
            "faulty_ports": [],
            "powered_ports": [],
        }

    budget: Optional[float] = None
    used: Optional[float] = None
    remaining: Optional[float] = None
    summary_match = _POE_SUMMARY_RE.search(out)
    if summary_match:
        budget = float(summary_match.group(1))
        used = float(summary_match.group(2))
        remaining = float(summary_match.group(3))

    powered_ports: List[Dict[str, Any]] = []
    faulty_ports: List[Dict[str, Any]] = []
    admin_off_ports: List[str] = []
    total_listed = 0

    for m in _POE_PORT_RE.finditer(out):
        total_listed += 1
        entry = {
            "port": m.group(1),
            "admin": m.group(2).lower(),
            "oper": m.group(3).lower(),
            "watts": float(m.group(4)),
            "device": m.group(5).strip()[:36],
        }
        if entry["admin"] == "off":
            admin_off_ports.append(entry["port"])
        if entry["oper"] == "on":
            powered_ports.append(entry)
        elif entry["oper"] in ("faulty", "power-deny", "err-disable"):
            faulty_ports.append(entry)

    usage_pct = round((used / budget) * 100.0, 1) if (budget and budget > 0 and used is not None) else None

    return {
        "supported": True,
        "budget_watts": budget,
        "used_watts": used,
        "remaining_watts": remaining,
        "usage_pct": usage_pct,
        "active_ports": len(powered_ports),
        "total_ports": total_listed,
        "admin_off_ports": admin_off_ports[:24],
        "faulty_ports": faulty_ports,
        "powered_ports": powered_ports,
    }


def parse_interfaces_status(text: str) -> Dict[str, Any]:
    """Parsea 'show interfaces status' para contar estados, uplinks 10G, half-duplex y puertos."""
    out = text or ""
    counts = {
        "total": 0,
        "connected": 0,
        "notconnect": 0,
        "disabled": 0,
        "err_disabled": 0,
        "other": 0,
    }
    uplinks_10g: List[Dict[str, str]] = []
    half_duplex_ports: List[Dict[str, str]] = []
    speed_degraded_ports: List[Dict[str, str]] = []
    err_disabled_ports: List[Dict[str, str]] = []
    ports: List[Dict[str, str]] = []

    for raw_line in out.splitlines():
        line = raw_line.strip()
        m = _IFACE_STATUS_RE.match(line)
        if not m:
            continue
        port = m.group(1)
        st = m.group(2).lower()
        vlan = m.group(3)
        duplex = m.group(4)
        speed = m.group(5)
        media = m.group(6).strip()

        ports.append(
            {
                "port": port,
                "status": st,
                "vlan": vlan,
                "duplex": duplex,
                "speed": speed,
                "media": media,
            }
        )

        counts["total"] += 1
        if st == "connected":
            counts["connected"] += 1
        elif st == "notconnect":
            counts["notconnect"] += 1
        elif st == "disabled":
            counts["disabled"] += 1
        elif st == "err-disabled":
            counts["err_disabled"] += 1
            err_disabled_ports.append({"port": port, "vlan": vlan, "status": st})
        else:
            counts["other"] += 1

        if port.lower().startswith("te") or "10g" in media.lower() or "10000" in speed:
            uplinks_10g.append(
                {
                    "port": port,
                    "status": st,
                    "vlan": vlan,
                    "speed": speed,
                    "media": media or "SFP+",
                }
            )

        if st == "connected" and "half" in duplex.lower():
            half_duplex_ports.append(
                {
                    "port": port,
                    "duplex": duplex,
                    "speed": speed,
                    "vlan": vlan,
                }
            )

        speed_norm = speed.lower().replace("a-", "")
        if st == "connected" and port.lower().startswith(("gi", "te", "tw")) and speed_norm in ("10", "100"):
            speed_degraded_ports.append(
                {
                    "port": port,
                    "speed": speed,
                    "duplex": duplex,
                    "vlan": vlan,
                    "severity": "WARN" if speed_norm == "10" else "INFO",
                }
            )

    return {
        "counts": counts,
        "uplinks_10g": uplinks_10g,
        "half_duplex_ports": half_duplex_ports,
        "speed_degraded_ports": speed_degraded_ports,
        "err_disabled_from_status": err_disabled_ports,
        "ports": ports,
    }


def parse_ip_int_brief(text: str) -> List[Dict[str, str]]:
    """Extrae interfaces L3/SVI con dirección IPv4 asignada desde 'show ip interface brief'."""
    ips: List[Dict[str, str]] = []
    for raw_line in (text or "").splitlines():
        m = _IP_INT_BRIEF_RE.match(raw_line.strip())
        if m:
            ips.append(
                {
                    "interface": m.group(1),
                    "ip": m.group(2),
                    "status": m.group(3).lower(),
                    "protocol": m.group(4).lower(),
                }
            )
    return ips


def parse_interface_errors(text: str) -> List[Dict[str, Any]]:
    """
    Parsea 'show interfaces counters errors' (dos bloques en Catalyst IOS) y devuelve
    los puertos que acumulan errores > 0 ordenados de mayor a menor.
    """
    port_totals: Dict[str, Dict[str, int]] = {}

    for raw_line in (text or "").splitlines():
        m = _IFACE_ERRORS_RE.match(raw_line.strip())
        if not m:
            continue
        port = m.group(1)
        nums = [int(tok) for tok in m.group(2).split() if tok.isdigit()]
        if not nums:
            continue
        entry = port_totals.setdefault(
            port,
            {"align": 0, "fcs": 0, "xmit": 0, "rcv": 0, "other": 0, "total": 0},
        )
        if entry["total"] == 0 and len(nums) >= 4:
            entry["align"] += nums[0]
            entry["fcs"] += nums[1]
            entry["xmit"] += nums[2]
            entry["rcv"] += nums[3]
            entry["other"] += sum(nums[4:])
        else:
            entry["other"] += sum(nums)
        entry["total"] = entry["align"] + entry["fcs"] + entry["xmit"] + entry["rcv"] + entry["other"]

    err_ports = [
        {"port": port, **vals}
        for port, vals in port_totals.items()
        if vals["total"] > 0
    ]
    err_ports.sort(key=lambda item: item["total"], reverse=True)
    return err_ports


def parse_err_disabled(text: str) -> List[Dict[str, str]]:
    """Parsea 'show interfaces status err-disabled'."""
    results: List[Dict[str, str]] = []
    for raw_line in (text or "").splitlines():
        m = _ERR_DISABLED_RE.match(raw_line.strip())
        if m:
            results.append({"port": m.group(1), "reason": m.group(2)})
    return results


def parse_vlan_brief(text: str) -> Dict[str, Any]:
    """Parsea 'show vlan brief' incluyendo puertos asignados y VLANs suspendidas."""
    vlans: List[Dict[str, Any]] = []
    suspended: List[Dict[str, str]] = []
    current_vlan: Optional[Dict[str, Any]] = None

    for raw_line in (text or "").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("VLAN", "----")):
            continue
        m = _VLAN_BRIEF_RE.match(stripped)
        if m:
            vid = int(m.group(1))
            if vid in (1002, 1003, 1004, 1005):
                current_vlan = None
                continue
            status = m.group(3).lower()
            ports_raw = (m.group(4) or "").strip()
            ports = [p.strip() for p in ports_raw.split(",") if p.strip()] if ports_raw else []
            item: Dict[str, Any] = {
                "id": str(vid),
                "name": m.group(2),
                "status": status,
                "ports": ports,
            }
            vlans.append(item)
            current_vlan = item
            if status != "active":
                suspended.append({"id": str(vid), "name": m.group(2), "status": status})
        elif current_vlan is not None and raw_line.startswith((" ", "\t")):
            # Continuación de lista de puertos en líneas siguientes
            extra_ports = [p.strip() for p in stripped.split(",") if p.strip()]
            if extra_ports and all(_PORT_CANON_RE.match(p) for p in extra_ports):
                current_vlan["ports"].extend(extra_ports)

    return {
        "count": len(vlans),
        "vlans": vlans[:32],
        "suspended_vlans": suspended,
    }


def parse_stp_summary(text: str) -> Dict[str, Any]:
    """Parsea 'show spanning-tree summary'."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {}
    mode = regex_first_group(r"Switch\s+is\s+in\s+(.+?)\s+mode", out, re.IGNORECASE) or "Desconocido"
    root_vlans = regex_first_group(r"Root\s+bridge\s+for:[ \t]*([^\r\n]+)", out, re.IGNORECASE)
    total_match = _STP_TOTAL_RE.search(out)
    return {
        "mode": mode.strip(),
        "root_for": root_vlans.strip() if root_vlans else "Ninguna",
        "blocking": int(total_match.group(1)) if total_match else 0,
        "listening": int(total_match.group(2)) if total_match else 0,
        "learning": int(total_match.group(3)) if total_match else 0,
        "forwarding": int(total_match.group(4)) if total_match else 0,
        "active": int(total_match.group(5)) if total_match else 0,
    }


def parse_cdp_neighbors(text: str) -> List[Dict[str, str]]:
    """Parsea 'show cdp neighbors' (incluyendo líneas partidas cuando Device ID es largo)."""
    neighbors: List[Dict[str, str]] = []
    pending_device = ""
    for raw_line in (text or "").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("Capability", "Device ID", "Total cdp", "-")):
            continue
        m = _CDP_ROW_RE.match(stripped)
        if m:
            dev_id = (m.group(1) or pending_device or "Vecino").strip()
            neighbors.append(
                {
                    "device_id": dev_id,
                    "local_intf": m.group(2).replace(" ", ""),
                    "platform": m.group(3),
                    "port_id": m.group(4).replace(" ", ""),
                    "protocol": "CDP",
                }
            )
            pending_device = ""
        elif len(stripped.split()) == 1 and not stripped.startswith("%"):
            pending_device = stripped
    return neighbors


def parse_lldp_neighbors(text: str) -> List[Dict[str, str]]:
    """Parsea 'show lldp neighbors' (estándar IEEE 802.1AB multi-vendor)."""
    if not text or is_ios_cli_error(text):
        return []
    neighbors: List[Dict[str, str]] = []
    pending_device = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("Capability", "Device ID", "Total entries", "-")):
            continue
        m = _LLDP_ROW_RE.match(stripped)
        if m:
            dev_id = (m.group(1) or pending_device or "Vecino-LLDP").strip()
            neighbors.append(
                {
                    "device_id": dev_id,
                    "local_intf": canonicalize_cisco_port(m.group(2)),
                    "platform": f"LLDP ({m.group(4)})",
                    "port_id": m.group(5).strip(),
                    "protocol": "LLDP",
                }
            )
            pending_device = ""
        elif len(stripped.split()) == 1 and not stripped.startswith("%"):
            pending_device = stripped
    return neighbors


def merge_neighbors(
    cdp: Sequence[Dict[str, str]],
    lldp: Sequence[Dict[str, str]],
) -> List[Dict[str, str]]:
    """Combina vecinos CDP y LLDP evitando duplicados por (puerto_local, device_id)."""
    merged: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    for entry in (*cdp, *lldp):
        key = (
            canonicalize_cisco_port(entry.get("local_intf", "")).lower(),
            entry.get("device_id", "").strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(dict(entry))
    return merged


def parse_logging(text: str, max_lines: int = 30) -> Dict[str, Any]:
    """Extrae las últimas líneas del buffer de logging y clasifica eventos críticos."""
    raw_lines = [
        ln.strip()
        for ln in (text or "").splitlines()
        if ln.strip() and "%" in ln
    ]
    recent = raw_lines[-max_lines:]
    critical = [
        ln for ln in recent
        if any(pat.search(ln) for pat in _CRITICAL_LOG_PATTERNS)
    ]
    return {
        "recent_lines": recent,
        "critical_events": critical[-15:],
        "total_captured": len(recent),
    }


# =============================================================================
# PARSERS FASE 1: VLANS_TRUNKS, MAC_TABLE Y STP AVANZADO
# =============================================================================

def parse_interfaces_trunk(text: str) -> Dict[str, Any]:
    """
    Parsea las 4 tablas de 'show interfaces trunk':
    modo/encapsulación/nativa, VLANs permitidas, VLANs activas y VLANs en forwarding.
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "count": 0,
            "trunks": [],
            "native_vlans": [],
            "dynamic_trunks": [],
        }

    trunks_by_port: Dict[str, Dict[str, Any]] = {}
    section = "mode"

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if "vlans allowed and active" in low:
            section = "active"
            continue
        if "vlans allowed on trunk" in low:
            section = "allowed"
            continue
        if "vlans in spanning tree forwarding" in low:
            section = "forwarding"
            continue
        if low.startswith("port") and "native vlan" in low:
            section = "mode"
            continue

        if section == "mode":
            m = _TRUNK_MODE_RE.match(line)
            if m:
                port = canonicalize_cisco_port(m.group(1))
                trunks_by_port[port] = {
                    "port": port,
                    "mode": m.group(2).lower(),
                    "encapsulation": m.group(3).lower(),
                    "status": m.group(4).lower(),
                    "native_vlan": m.group(5),
                    "allowed_vlans": "",
                    "active_vlans": "",
                    "forwarding_vlans": "",
                }
        else:
            mv = _TRUNK_VLAN_LIST_RE.match(line)
            if mv:
                port = canonicalize_cisco_port(mv.group(1))
                entry = trunks_by_port.setdefault(
                    port,
                    {
                        "port": port,
                        "mode": "unknown",
                        "encapsulation": "802.1q",
                        "status": "trunking",
                        "native_vlan": "",
                        "allowed_vlans": "",
                        "active_vlans": "",
                        "forwarding_vlans": "",
                    },
                )
                if section == "allowed":
                    entry["allowed_vlans"] = mv.group(2)
                elif section == "active":
                    entry["active_vlans"] = mv.group(2)
                elif section == "forwarding":
                    entry["forwarding_vlans"] = mv.group(2)

    trunks = list(trunks_by_port.values())
    native_vlans = sorted({t["native_vlan"] for t in trunks if t.get("native_vlan")})
    dynamic_trunks = [
        t["port"]
        for t in trunks
        if t.get("mode") in ("desirable", "auto")
    ]
    return {
        "count": len(trunks),
        "trunks": trunks,
        "native_vlans": native_vlans,
        "dynamic_trunks": dynamic_trunks,
    }


def parse_vtp_status(text: str) -> Dict[str, Any]:
    """Parsea 'show vtp status' (modo operativo, dominio, revisión y VLANs)."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {}
    mode = regex_first_group(r"VTP\s+Operating\s+Mode[ \t]*:[ \t]*([^\r\n]+)", out, re.IGNORECASE)
    domain = regex_first_group(r"VTP\s+Domain\s+Name[ \t]*:[ \t]*([^\r\n]*)", out, re.IGNORECASE)
    rev_str = regex_first_group(r"Configuration\s+Revision[ \t]*:[ \t]*(\d+)", out, re.IGNORECASE)
    existing_str = regex_first_group(r"Number\s+of\s+existing\s+VLANs[ \t]*:[ \t]*(\d+)", out, re.IGNORECASE)
    if not mode and not rev_str:
        return {}
    return {
        "mode": mode or "Desconocido",
        "domain": domain,
        "revision": int(rev_str) if rev_str.isdigit() else 0,
        "existing_vlans": int(existing_str) if existing_str.isdigit() else None,
    }


def parse_mac_count(text: str) -> Dict[str, Any]:
    """Parsea 'show mac address-table count' (IOS 15/XE) o 'show mac-address-table count' (IOS 12.2)."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "total_macs": 0,
            "dynamic_count": 0,
            "static_count": 0,
            "available_space": None,
            "capacity": None,
            "usage_pct": None,
            "per_vlan": [],
        }

    per_vlan: List[Dict[str, Any]] = []
    cur_vlan: Optional[str] = None
    cur_dyn = 0
    cur_stat = 0
    cur_tot = 0

    def flush_vlan() -> None:
        nonlocal cur_vlan, cur_dyn, cur_stat, cur_tot
        if cur_vlan is not None:
            per_vlan.append(
                {
                    "vlan": cur_vlan,
                    "dynamic": cur_dyn,
                    "static": cur_stat,
                    "total": cur_tot or (cur_dyn + cur_stat),
                }
            )
            cur_vlan = None
            cur_dyn = 0
            cur_stat = 0
            cur_tot = 0

    for raw_line in out.splitlines():
        line = raw_line.strip()
        vm = re.match(r"Mac\s+Entries\s+for\s+Vlan\s+(\d+)\s*:", line, re.IGNORECASE)
        if vm:
            flush_vlan()
            cur_vlan = vm.group(1)
            continue
        dm = re.match(r"Dynamic\s+Address\s+Count\s*:\s*(\d+)", line, re.IGNORECASE)
        if dm and cur_vlan is not None:
            cur_dyn = int(dm.group(1))
            continue
        sm = re.match(r"Static\s+Address\s+Count\s*:\s*(\d+)", line, re.IGNORECASE)
        if sm and cur_vlan is not None:
            cur_stat = int(sm.group(1))
            continue
        tm = re.match(r"Total\s+Mac\s+Addresses\s*:\s*(\d+)", line, re.IGNORECASE)
        if tm and cur_vlan is not None:
            cur_tot = int(tm.group(1))
            continue
    flush_vlan()

    dyn_total = sum(v["dynamic"] for v in per_vlan)
    stat_total = sum(v["static"] for v in per_vlan)
    total_macs = sum(v["total"] for v in per_vlan)

    criterion_str = regex_first_group(
        r"Total\s+Mac\s+Addresses\s+for\s+this\s+criterion\s*:\s*(\d+)",
        out,
        re.IGNORECASE,
    )
    if criterion_str.isdigit() and total_macs == 0:
        total_macs = int(criterion_str)

    avail_str = regex_first_group(
        r"Total\s+Mac\s+Address\s+Space\s+Available\s*:\s*(\d+)",
        out,
        re.IGNORECASE,
    )
    available_space: Optional[int] = int(avail_str) if avail_str.isdigit() else None
    capacity: Optional[int] = (total_macs + available_space) if available_space is not None else None
    usage_pct: Optional[float] = (
        round((total_macs / float(capacity)) * 100.0, 1)
        if (capacity and capacity > 0)
        else None
    )

    return {
        "total_macs": total_macs,
        "dynamic_count": dyn_total,
        "static_count": stat_total,
        "available_space": available_space,
        "capacity": capacity,
        "usage_pct": usage_pct,
        "per_vlan": per_vlan[:24],
    }


def parse_mac_table(
    text: str,
    trunk_ports: Optional[Sequence[str]] = None,
    multi_mac_threshold: int = 5,
) -> Dict[str, Any]:
    """
    Parsea 'show mac address-table dynamic' detectando:
    - Puertos de acceso (no-trunk, no Port-Channel) con > `multi_mac_threshold` MACs
      (posible mini-switch/hub no autorizado).
    - MACs duplicadas en más de un puerto dentro de la misma VLAN (bucle / flapping).
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "entries_parsed": 0,
            "top_ports": [],
            "multi_mac_access_ports": [],
            "duplicate_macs": [],
            "sample_entries": [],
        }

    trunk_set: Set[str] = {canonicalize_cisco_port(p).lower() for p in (trunk_ports or ())}
    port_macs: Dict[str, Set[str]] = defaultdict(set)
    port_vlans: Dict[str, Set[str]] = defaultdict(set)
    mac_to_ports: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
    sample_entries: List[Dict[str, str]] = []
    entries_parsed = 0

    for raw_line in out.splitlines():
        m = _MAC_ENTRY_RE.match(raw_line.strip())
        if not m:
            continue
        vlan = m.group(1)
        mac = m.group(2).lower()
        mac_type = m.group(3).upper()
        port_raw = m.group(4).strip()
        if port_raw.upper() in ("CPU", "DROP", "STATIC"):
            continue

        port = canonicalize_cisco_port(port_raw)
        entries_parsed += 1
        port_macs[port].add(mac)
        port_vlans[port].add(vlan)
        mac_to_ports[(vlan, mac)].add(port)
        if len(sample_entries) < 25:
            sample_entries.append(
                {"vlan": vlan, "mac": mac, "type": mac_type, "port": port}
            )

    top_ports: List[Dict[str, Any]] = []
    multi_mac_access_ports: List[Dict[str, Any]] = []

    for port, macs in sorted(port_macs.items(), key=lambda kv: len(kv[1]), reverse=True):
        p_low = port.lower()
        is_trunk = (p_low in trunk_set) or p_low.startswith("po")
        info = {
            "port": port,
            "count": len(macs),
            "vlans": sorted(port_vlans[port]),
            "is_trunk": is_trunk,
        }
        top_ports.append(info)
        if not is_trunk and len(macs) > multi_mac_threshold:
            multi_mac_access_ports.append(info)

    duplicate_macs = [
        {"vlan": vlan, "mac": mac, "ports": sorted(ports)}
        for (vlan, mac), ports in mac_to_ports.items()
        if len(ports) > 1
    ]

    return {
        "entries_parsed": entries_parsed,
        "top_ports": top_ports[:12],
        "multi_mac_access_ports": multi_mac_access_ports[:10],
        "duplicate_macs": duplicate_macs[:10],
        "sample_entries": sample_entries,
    }


def parse_port_security(text: str) -> Dict[str, Any]:
    """Parsea 'show port-security' identificando puertos asegurados y violaciones activas."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "supported": False,
            "secured_ports": [],
            "violation_ports": [],
            "total_violations": 0,
        }

    secured_ports: List[Dict[str, Any]] = []
    violation_ports: List[Dict[str, Any]] = []

    for raw_line in out.splitlines():
        m = _PORT_SEC_ROW_RE.match(raw_line.strip())
        if not m:
            continue
        entry = {
            "port": canonicalize_cisco_port(m.group(1)),
            "max_addr": int(m.group(2)),
            "current_addr": int(m.group(3)),
            "violations": int(m.group(4)),
            "action": m.group(5),
        }
        secured_ports.append(entry)
        if entry["violations"] > 0:
            violation_ports.append(entry)

    return {
        "supported": True,
        "secured_ports": secured_ports[:24],
        "violation_ports": violation_ports[:12],
        "total_violations": sum(p["violations"] for p in violation_ports),
    }


def parse_stp_root(text: str) -> List[Dict[str, Any]]:
    """Parsea 'show spanning-tree root' extrayendo Root ID, costo y Root Port por VLAN."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return []

    roots: List[Dict[str, Any]] = []
    for raw_line in out.splitlines():
        m = _STP_ROOT_ROW_RE.match(raw_line.strip())
        if not m:
            continue
        cost = int(m.group(4))
        root_port = canonicalize_cisco_port(m.group(5)) if m.group(5) else ""
        roots.append(
            {
                "vlan": m.group(1).upper(),
                "priority": int(m.group(2)),
                "root_mac": m.group(3).lower(),
                "cost": cost,
                "root_port": root_port or "LOCAL_ROOT",
                "is_local_root": (cost == 0 and not root_port),
            }
        )
    return roots[:24]


def parse_stp_inconsistent(text: str) -> List[Dict[str, str]]:
    """Parsea 'show spanning-tree inconsistentports' (PVID_Inc, Root_Inc, Loop_Inc)."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return []

    items: List[Dict[str, str]] = []
    for raw_line in out.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("Name", "----", "Number of inconsistent")):
            continue
        m = _STP_INCONSISTENT_ROW_RE.match(stripped)
        if m:
            items.append(
                {
                    "vlan": m.group(1).upper(),
                    "port": canonicalize_cisco_port(m.group(2)),
                    "reason": m.group(3).strip(),
                }
            )
    return items[:20]


def parse_stp_detail_tcn(
    text: str,
    recent_window_seconds: int = 900,
    min_changes_warn: int = 10,
) -> Dict[str, Any]:
    """
    Parsea 'show spanning-tree detail' (o su variante filtrada con pipe) para detectar
    tormentas o cambios frecuentes de topología (TCN) recientes por VLAN.
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "vlans": [],
            "unstable_vlans": [],
            "max_topology_changes": 0,
            "most_recent_change": "",
        }

    vlans: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for raw_line in out.splitlines():
        vm = _STP_DETAIL_VLAN_RE.match(raw_line)
        if vm:
            current = {
                "vlan": vm.group(1).upper(),
                "topology_changes": 0,
                "last_change": "",
                "last_change_seconds": None,
                "last_change_from": "",
            }
            vlans.append(current)
            continue

        if current is None:
            continue

        tm = _STP_DETAIL_TCN_RE.search(raw_line)
        if tm:
            current["topology_changes"] = int(tm.group(1))
            current["last_change"] = tm.group(2)
            current["last_change_seconds"] = parse_ios_age_to_seconds(tm.group(2))
            continue

        fm = _STP_DETAIL_FROM_RE.match(raw_line)
        if fm and not current["last_change_from"]:
            current["last_change_from"] = canonicalize_cisco_port(fm.group(1))

    unstable = [
        item
        for item in vlans
        if item["topology_changes"] >= min_changes_warn
        and item["last_change_seconds"] is not None
        and item["last_change_seconds"] <= recent_window_seconds
    ]

    max_tcn = max((item["topology_changes"] for item in vlans), default=0)
    with_age = [item for item in vlans if item["last_change_seconds"] is not None]
    most_recent = min(with_age, key=lambda x: x["last_change_seconds"]) if with_age else None

    return {
        "vlans": vlans[:24],
        "unstable_vlans": unstable[:12],
        "max_topology_changes": max_tcn,
        "most_recent_change": most_recent["last_change"] if most_recent else "",
    }



# =============================================================================
# PARSERS FASE 2: ETHERCHANNEL/LACP, OPTICA SFP (DOM), POE POLICE Y DHCP/L3
# =============================================================================

_ETHERCHANNEL_ROW_RE = re.compile(
    r"^(\d+)\s+(Po\d+)\(([^)]+)\)\s+(\S+)(?:\s+(.*))?$",
    re.IGNORECASE,
)
_ETHERCHANNEL_MEMBER_RE = re.compile(
    r"((?:Gi|Fa|Te|Tw|Fo|Eth)\d+(?:/\d+)*)\(([^)]+)\)",
    re.IGNORECASE,
)
_DOM_DETAIL_ROW_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth)\d+(?:/\d+)*)\s+"
    r"(-?\d+(?:\.\d+)?(?:\+\+|\+|--|-)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?|N/A)",
    re.IGNORECASE,
)
_DOM_COMPACT_ROW_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth)\d+(?:/\d+)*)\s+"
    r"(-?\d+(?:\.\d+)?(?:\+\+|\+|--|-)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?(?:\+\+|\+|--|-)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?(?:\+\+|\+|--|-)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?(?:\+\+|\+|--|-)?|N/A)\s+"
    r"(-?\d+(?:\.\d+)?(?:\+\+|\+|--|-)?|N/A)",
    re.IGNORECASE,
)
_POE_POLICE_ROW_RE = re.compile(
    r"^((?:Gi|Fa|Te|Tw|Fo|Eth)\d+(?:/\d+)*)\s+(auto|static|off)\s+"
    r"([A-Za-z0-9\-/]+)\s+(\d+(?:\.\d+)?|n/a)\s+(\d+(?:\.\d+)?|n/a)\s+"
    r"(\S+)\s+(\S+)",
    re.IGNORECASE,
)
_DHCP_SNOOP_IFACE_RE = re.compile(
    r"^(\S+)\s+(yes|no)\s+(yes|no|n/a)\s+(\S+)",
    re.IGNORECASE,
)
_DAI_STATS_ROW_RE = re.compile(
    r"^(\d{1,4})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
)
_ARP_ROW_RE = re.compile(
    r"^Internet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+|-)\s+"
    r"([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|Incomplete)\s+(\S+)(?:\s+(\S+))?",
    re.IGNORECASE,
)


def parse_etherchannel_summary(text: str) -> List[Dict[str, Any]]:
    """
    Parsea 'show etherchannel summary' detectando grupos LAG/LACP/PAgP,
    estado del Port-Channel (SU/SD/RU/RD) y miembros caídos o suspendidos.
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return []

    channels: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for raw_line in out.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("Flags:", "Number of", "Group", "----")):
            continue
        m = _ETHERCHANNEL_ROW_RE.match(stripped)
        if m:
            flags = m.group(3).upper()
            tail = m.group(5) or ""
            members = [
                {
                    "port": canonicalize_cisco_port(mm.group(1)),
                    "flag": mm.group(2),
                    "active": mm.group(2).upper() == "P",
                }
                for mm in _ETHERCHANNEL_MEMBER_RE.finditer(tail)
            ]
            is_up = "U" in flags and "D" not in flags
            current = {
                "group": m.group(1),
                "port_channel": m.group(2),
                "flags": flags,
                "protocol": m.group(4),
                "status": "up" if is_up else "down",
                "members": members,
                "degraded": False,
            }
            channels.append(current)
        elif current is not None and raw_line.startswith((" ", "\t")):
            extra = [
                {
                    "port": canonicalize_cisco_port(mm.group(1)),
                    "flag": mm.group(2),
                    "active": mm.group(2).upper() == "P",
                }
                for mm in _ETHERCHANNEL_MEMBER_RE.finditer(stripped)
            ]
            if extra:
                current["members"].extend(extra)

    for ch in channels:
        members = ch["members"]
        has_bad_member = any(not mb["active"] for mb in members)
        ch["degraded"] = (ch["status"] != "up") or has_bad_member or (len(members) == 0)

    return channels[:16]


def _parse_dom_number(raw: str) -> Tuple[Optional[float], str]:
    """Extrae valor numérico y marcador de alarma opcional (++/+/-/--) en DOM."""
    tok = (raw or "").strip()
    if not tok or tok.upper() == "N/A":
        return None, ""
    marker = ""
    for suffix in ("++", "--", "+", "-"):
        if tok.endswith(suffix) and len(tok) > len(suffix):
            marker = suffix
            tok = tok[: -len(suffix)]
            break
    try:
        return float(tok), marker
    except ValueError:
        return None, ""


def parse_transceiver_detail(text: str) -> List[Dict[str, Any]]:
    """
    Parsea 'show interfaces transceiver detail' y la tabla compacta
    'show interfaces transceiver' (DOM/DDM óptico de módulos SFP/SFP+).
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return []

    by_port: Dict[str, Dict[str, Any]] = {}
    section = ""
    is_compact = False

    def get_entry(port_raw: str) -> Dict[str, Any]:
        port = canonicalize_cisco_port(port_raw)
        return by_port.setdefault(
            port,
            {
                "port": port,
                "temp_c": None,
                "voltage_v": None,
                "tx_dbm": None,
                "rx_dbm": None,
                "status": "OK",
                "alerts": [],
            },
        )

    def escalate(entry: Dict[str, Any], sev: str, msg: str) -> None:
        entry["alerts"].append(msg)
        if sev == "CRIT":
            entry["status"] = "CRIT"
        elif sev == "WARN" and entry["status"] != "CRIT":
            entry["status"] = "WARN"

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()

        # Detectar tabla compacta ('show interfaces transceiver')
        if "temp" in low and "tx" in low and "rx" in low:
            is_compact = True
            section = "compact"
            continue

        # Detectar encabezados de secciones en 'show interfaces transceiver detail'
        if "temperature" in low and ("threshold" in low or "high alarm" in low or "celsius" in low or "port" in low):
            is_compact = False
            section = "temp"
            continue
        if "voltage" in low and ("threshold" in low or "high alarm" in low or "volts" in low or "port" in low):
            is_compact = False
            section = "voltage"
            continue
        if "current" in low and ("threshold" in low or "high alarm" in low or "milliamp" in low or "port" in low):
            is_compact = False
            section = "current"
            continue
        if "transmit power" in low or ("tx power" in low and not is_compact):
            is_compact = False
            section = "tx"
            continue
        if "receive power" in low or ("rx power" in low and not is_compact):
            is_compact = False
            section = "rx"
            continue

        if is_compact:
            mc = _DOM_COMPACT_ROW_RE.match(line)
            if not mc:
                continue
            entry = get_entry(mc.group(1))
            t_val, t_mk = _parse_dom_number(mc.group(2))
            v_val, _ = _parse_dom_number(mc.group(3))
            tx_val, tx_mk = _parse_dom_number(mc.group(5))
            rx_val, rx_mk = _parse_dom_number(mc.group(6))
            entry["temp_c"] = t_val
            entry["voltage_v"] = v_val
            entry["tx_dbm"] = tx_val
            entry["rx_dbm"] = rx_val
            for lbl, val, mk, unit in (
                ("Temp", t_val, t_mk, "C"),
                ("TX", tx_val, tx_mk, "dBm"),
                ("RX", rx_val, rx_mk, "dBm"),
            ):
                if mk in ("++", "--"):
                    escalate(entry, "CRIT", f"{lbl} en alarma ({val} {unit})")
                elif mk in ("+", "-"):
                    escalate(entry, "WARN", f"{lbl} en advertencia ({val} {unit})")
            if rx_val is not None and rx_val <= -20.0 and not rx_mk:
                escalate(entry, "WARN", f"RX optica debil ({rx_val} dBm)")
            continue

        if section in ("temp", "voltage", "tx", "rx"):
            md = _DOM_DETAIL_ROW_RE.match(line)
            if not md:
                continue
            entry = get_entry(md.group(1))
            val, marker = _parse_dom_number(md.group(2))
            hi_alarm, _ = _parse_dom_number(md.group(3))
            hi_warn, _ = _parse_dom_number(md.group(4))
            lo_warn, _ = _parse_dom_number(md.group(5))
            lo_alarm, _ = _parse_dom_number(md.group(6))

            field_map = {
                "temp": ("temp_c", "Temperatura SFP", "C"),
                "voltage": ("voltage_v", "Voltaje SFP", "V"),
                "tx": ("tx_dbm", "TX optica", "dBm"),
                "rx": ("rx_dbm", "RX optica", "dBm"),
            }
            key_name, label, unit = field_map[section]
            entry[key_name] = val

            if val is None:
                continue
            if marker in ("++", "--") or (hi_alarm is not None and val >= hi_alarm) or (lo_alarm is not None and val <= lo_alarm):
                escalate(entry, "CRIT", f"{label} fuera de umbral critico ({val} {unit})")
            elif marker in ("+", "-") or (hi_warn is not None and val >= hi_warn) or (lo_warn is not None and val <= lo_warn):
                escalate(entry, "WARN", f"{label} en umbral de alerta ({val} {unit})")

    return list(by_port.values())[:24]


def parse_power_inline_police(text: str) -> Dict[str, Any]:
    """Parsea 'show power inline police' detectando sobreconsumos PoE (overdrawn)."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "supported": False,
            "policed_ports": [],
            "overdrawn_ports": [],
        }

    policed: List[Dict[str, Any]] = []
    overdrawn: List[Dict[str, Any]] = []

    for raw_line in out.splitlines():
        m = _POE_POLICE_ROW_RE.match(raw_line.strip())
        if not m:
            continue
        cutoff = None if m.group(4).lower() == "n/a" else float(m.group(4))
        oper_p = None if m.group(5).lower() == "n/a" else float(m.group(5))
        oper_st = m.group(3).lower()
        entry = {
            "port": canonicalize_cisco_port(m.group(1)),
            "admin": m.group(2).lower(),
            "oper": oper_st,
            "cutoff_watts": cutoff,
            "oper_watts": oper_p,
            "priority": m.group(6).lower(),
            "action": m.group(7).lower(),
        }
        policed.append(entry)
        is_over = (
            any(tok in oper_st for tok in ("overdrawn", "faulty", "deny", "err-disable"))
            or (cutoff is not None and oper_p is not None and oper_p > cutoff)
        )
        if is_over:
            overdrawn.append(entry)

    return {
        "supported": len(policed) > 0,
        "policed_ports": policed[:24],
        "overdrawn_ports": overdrawn[:12],
    }


def parse_ip_default_gateway(text: str) -> str:
    """Extrae la puerta de enlace por defecto desde 'show ip default-gateway' o 'show ip route'."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return ""
    if "not set" in out.lower():
        return ""
    gw = regex_first_group(
        r"Gateway\s+of\s+last\s+resort\s+is\s+(\d{1,3}(?:\.\d{1,3}){3})\b",
        out,
        re.IGNORECASE,
    )
    if gw:
        return gw
    gw = regex_first_group(
        r"0\.0\.0\.0/0\s+\[[^\]]+\]\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})\b",
        out,
        re.IGNORECASE,
    )
    if gw:
        return gw
    gw = regex_first_group(
        r"(?:Default\s+gateway\s+is\s+)?^(\d{1,3}(?:\.\d{1,3}){3})\s*$",
        out,
        re.IGNORECASE | re.MULTILINE,
    )
    return gw


def parse_dhcp_snooping(text: str) -> Dict[str, Any]:
    """
    Parsea 'show ip dhcp snooping' detectando si está activo, VLANs operativas
    y lista de puertos trusted/untrusted.
    """
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "supported": False,
            "enabled": False,
            "configured_vlans": "",
            "operational_vlans": "",
            "trusted_ports": [],
            "untrusted_ports": [],
        }

    enabled = bool(re.search(r"Switch\s+DHCP\s+snooping\s+is\s+enabled", out, re.IGNORECASE))
    configured_vlans = ""
    operational_vlans = ""
    trusted_ports: List[str] = []
    untrusted_ports: List[str] = []

    lines = [ln.strip() for ln in out.splitlines()]
    in_iface_table = False
    for idx, line in enumerate(lines):
        low = line.lower()
        if "configured on following vlans:" in low and idx + 1 < len(lines):
            nxt = lines[idx + 1]
            if nxt and not nxt.lower().startswith("dhcp"):
                configured_vlans = nxt
            continue
        if "operational on following vlans:" in low and idx + 1 < len(lines):
            nxt = lines[idx + 1]
            if nxt and not nxt.lower().startswith(("dhcp", "insertion", "interface")):
                operational_vlans = nxt
            continue
        if low.startswith("interface") and "trusted" in low:
            in_iface_table = True
            continue
        if in_iface_table:
            if not line or line.startswith("---"):
                continue
            m = _DHCP_SNOOP_IFACE_RE.match(line)
            if m:
                port = canonicalize_cisco_port(m.group(1))
                if m.group(2).lower() == "yes":
                    trusted_ports.append(port)
                else:
                    untrusted_ports.append(port)

    return {
        "supported": True,
        "enabled": enabled,
        "configured_vlans": configured_vlans,
        "operational_vlans": operational_vlans,
        "trusted_ports": trusted_ports[:16],
        "untrusted_ports": untrusted_ports[:24],
    }


def parse_dhcp_snooping_stats(text: str) -> Dict[str, Any]:
    """Parsea 'show ip dhcp snooping statistics'."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {"forwarded": 0, "dropped": 0, "dropped_untrusted": 0}
    fwd_s = regex_first_group(r"Packets\s+Forwarded\s*=\s*(\d+)", out, re.IGNORECASE)
    drp_s = regex_first_group(r"Packets\s+Dropped\s*=\s*(\d+)", out, re.IGNORECASE)
    unt_s = regex_first_group(r"Packets\s+Dropped\s+From\s+untrusted\s+ports\s*=\s*(\d+)", out, re.IGNORECASE)
    return {
        "forwarded": int(fwd_s) if fwd_s.isdigit() else 0,
        "dropped": int(drp_s) if drp_s.isdigit() else 0,
        "dropped_untrusted": int(unt_s) if unt_s.isdigit() else 0,
    }


def parse_dai_stats(text: str) -> Dict[str, Any]:
    """Parsea 'show ip arp inspection statistics' (Dynamic ARP Inspection)."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "enabled": False,
            "total_forwarded": 0,
            "total_dropped": 0,
            "dhcp_drops": 0,
            "acl_drops": 0,
            "per_vlan": [],
        }

    per_vlan: List[Dict[str, Any]] = []
    for raw_line in out.splitlines():
        m = _DAI_STATS_ROW_RE.match(raw_line.strip())
        if m:
            per_vlan.append(
                {
                    "vlan": m.group(1),
                    "forwarded": int(m.group(2)),
                    "dropped": int(m.group(3)),
                    "dhcp_drops": int(m.group(4)),
                    "acl_drops": int(m.group(5)),
                }
            )

    return {
        "enabled": len(per_vlan) > 0,
        "total_forwarded": sum(r["forwarded"] for r in per_vlan),
        "total_dropped": sum(r["dropped"] for r in per_vlan),
        "dhcp_drops": sum(r["dhcp_drops"] for r in per_vlan),
        "acl_drops": sum(r["acl_drops"] for r in per_vlan),
        "per_vlan": per_vlan[:24],
    }


def parse_arp_table(text: str) -> Dict[str, Any]:
    """Parsea 'show ip arp' / 'show arp' identificando entradas incompletas y MACs con múltiples IPs."""
    out = text or ""
    if not out or is_ios_cli_error(out):
        return {
            "total_entries": 0,
            "incomplete_count": 0,
            "unique_macs": 0,
            "multi_ip_macs": [],
            "sample_entries": [],
        }

    total = 0
    incomplete = 0
    mac_to_ips: Dict[str, Set[str]] = defaultdict(set)
    sample_entries: List[Dict[str, str]] = []

    for raw_line in out.splitlines():
        m = _ARP_ROW_RE.match(raw_line.strip())
        if not m:
            continue
        total += 1
        ip = m.group(1)
        age = m.group(2)
        mac = m.group(3).lower()
        iface = m.group(5) or ""
        if mac == "incomplete":
            incomplete += 1
        else:
            mac_to_ips[mac].add(ip)
        if len(sample_entries) < 20:
            sample_entries.append({"ip": ip, "age": age, "mac": mac, "interface": iface})

    multi_ip_macs = [
        {"mac": mac, "ips": sorted(ips)}
        for mac, ips in mac_to_ips.items()
        if len(ips) > 1
    ]

    return {
        "total_entries": total,
        "incomplete_count": incomplete,
        "unique_macs": len(mac_to_ips),
        "multi_ip_macs": multi_ip_macs[:10],
        "sample_entries": sample_entries,
    }
