"""
REI - Perfil de Diagnóstico HPE Comware / FlexNetwork (plugins/switches/hpe_comware.py)

Soporte multi-categoría de solo lectura para switches HPE FlexNetwork / H3C /
OfficeConnect basados en Comware v5 y v7 (series 1950, 5130, 5510, 5700, 5900).
Usa sintaxis CLI `display ...` y desactivación de paginación `screen-length disable`
(con fallback `screen-length 0 temporary` para Comware v5).
"""

from collections import defaultdict
import logging
import re
from typing import Any, Dict, Final, List, Optional, Set, Tuple

from .base import (
    FindingsCollector,
    ISwitchProfile,
    SerialConnectionProtocol,
    SwitchAuditOutcome,
    SwitchCategory,
    SwitchCommand,
    build_empty_switch_audit,
    normalize_switch_category,
    regex_first_group,
)

logger = logging.getLogger("REI.Switches.HPEComware")

_COMWARE_CLI_ERROR_TOKENS: Final[Tuple[str, ...]] = (
    "% unrecognized command",
    "% incomplete command",
    "% ambiguous command",
    "% wrong parameter",
    "% too many parameters",
    "unrecognized command found",
    "error: ",
    "[error ejecutando",
)

_COMWARE_IFACE_RE = re.compile(
    r"^((?:GE|XGE|FGE|MGE|BAGG|Eth|Ten)\d+(?:/\d+)*)\s+"
    r"(UP|DOWN|ADM)\s+(\S+)\s+(\S+)\s+(\S+)",
    re.IGNORECASE,
)
_COMWARE_VLAN_RE = re.compile(r"^(\d{1,4})\s+(?:Static|Dynamic)\b", re.IGNORECASE)
_COMWARE_TRUNK_RE = re.compile(
    r"^((?:GE|XGE|BAGG)\d+(?:/\d+)*)\s+(\d{1,4})\s+(.+)$",
    re.IGNORECASE,
)
_COMWARE_MAC_RE = re.compile(
    r"^([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\s+(\d{1,4})\s+"
    r"(?:Learned|Static|Security)\s+((?:GE|XGE|BAGG)\d+(?:/\d+)*)",
    re.IGNORECASE,
)
_COMWARE_STP_BRIEF_RE = re.compile(
    r"^\d+\s+((?:GE|XGE|BAGG)\d+(?:/\d+)*)\s+\S+\s+(FORWARDING|DISCARDING|LEARNING)\s+",
    re.IGNORECASE,
)
_COMWARE_LAG_RE = re.compile(
    r"^(BAGG\d+)\s+(D|S)\s+(\d+)\s+(\d+)\s+",
    re.IGNORECASE,
)
_COMWARE_LLDP_RE = re.compile(
    r"^(\S+)\s+((?:GE|XGE)\d+(?:/\d+)*)\s+\S+\s+(\S+)\s*$",
    re.IGNORECASE,
)
_COMWARE_ARP_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\s+(\d+|-)\s+(\S+)",
    re.IGNORECASE,
)

_COMWARE_IDENTITY_COMMANDS: Tuple[SwitchCommand, ...] = (
    SwitchCommand("version", "display version", "Leyendo version Comware...", timeout_seconds=18.0),
)

_COMWARE_CATEGORY_MAP: Dict[str, Tuple[SwitchCommand, ...]] = {
    SwitchCategory.GENERAL.value: (
        SwitchCommand("env", "display device", "Revisando chasis/modulos...", timeout_seconds=15.0, optional=True),
        SwitchCommand("cpu", "display cpu-usage summary", "Consultando CPU...", timeout_seconds=15.0, optional=True, fallback_commands=("display cpu-usage",)),
        SwitchCommand("memory", "display memory", "Consultando RAM...", timeout_seconds=15.0, optional=True),
        SwitchCommand("poe", "display poe powersupply", "Revisando PoE...", timeout_seconds=18.0, optional=True),
        SwitchCommand("interfaces_status", "display interface brief", "Leyendo interfaces...", timeout_seconds=22.0),
        SwitchCommand("ip_int_brief", "display ip interface brief", "Revisando IP gestion...", timeout_seconds=15.0, optional=True),
        SwitchCommand("vlans", "display vlan brief", "Leyendo VLANs...", timeout_seconds=18.0, fallback_commands=("display vlan",)),
        SwitchCommand("stp", "display stp brief", "Revisando STP...", timeout_seconds=18.0, optional=True, max_lines=160),
        SwitchCommand(
            "lldp",
            "display lldp neighbor-information list",
            "Buscando vecinos LLDP...",
            timeout_seconds=15.0,
            optional=True,
            fallback_commands=("display lldp neighbor-information",),
        ),
        SwitchCommand(
            "logging",
            "display logbuffer reverse",
            "Revisando logbuffer...",
            timeout_seconds=20.0,
            fallback_commands=("display logbuffer",),
            optional=True,
            max_lines=120,
        ),
    ),
    SwitchCategory.VLANS_TRUNKS.value: (
        SwitchCommand("vlans", "display vlan brief", "Leyendo tabla VLAN...", timeout_seconds=18.0, fallback_commands=("display vlan",)),
        SwitchCommand("trunks", "display port trunk", "Auditando puertos trunk...", timeout_seconds=18.0, optional=True),
        SwitchCommand("interfaces_status", "display interface brief", "Revisando puertos...", timeout_seconds=22.0),
    ),
    SwitchCategory.MAC_TABLE.value: (
        SwitchCommand("mac_count", "display mac-address count", "Contando tabla MAC...", timeout_seconds=15.0, optional=True),
        SwitchCommand("mac_dynamic", "display mac-address", "Leyendo tabla MAC...", timeout_seconds=25.0, max_lines=350, max_output_bytes=36864),
        SwitchCommand("port_security", "display port-security", "Auditando Port-Security...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.STP.value: (
        SwitchCommand("stp", "display stp brief", "Leyendo puertos STP...", timeout_seconds=18.0, max_lines=160),
        SwitchCommand("stp_root", "display stp root", "Identificando Root Bridge...", timeout_seconds=15.0, optional=True),
        SwitchCommand("stp_inconsistent", "display stp abnormal-port", "Buscando puertos anormales...", timeout_seconds=15.0, optional=True),
        SwitchCommand("loopback_detection", "display loopback-detection", "Revisando Loopback Det...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.INTERFACES.value: (
        SwitchCommand("interfaces_status", "display interface brief", "Leyendo estado puertos...", timeout_seconds=22.0),
        SwitchCommand("interface_errors", "display counters inbound interface", "Analizando contadores...", timeout_seconds=20.0, optional=True, max_lines=200),
        SwitchCommand("etherchannel", "display link-aggregation summary", "Auditando Link-Agg...", timeout_seconds=15.0, optional=True),
        SwitchCommand("transceivers", "display transceiver diagnosis interface", "Midiendo optica SFP...", timeout_seconds=20.0, optional=True, max_lines=200),
        SwitchCommand("lldp", "display lldp neighbor-information list", "Buscando vecinos LLDP...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.POE.value: (
        SwitchCommand("poe", "display poe powersupply", "Consultando fuente PoE...", timeout_seconds=18.0, optional=True),
        SwitchCommand("poe_ports", "display poe interface", "Leyendo puertos PoE...", timeout_seconds=20.0, optional=True, max_lines=200),
        SwitchCommand("env", "display power", "Revisando fuentes PSU...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.DHCP_L3.value: (
        SwitchCommand("ip_int_brief", "display ip interface brief", "Revisando interfaces L3...", timeout_seconds=15.0),
        SwitchCommand("default_gw", "display ip routing-table", "Consultando tabla rutas...", timeout_seconds=18.0, optional=True, max_lines=120),
        SwitchCommand("dhcp_snooping", "display dhcp snooping", "Auditando DHCP Snooping...", timeout_seconds=15.0, optional=True, fallback_commands=("display dhcp-snooping",)),
        SwitchCommand("arp", "display arp", "Leyendo tabla ARP...", timeout_seconds=18.0, optional=True, max_lines=200),
    ),
}


class HPEComwareProfile(ISwitchProfile):
    """Perfil de solo lectura para switches HPE Comware / FlexNetwork / H3C."""

    @property
    def vendor_id(self) -> str:
        return "hpe_comware"

    @property
    def display_name(self) -> str:
        return "HPE COMWARE"

    @property
    def netmiko_device_type(self) -> str:
        return "hp_comware_serial"

    @property
    def preferred_baudrates(self) -> Tuple[int, ...]:
        return (9600, 115200, 38400)

    @property
    def probe_commands(self) -> Tuple[str, ...]:
        return ("display version",)

    @property
    def supported_categories(self) -> Tuple[str, ...]:
        return tuple(cat.value for cat in SwitchCategory)

    def get_category_support_level(self, category: Optional[str]) -> str:
        norm = normalize_switch_category(category)
        return "partial" if norm in self.supported_categories else "fallback"

    def is_cli_error(self, output: str) -> bool:
        low = (output or "").strip().lower()
        if not low:
            return False
        return any(tok in low for tok in _COMWARE_CLI_ERROR_TOKENS)

    def match_passive(self, banner: str, prompt: str = "") -> float:
        text = f"{banner or ''}\n{prompt or ''}"
        if re.search(r"\bcomware\b|\bflexnetwork\b|\bh3c\b|\bhpe\s+(?:1950|5130|5510|5700|5900)\b", text, re.IGNORECASE):
            return 0.95
        if re.search(r"\bhp\s+(?:1950|5130|5500|5510|5800|5900)\b", text, re.IGNORECASE):
            return 0.85
        return 0.0

    def match_probe_output(self, output: str) -> float:
        text = output or ""
        if re.search(r"Comware\s+Software|HPE\s+Comware|HP\s+Comware|H3C\s+Comware", text, re.IGNORECASE):
            return 0.98
        if re.search(r"FlexNetwork|HPE\s+5130|HP\s+5130|HPE\s+1950", text, re.IGNORECASE):
            return 0.90
        return 0.0

    def get_identity_commands(self) -> List[SwitchCommand]:
        return list(_COMWARE_IDENTITY_COMMANDS)

    def get_category_commands(
        self,
        category: str = SwitchCategory.GENERAL.value,
        is_privileged: bool = True,
    ) -> List[SwitchCommand]:
        norm = normalize_switch_category(category)
        return list(_COMWARE_CATEGORY_MAP.get(norm, _COMWARE_CATEGORY_MAP[SwitchCategory.GENERAL.value]))

    def prepare_session(self, connection: Any) -> None:
        if not isinstance(connection, SerialConnectionProtocol):
            return
        for cmd in ("screen-length disable", "screen-length 0 temporary"):
            try:
                out = str(connection.send_command(cmd, read_timeout=4) or "")
                if not self.is_cli_error(out):
                    return
            except (TimeoutError, OSError, RuntimeError, ValueError) as ex:
                logger.debug(f"[hpe_comware] Error aplicando '{cmd}': {ex}")
            except Exception as ex:
                logger.debug(f"[hpe_comware] Error del driver en '{cmd}': {type(ex).__name__}: {ex}")

    def get_mock_outputs(self, category: str = SwitchCategory.GENERAL.value) -> Dict[str, str]:
        norm = normalize_switch_category(category)
        ver_txt = (
            "HPE Comware Software, Version 7.1.070, Release 3506P08\n"
            "HPE 5130 24G PoE+ 4SFP+ EI Switch uptime is 6 weeks, 2 days, 4 hours\n"
            "Hardware Version is REV.B\n"
        )
        ifaces_txt = (
            "Interface            Link Speed   Duplex Type PVID Description\n"
            "GE1/0/1              UP   1G(a)   F(a)   A    10   USR-01\n"
            "GE1/0/2              UP   100M(a) H(a)   A    10   IMP-02\n"
            "GE1/0/3              DOWN auto    A      A    1    LIBRE\n"
            "XGE1/0/25            UP   10G     F      T    1    UPLINK-CORE\n"
        )
        vlans_txt = (
            "VLAN ID   Type         Ports\n"
            "1         Static       GE1/0/3\n"
            "10        Static       GE1/0/1 GE1/0/2 XGE1/0/25\n"
            "20        Static       XGE1/0/25\n"
        )
        if norm == SwitchCategory.VLANS_TRUNKS.value:
            return {
                "version": ver_txt,
                "vlans": vlans_txt,
                "trunks": "Interface PVID VLAN Passing\nXGE1/0/25 1 1, 10, 20\n",
                "interfaces_status": ifaces_txt,
            }
        if norm == SwitchCategory.MAC_TABLE.value:
            return {
                "version": ver_txt,
                "mac_count": "24 mac address(es) found.\n",
                "mac_dynamic": (
                    "001a-2b3c-0001  10  Learned  GE1/0/1  Y\n"
                    "001a-2b3c-0002  10  Learned  XGE1/0/25  Y\n"
                ),
            }
        if norm == SwitchCategory.STP.value:
            return {
                "version": ver_txt,
                "stp": "0 GE1/0/1 DESI FORWARDING 20000\n0 XGE1/0/25 ROOT FORWARDING 2000\n",
                "stp_inconsistent": "0 GE1/0/8 Loopback-protected\n",
                "loopback_detection": "Loopback detection is enabled.\nGE1/0/8 Loop exists!\n",
            }
        if norm == SwitchCategory.INTERFACES.value:
            return {
                "version": ver_txt,
                "interfaces_status": ifaces_txt,
                "etherchannel": "BAGG1 D 1 1 10G XGE1/0/25\n",
                "lldp": "CORE-5900 XGE1/0/25 120 XGE1/0/1\n",
            }
        if norm == SwitchCategory.POE.value:
            return {
                "version": ver_txt,
                "poe": "PSE ID: 1\nMax Power: 370 W\nCurrent Power: 112 W\nRemaining Power: 258 W\n",
                "poe_ports": "GE1/0/1 enable on 15400 mW\n",
            }
        if norm == SwitchCategory.DHCP_L3.value:
            return {
                "version": ver_txt,
                "ip_int_brief": "Vlan10 UP UP 192.168.10.3/24\n",
                "default_gw": "0.0.0.0/0 Static 60 0 192.168.10.1 Vlan10\n",
                "dhcp_snooping": "DHCP snooping is enabled.\nXGE1/0/25 Trusted\n",
                "arp": "192.168.10.1 aabb-cc00-0100 10 Vlan10\n",
            }
        return {
            "version": ver_txt,
            "cpu": "Slot 1 CPU 0: 8% (5s) 10% (1m) 9% (5m)\n",
            "memory": "Used Rate: 46%\n",
            "poe": "PSE ID: 1\nMax Power: 370 W\nCurrent Power: 112 W\nRemaining Power: 258 W\n",
            "interfaces_status": ifaces_txt,
            "ip_int_brief": "Vlan10 UP UP 192.168.10.3/24\n",
            "vlans": vlans_txt,
            "stp": "0 GE1/0/1 DESI FORWARDING 20000\n",
            "lldp": "CORE-5900 XGE1/0/25 120 XGE1/0/1\n",
        }

    def parse_outputs(
        self,
        command_outputs: Dict[str, str],
        context: Optional[Dict[str, Any]] = None,
    ) -> SwitchAuditOutcome:
        ctx = context or {}
        norm_cat = normalize_switch_category(ctx.get("category"))
        ver_out = command_outputs.get("version", "")

        hostname = str(ctx.get("hostname_hint") or "") or "Switch-Comware"
        model = (
            regex_first_group(r"^((?:HPE|HP|H3C)\s+\S+(?:\s+\S+){0,4})\s+uptime\s+is", ver_out, re.MULTILINE | re.IGNORECASE)
            or "HPE Comware"
        )
        sw_ver = regex_first_group(r"Version\s+([0-9A-Za-z., \-]+)", ver_out, re.IGNORECASE)
        uptime = regex_first_group(r"uptime\s+is\s+([^\r\n]+)", ver_out, re.IGNORECASE)

        support_level = str(ctx.get("support_level") or self.get_category_support_level(norm_cat))
        audit = build_empty_switch_audit(
            vendor_id=self.vendor_id,
            vendor_name=self.display_name,
            category=norm_cat,
            hostname=hostname,
            context=ctx,
            raw_commands=command_outputs,
            support_level=support_level,
        )
        audit["identity"].update(
            {
                "hostname": hostname,
                "model": model,
                "os_version": sw_ver,
                "uptime": uptime,
            }
        )

        collector = FindingsCollector()

        # CPU / Memoria
        cpu_out = command_outputs.get("cpu", "")
        cpu_m = re.search(r"(\d+)%\s*\(5s\).*?(\d+)%\s*\(1m\).*?(\d+)%\s*\(5m\)", cpu_out, re.IGNORECASE)
        if cpu_m:
            c5m = int(cpu_m.group(3))
            audit["health"]["cpu"] = {"cpu_5s": int(cpu_m.group(1)), "cpu_1m": int(cpu_m.group(2)), "cpu_5m": c5m}
            if c5m >= 85:
                collector.add("CRIT", "CPU", f"Carga critica de CPU ({c5m}%)", "Revisar con: display cpu-usage")
        mem_s = regex_first_group(r"Used\s+Rate[ \t]*:[ \t]*(\d+(?:\.\d+)?)%", command_outputs.get("memory", ""), re.IGNORECASE)
        if mem_s:
            m_val = float(mem_s)
            audit["health"]["memory"] = {"usage_pct": m_val}
            if m_val >= 90.0:
                collector.add("WARN", "Memoria", f"Uso elevado de memoria ({m_val}%)", "Revisar con: display memory")

        # Interfaces Comware
        if_out = command_outputs.get("interfaces_status", "")
        if if_out:
            counts = {"total": 0, "connected": 0, "notconnect": 0, "disabled": 0, "err_disabled": 0, "other": 0}
            hd_ports: List[Dict[str, str]] = []
            for ln in if_out.splitlines():
                m = _COMWARE_IFACE_RE.match(ln.strip())
                if not m:
                    continue
                port, link, speed, duplex = m.group(1), m.group(2).upper(), m.group(3), m.group(4)
                counts["total"] += 1
                if link == "UP":
                    counts["connected"] += 1
                    if duplex.upper().startswith("H"):
                        hd_ports.append({"port": port, "duplex": duplex, "speed": speed, "vlan": ""})
                elif link == "ADM":
                    counts["disabled"] += 1
                else:
                    counts["notconnect"] += 1
            if counts["total"] > 0:
                audit["interfaces"]["counts"] = counts
                audit["interfaces"]["half_duplex_ports"] = hd_ports
                if hd_ports:
                    hd_txt = ", ".join(p["port"] for p in hd_ports[:4])
                    collector.add("WARN", "Duplex", f"Puertos activos en half-duplex: {hd_txt}", "Verificar duplex en ambos extremos")

        # VLANs + Trunks Comware
        vlan_out = command_outputs.get("vlans", "")
        if vlan_out:
            vlans_list = [
                {"id": mv.group(1), "name": f"VLAN{mv.group(1)}", "status": "active"}
                for ln in vlan_out.splitlines()
                for mv in (_COMWARE_VLAN_RE.match(ln.strip()),)
                if mv
            ]
            if vlans_list:
                audit["switching"]["vlans"] = {"count": len(vlans_list), "vlans": vlans_list[:32], "suspended_vlans": []}

        trk_out = command_outputs.get("trunks", "")
        if trk_out:
            trks = [
                {
                    "port": mt.group(1),
                    "mode": "trunk",
                    "encapsulation": "802.1q",
                    "status": "trunking",
                    "native_vlan": mt.group(2),
                    "allowed_vlans": mt.group(3).strip(),
                }
                for ln in trk_out.splitlines()
                for mt in (_COMWARE_TRUNK_RE.match(ln.strip()),)
                if mt
            ]
            if trks:
                audit["switching"]["trunks"] = {
                    "count": len(trks),
                    "trunks": trks,
                    "native_vlans": sorted({t["native_vlan"] for t in trks}),
                    "dynamic_trunks": [],
                }

        # MAC table Comware
        mac_out = command_outputs.get("mac_dynamic", "")
        mac_cnt_out = command_outputs.get("mac_count", "")
        if mac_out or mac_cnt_out:
            per_port: Dict[str, Set[str]] = defaultdict(set)
            parsed = 0
            for ln in mac_out.splitlines():
                mm = _COMWARE_MAC_RE.match(ln.strip())
                if mm:
                    parsed += 1
                    per_port[mm.group(3)].add(mm.group(1).lower())
            cnt_s = regex_first_group(r"(\d+)\s+mac\s+address", mac_cnt_out, re.IGNORECASE)
            tot_macs = int(cnt_s) if cnt_s.isdigit() else parsed
            multi = [
                {"port": p, "count": len(ms), "vlans": [], "is_trunk": p.upper().startswith("BAGG")}
                for p, ms in per_port.items()
                if not p.upper().startswith("BAGG") and len(ms) > 5
            ]
            audit["switching"]["mac_table"] = {
                "total_macs": tot_macs,
                "entries_parsed": parsed,
                "top_ports": [
                    {"port": p, "count": len(ms), "vlans": [], "is_trunk": p.upper().startswith("BAGG")}
                    for p, ms in sorted(per_port.items(), key=lambda kv: len(kv[1]), reverse=True)[:10]
                ],
                "multi_mac_access_ports": multi,
                "duplicate_macs": [],
                "macflap_events": [],
                "sample_entries": [],
            }
            if multi:
                mp = ", ".join(f"{p['port']} ({p['count']} MACs)" for p in multi[:3])
                collector.add("WARN", "Tabla MAC", f"Puerto(s) con multiples MACs: {mp}", "Revisar con: display mac-address interface")

        # STP + Loopback Detection Comware
        stp_out = command_outputs.get("stp", "")
        if stp_out:
            fwd = sum(1 for ln in stp_out.splitlines() if (m := _COMWARE_STP_BRIEF_RE.match(ln.strip())) and m.group(2).upper() == "FORWARDING")
            blk = sum(1 for ln in stp_out.splitlines() if (m := _COMWARE_STP_BRIEF_RE.match(ln.strip())) and m.group(2).upper() == "DISCARDING")
            audit["switching"]["stp"] = {"mode": "MSTP/RSTP", "root_for": "N/D", "forwarding": fwd, "blocking": blk, "active": fwd + blk}
        abn_out = command_outputs.get("stp_inconsistent", "")
        if abn_out and re.search(r"GE\d|XGE\d|BAGG\d", abn_out, re.IGNORECASE):
            inc_ports = [
                {"vlan": "MST0", "port": tok, "reason": "Abnormal STP port"}
                for tok in re.findall(r"(?:GE|XGE|BAGG)\d+(?:/\d+)*", abn_out, re.IGNORECASE)[:8]
            ]
            if inc_ports:
                audit["switching"]["stp"]["inconsistent_ports"] = inc_ports
                collector.add("CRIT", "Spanning Tree", f"{len(inc_ports)} puerto(s) STP anormal(es) en Comware", "Ejecutar: display stp abnormal-port")
        loop_out = command_outputs.get("loopback_detection", "")
        if loop_out and re.search(r"loop\s+exists|loop\s+detected", loop_out, re.IGNORECASE):
            collector.add("CRIT", "Loopback Detection", "Bucle L2 detectado en HPE Comware", "Ejecutar: display loopback-detection")

        # Link Aggregation (BAGG)
        lag_out = command_outputs.get("etherchannel", "")
        if lag_out:
            lags = []
            for ln in lag_out.splitlines():
                ml = _COMWARE_LAG_RE.match(ln.strip())
                if ml:
                    sel = int(ml.group(3))
                    unsel = int(ml.group(4))
                    lags.append(
                        {
                            "group": ml.group(1),
                            "port_channel": ml.group(1),
                            "flags": f"Sel:{sel}/Unsel:{unsel}",
                            "protocol": "LACP" if ml.group(2).upper() == "D" else "Static",
                            "status": "up" if sel > 0 else "down",
                            "members": [],
                            "degraded": (sel == 0 or unsel > 0),
                        }
                    )
            audit["interfaces"]["lag"] = lags
            if any(ch["degraded"] for ch in lags):
                collector.add("WARN", "Link-Aggregation", "Grupo(s) BAGG con miembros no seleccionados", "Ejecutar: display link-aggregation verbose")

        # PoE Comware
        poe_out = command_outputs.get("poe", "")
        if poe_out and not self.is_cli_error(poe_out):
            max_s = regex_first_group(r"Max\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            cur_s = regex_first_group(r"Current\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            rem_s = regex_first_group(r"Remaining\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            if max_s:
                bud_w = float(max_s)
                used_w = float(cur_s) if cur_s else 0.0
                rem_w = float(rem_s) if rem_s else max(0.0, round(bud_w - used_w, 1))
                pct = round((used_w / bud_w) * 100.0, 1) if bud_w > 0 else 0.0
                audit["poe"] = {
                    "supported": True,
                    "budget_watts": bud_w,
                    "used_watts": used_w,
                    "remaining_watts": rem_w,
                    "usage_pct": pct,
                    "active_ports": 0,
                    "faulty_ports": [],
                    "powered_ports": [],
                }
                if pct >= 85.0:
                    collector.add("WARN", "PoE", f"Presupuesto PoE elevado ({pct}%)", "Ejecutar: display poe interface")

        # LLDP Comware
        lldp_out = command_outputs.get("lldp", "")
        if lldp_out:
            nbs = [
                {"device_id": ml.group(1), "local_intf": ml.group(2), "platform": "LLDP", "port_id": ml.group(3), "protocol": "LLDP"}
                for ln in lldp_out.splitlines()
                for ml in (_COMWARE_LLDP_RE.match(ln.strip()),)
                if ml
            ]
            audit["switching"]["neighbors"] = nbs[:16]

        # DHCP / L3 Comware
        snoop_out = command_outputs.get("dhcp_snooping", "")
        gw_out = command_outputs.get("default_gw", "")
        arp_out = command_outputs.get("arp", "")
        if snoop_out or gw_out or arp_out:
            gw_ip = regex_first_group(r"0\.0\.0\.0/0\s+.*?(\d{1,3}(?:\.\d{1,3}){3})", gw_out, re.IGNORECASE)
            snoop_on = bool(re.search(r"DHCP\s+snooping\s+is\s+enabled", snoop_out, re.IGNORECASE))
            trusted = re.findall(r"((?:GE|XGE|BAGG)\d+(?:/\d+)*)\s+Trusted", snoop_out, re.IGNORECASE)
            arp_rows = [m.group(1) for ln in arp_out.splitlines() for m in (_COMWARE_ARP_RE.match(ln.strip()),) if m]
            audit["l3"] = {
                "default_gateway": gw_ip,
                "management_interfaces": [],
                "arp": {"total_entries": len(arp_rows), "incomplete_count": 0, "unique_macs": len(arp_rows), "multi_ip_macs": [], "sample_entries": []},
            }
            audit["switching"]["l2_security"] = {
                "dhcp_snooping": {"supported": bool(snoop_out), "enabled": snoop_on, "trusted_ports": trusted, "stats": {}},
                "dai": {},
            }
            if snoop_on and not trusted:
                collector.add("CRIT", "DHCP Snooping", "DHCP Snooping activo sin puertos trusted en Comware", "Configurar 'dhcp snooping trust' en el puerto uplink")

        audit["findings"] = collector.to_list()
        status = collector.overall_status
        port_dev = str(ctx.get("port_device", "/dev/ttyUSB0"))
        baudrate = int(ctx.get("baudrate", 9600))

        details = [
            f"Host: {hostname[:15]}",
            f"Mod:  {model[:15]}",
            f"Cat:  {norm_cat[:14]}",
            f"Alertas: {len(collector)}",
        ]
        detail_pages = [
            {
                "title": "CONSOLA SERIAL",
                "hero": {"tag": "SW", "value": hostname[:14]},
                "rows": [
                    {"label": "Marca", "value": "HPE COMWARE"},
                    {"label": "Puerto", "value": f"{port_dev.replace('/dev/', '')} {baudrate}"},
                    {"label": "Alert", "value": str(len(collector))},
                ],
            }
        ]
        summary = (
            f"{hostname}: {len(collector)} alerta(s) Comware"
            if len(collector) > 0
            else f"{hostname}: Switch Comware nominal"
        )
        return SwitchAuditOutcome(
            vendor_id=self.vendor_id,
            vendor_name=self.display_name,
            category=norm_cat,
            hostname=hostname,
            overall_status=status,
            summary=summary,
            details=details,
            detail_pages=detail_pages,
            switch_audit=audit,
            raw_commands=command_outputs,
        )

