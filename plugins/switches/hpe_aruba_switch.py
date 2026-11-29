"""
REI - Perfil de Diagnóstico HPE ArubaOS-Switch / ProCurve (plugins/switches/hpe_aruba_switch.py)

Soporte multi-categoría de solo lectura para switches HPE ArubaOS-Switch / HP ProCurve
(series 2530, 2540, 2920, 2930F/M, 3810M, 5400R).
Usa desactivación de paginación `no page` y baudrate preferido 9600 8-N-1.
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

logger = logging.getLogger("REI.Switches.HPEArubaSwitch")

_ARUBA_SW_CLI_ERROR_TOKENS: Final[Tuple[str, ...]] = (
    "invalid input:",
    "ambiguous input:",
    "incomplete input:",
    "command authorization failed",
    "module not present",
    "poe is not supported",
    "[error ejecutando",
)

_IFACE_BRIEF_RE = re.compile(
    r"^(\d+(?:/\d+)?|[A-Z]\d+)\s+\S+\s+(?:No|Yes)\s+(Yes|No)\s+"
    r"(Up|Down)\s+(\S+)\s+(\S+)",
    re.IGNORECASE,
)
_VLAN_ROW_RE = re.compile(r"^(\d{1,4})\s+(.+?)\s+(Port-based|Protocol-based|Dynamic)\b", re.IGNORECASE)
_MAC_ROW_RE = re.compile(
    r"^([0-9a-fA-F]{6}-[0-9a-fA-F]{6}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+"
    r"(\S+)\s+(\d{1,4})\s*$",
)
_POE_PORT_RE = re.compile(
    r"^(\d+(?:/\d+)?|[A-Z]\d+)\s+(Yes|No)\s+\S+\s+(\d+(?:\.\d+)?)\s*W?\s+"
    r"(Delivering|Searching|Disabled|Fault|Denied|Overload|Other\s+Fault)",
    re.IGNORECASE,
)
_LLDP_ROW_RE = re.compile(
    r"^(\d+(?:/\d+)?|[A-Z]\d+)\s+\S+\s+(\S+)\s+(\S.*)$"
)
_LACP_ROW_RE = re.compile(
    r"^(\d+(?:/\d+)?|[A-Z]\d+)\s+(?:Active|Passive|Disabled)\s+(Trk\d+|Dyn\d+)\s+(Up|Down|Blocked)\b",
    re.IGNORECASE,
)
_ARP_ROW_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{6}-[0-9a-fA-F]{6}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+"
    r"(dynamic|static)\s+(\S+)",
    re.IGNORECASE,
)

_ARUBA_SW_IDENTITY_COMMANDS: Tuple[SwitchCommand, ...] = (
    SwitchCommand(
        "version",
        "show system",
        "Leyendo sistema ArubaOS...",
        timeout_seconds=18.0,
        fallback_commands=("show version",),
    ),
)

_ARUBA_SW_CATEGORY_MAP: Dict[str, Tuple[SwitchCommand, ...]] = {
    SwitchCategory.GENERAL.value: (
        SwitchCommand("env", "show system power-supply", "Revisando PSU/sensores...", timeout_seconds=15.0, optional=True),
        SwitchCommand("cpu", "show cpu", "Consultando CPU...", timeout_seconds=12.0, optional=True),
        SwitchCommand("poe", "show power-over-ethernet brief", "Revisando estado PoE...", timeout_seconds=20.0, optional=True),
        SwitchCommand("interfaces_status", "show interfaces brief", "Leyendo interfaces...", timeout_seconds=22.0),
        SwitchCommand("ip_int_brief", "show ip", "Revisando IP gestion...", timeout_seconds=15.0, optional=True),
        SwitchCommand("vlans", "show vlans", "Leyendo VLANs...", timeout_seconds=18.0),
        SwitchCommand("stp", "show spanning-tree", "Revisando Spanning-Tree...", timeout_seconds=18.0, optional=True, max_lines=120),
        SwitchCommand("lldp", "show lldp info remote-device", "Buscando vecinos LLDP...", timeout_seconds=15.0, optional=True),
        SwitchCommand(
            "logging",
            "show logging -r",
            "Revisando eventos log...",
            requires_privileged=True,
            timeout_seconds=20.0,
            fallback_commands=("show logging",),
            optional=True,
            max_lines=120,
        ),
    ),
    SwitchCategory.VLANS_TRUNKS.value: (
        SwitchCommand("vlans", "show vlans", "Leyendo tabla VLAN...", timeout_seconds=18.0),
        SwitchCommand("trunks", "show trunks", "Revisando trunks/LAG...", timeout_seconds=15.0, optional=True),
        SwitchCommand("interfaces_status", "show interfaces brief", "Revisando puertos...", timeout_seconds=20.0),
    ),
    SwitchCategory.MAC_TABLE.value: (
        SwitchCommand("mac_dynamic", "show mac-address", "Leyendo tabla MAC...", timeout_seconds=25.0, max_lines=350, max_output_bytes=36864),
        SwitchCommand("port_security", "show port-security", "Auditando Port-Security...", timeout_seconds=15.0, optional=True),
        SwitchCommand("interfaces_status", "show interfaces brief", "Revisando puertos...", timeout_seconds=20.0, optional=True),
    ),
    SwitchCategory.STP.value: (
        SwitchCommand("stp", "show spanning-tree", "Leyendo Spanning-Tree...", timeout_seconds=20.0, max_lines=160),
        SwitchCommand("loop_protect", "show loop-protect", "Revisando Loop-Protect...", timeout_seconds=15.0, optional=True),
        SwitchCommand("logging", "show logging -r", "Revisando logs STP...", requires_privileged=True, timeout_seconds=18.0, optional=True, max_lines=100),
    ),
    SwitchCategory.INTERFACES.value: (
        SwitchCommand("interfaces_status", "show interfaces brief", "Leyendo estado puertos...", timeout_seconds=22.0),
        SwitchCommand("interface_errors", "show interfaces counters", "Analizando contadores...", timeout_seconds=22.0, optional=True, max_lines=200),
        SwitchCommand("etherchannel", "show lacp", "Auditando LACP/Trunks...", timeout_seconds=15.0, optional=True, fallback_commands=("show trunks",)),
        SwitchCommand(
            "transceivers",
            "show interfaces transceiver detail",
            "Midiendo optica SFP/DOM...",
            timeout_seconds=20.0,
            optional=True,
            fallback_commands=("show interfaces transceiver",),
            max_lines=200,
        ),
        SwitchCommand("lldp", "show lldp info remote-device", "Buscando vecinos LLDP...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.POE.value: (
        SwitchCommand("poe", "show power-over-ethernet brief", "Consultando PoE...", timeout_seconds=20.0, optional=True, fallback_commands=("show power-over-ethernet",)),
        SwitchCommand("env", "show system power-supply", "Revisando fuentes PSU...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.DHCP_L3.value: (
        SwitchCommand("ip_int_brief", "show ip", "Revisando configuracion IP...", timeout_seconds=15.0),
        SwitchCommand("default_gw", "show ip route", "Consultando rutas L3...", timeout_seconds=15.0, optional=True, max_lines=100),
        SwitchCommand("dhcp_snooping", "show dhcp-snooping", "Auditando DHCP Snooping...", timeout_seconds=15.0, optional=True),
        SwitchCommand("dhcp_snoop_stats", "show dhcp-snooping stats", "Contando drops DHCP...", timeout_seconds=15.0, optional=True),
        SwitchCommand("dai_stats", "show arp-protect statistics", "Auditando ARP Protect...", timeout_seconds=15.0, optional=True),
        SwitchCommand("arp", "show arp", "Leyendo tabla ARP...", timeout_seconds=18.0, optional=True, max_lines=200),
    ),
}


class HPEArubaSwitchProfile(ISwitchProfile):
    """Perfil de solo lectura para switches HPE ArubaOS-Switch / HP ProCurve."""

    @property
    def vendor_id(self) -> str:
        return "hp_procurve"

    @property
    def display_name(self) -> str:
        return "HPE ARUBA-OS"

    @property
    def netmiko_device_type(self) -> str:
        return "hp_procurve_serial"

    @property
    def preferred_baudrates(self) -> Tuple[int, ...]:
        return (9600, 115200, 38400)

    @property
    def probe_commands(self) -> Tuple[str, ...]:
        return ("show system", "show version")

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
        return any(tok in low for tok in _ARUBA_SW_CLI_ERROR_TOKENS)

    def match_passive(self, banner: str, prompt: str = "") -> float:
        text = f"{banner or ''}\n{prompt or ''}"
        if re.search(r"\barubaos-?cx\b|\baos-?cx\b|\bcomware\b", text, re.IGNORECASE):
            return 0.0
        score = 0.0
        if re.search(r"\bprocurve\b|\barubaos-?switch\b|\bhp\s+j\d{4}|\bjl\d{3}[a-z]\b", text, re.IGNORECASE):
            score += 0.85
        elif re.search(r"\bhewlett-?packard\b|\baruba\b", text, re.IGNORECASE):
            score += 0.65
        return min(1.0, score)

    def match_probe_output(self, output: str) -> float:
        text = output or ""
        if re.search(r"\barubaos-?cx\b|\baos-?cx\b|\bcomware\b", text, re.IGNORECASE):
            return 0.0
        if re.search(r"ProCurve|ArubaOS-Switch|Software\s+revision\s*:\s*(?:WC|YA|YB|KB|K)\.", text, re.IGNORECASE):
            return 0.96
        if re.search(r"HP\s+J\d{4}|Aruba\s+2[59]\d{2}|Aruba\s+3810", text, re.IGNORECASE):
            return 0.90
        return 0.0

    def get_identity_commands(self) -> List[SwitchCommand]:
        return list(_ARUBA_SW_IDENTITY_COMMANDS)

    def get_category_commands(
        self,
        category: str = SwitchCategory.GENERAL.value,
        is_privileged: bool = True,
    ) -> List[SwitchCommand]:
        norm = normalize_switch_category(category)
        return list(_ARUBA_SW_CATEGORY_MAP.get(norm, _ARUBA_SW_CATEGORY_MAP[SwitchCategory.GENERAL.value]))

    def prepare_session(self, connection: Any) -> None:
        if not isinstance(connection, SerialConnectionProtocol):
            return
        for cmd in ("no page", "terminal length 0"):
            try:
                out = str(connection.send_command(cmd, read_timeout=4) or "")
                if not self.is_cli_error(out):
                    return
            except (TimeoutError, OSError, RuntimeError, ValueError) as ex:
                logger.debug(f"[hp_procurve] Error aplicando '{cmd}': {ex}")
            except Exception as ex:
                logger.debug(f"[hp_procurve] Error del driver en '{cmd}': {type(ex).__name__}: {ex}")

    def get_mock_outputs(self, category: str = SwitchCategory.GENERAL.value) -> Dict[str, str]:
        norm = normalize_switch_category(category)
        sys_txt = (
            " Status and Counters - General System Information\n"
            "  System Name        : ARUBA-2930F-PISO1\n"
            "  Software revision  : WC.16.10.0012\n"
            "  ROM Version        : WC.16.01.0007\n"
            "  Serial Number      : CN82HKW123\n"
            "  Up Time            : 18 days\n"
            "  CPU Util (%)       : 14\n"
            "  Memory - Total     : 335,544,320\n"
            "           Free      : 210,100,000\n"
            "  Aruba 2930F-24G-PoE+-4SFP+ Switch (JL255A)\n"
        )
        ifaces_txt = (
            " Status and Counters - Port Status\n"
            "  Port   Type      | Intrusion Alert Enabled Status Mode       MDI Mode Flow Ctrl\n"
            "  ------ --------- + --------------- ------- ------ ---------- -------- ---------\n"
            "  1      100/1000T | No              Yes     Up     1000FDx    MDIX     off\n"
            "  2      100/1000T | No              Yes     Up     100HDx     MDI      off\n"
            "  3      100/1000T | No              Yes     Down   1000FDx    Auto     off\n"
            "  25     10GbE-SR  | No              Yes     Up     10GigFD    NA       off\n"
        )
        vlans_txt = (
            " Status and Counters - VLAN Information\n"
            "  VLAN ID Name                             | Status     Voice Jumbo\n"
            "  ------- -------------------------------- + ---------- ----- -----\n"
            "  1       DEFAULT_VLAN                     | Port-based No    No\n"
            "  10      DATOS                            | Port-based No    No\n"
            "  20      VOZ                              | Port-based Yes   No\n"
        )
        if norm == SwitchCategory.VLANS_TRUNKS.value:
            return {"version": sys_txt, "vlans": vlans_txt, "trunks": "Trk1 25,26 LACP\n", "interfaces_status": ifaces_txt}
        if norm == SwitchCategory.MAC_TABLE.value:
            return {
                "version": sys_txt,
                "mac_dynamic": (
                    " Status and Counters - Address Table\n"
                    "  001122-334401 1     10\n"
                    "  001122-334402 1     10\n"
                    "  001122-334403 1     10\n"
                    "  001122-334404 1     10\n"
                    "  001122-334405 1     10\n"
                    "  001122-334406 1     10\n"
                ),
                "port_security": "Port Security disabled\n",
                "interfaces_status": ifaces_txt,
            }
        if norm == SwitchCategory.STP.value:
            return {
                "version": sys_txt,
                "stp": "STP Enabled : Yes\nForce Version : RSTP-operation\nRoot MAC Address : aabbcc-000100\n",
                "loop_protect": "Port 5 Loop Detected : Yes Status : Down\n",
            }
        if norm == SwitchCategory.INTERFACES.value:
            return {
                "version": sys_txt,
                "interfaces_status": ifaces_txt,
                "etherchannel": "25 Active Trk1 Up\n26 Active Trk1 Down\n",
                "lldp": "25 00:11:22:33:44:55 Te1/0/1 CORE-SWITCH\n",
            }
        if norm == SwitchCategory.POE.value:
            return {
                "version": sys_txt,
                "poe": (
                    " Status and Counters - PoE Information\n"
                    "  Available Power : 370 W\n"
                    "  Used Power      : 325 W\n"
                    "  Remaining Power : 45 W\n"
                    "  1  Yes  low  15.4 W  Delivering\n"
                    "  2  Yes  low   0.0 W  Fault\n"
                ),
                "env": "PS1  Powered\n",
            }
        if norm == SwitchCategory.DHCP_L3.value:
            return {
                "version": sys_txt,
                "ip_int_brief": "Default Gateway : 192.168.10.1\nDATOS 192.168.10.5 255.255.255.0\n",
                "dhcp_snooping": "DHCP Snooping : Yes\nEnabled VLANs : 10 20\nTrusted Ports : none\n",
                "arp": "192.168.10.1 aabbcc-000100 dynamic 25\n",
            }
        return {
            "version": sys_txt,
            "env": "PS1  Powered\n",
            "cpu": "14 percent busy\n",
            "poe": "Available Power : 370 W\nUsed Power : 82 W\nRemaining Power : 288 W\n1 Yes low 15.4 W Delivering\n",
            "interfaces_status": ifaces_txt,
            "ip_int_brief": "Default Gateway : 192.168.10.1\n",
            "vlans": vlans_txt,
            "stp": "STP Enabled : Yes\nForce Version : RSTP-operation\n",
            "lldp": "25 00:11:22:33:44:55 Te1/0/1 CORE-SWITCH\n",
        }

    def parse_outputs(
        self,
        command_outputs: Dict[str, str],
        context: Optional[Dict[str, Any]] = None,
    ) -> SwitchAuditOutcome:
        ctx = context or {}
        norm_cat = normalize_switch_category(ctx.get("category"))
        sys_out = command_outputs.get("version", "")

        hostname = (
            regex_first_group(r"System\s+Name[ \t]*:[ \t]*([^\r\n]+)", sys_out, re.IGNORECASE)
            or str(ctx.get("hostname_hint") or "")
            or "Switch-ArubaOS"
        )
        model = (
            regex_first_group(r"(Aruba\s+\S+(?:\s+\S+)?|HP\s+J\d{4}[A-Z]?|ProCurve\s+\S+)", sys_out, re.IGNORECASE)
            or "HPE ArubaOS-Switch"
        )
        sw_ver = regex_first_group(r"Software\s+revision[ \t]*:[ \t]*([^\r\n]+)", sys_out, re.IGNORECASE)
        serial_no = regex_first_group(r"Serial\s+Number[ \t]*:[ \t]*([A-Za-z0-9]+)", sys_out, re.IGNORECASE)
        uptime = regex_first_group(r"Up\s+Time[ \t]*:[ \t]*([^\r\n]+)", sys_out, re.IGNORECASE)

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
                "serial_number": serial_no,
                "os_version": sw_ver,
                "uptime": uptime,
            }
        )

        collector = FindingsCollector()

        # CPU / Memoria desde show system o show cpu
        cpu_str = (
            regex_first_group(r"CPU\s+Util\s*\(%\)[ \t]*:[ \t]*(\d+)", sys_out, re.IGNORECASE)
            or regex_first_group(r"(\d+)\s+percent\s+busy", command_outputs.get("cpu", ""), re.IGNORECASE)
        )
        if cpu_str.isdigit():
            cpu_val = int(cpu_str)
            audit["health"]["cpu"] = {"cpu_5s": cpu_val, "cpu_1m": cpu_val, "cpu_5m": cpu_val}
            if cpu_val >= 85:
                collector.add("CRIT", "CPU", f"Carga critica de CPU ({cpu_val}%)", "Revisar con: show cpu")
            elif cpu_val >= 70:
                collector.add("WARN", "CPU", f"Carga elevada de CPU ({cpu_val}%)", "Revisar con: show cpu")

        # PSU / Ambiente
        env_out = command_outputs.get("env", "")
        if env_out:
            env_issues: List[str] = []
            if re.search(r"\b(Fault|Fail(?:ed)?|Bad)\b", env_out, re.IGNORECASE):
                env_issues.append("Fuente PSU en falla")
                collector.add("CRIT", "Hardware", "Falla detectada en fuente de poder (PSU)", "Ejecutar: show system power-supply")
            audit["health"]["environment"] = {
                "fan_status": "OK",
                "temperature_status": "OK",
                "temperature_c": None,
                "psu_status": "Fault" if env_issues else "Powered",
                "issues": env_issues,
            }

        # Interfaces
        if_out = command_outputs.get("interfaces_status", "")
        if if_out:
            counts = {"total": 0, "connected": 0, "notconnect": 0, "disabled": 0, "err_disabled": 0, "other": 0}
            hd_ports: List[Dict[str, str]] = []
            for ln in if_out.splitlines():
                m = _IFACE_BRIEF_RE.match(ln.strip())
                if not m:
                    continue
                port, enabled, st, mode = m.group(1), m.group(2).lower(), m.group(3).lower(), m.group(4)
                counts["total"] += 1
                if enabled == "no":
                    counts["disabled"] += 1
                elif st == "up":
                    counts["connected"] += 1
                    if "hdx" in mode.lower() or "half" in mode.lower():
                        hd_ports.append({"port": port, "duplex": mode, "speed": mode, "vlan": ""})
                else:
                    counts["notconnect"] += 1
            if counts["total"] > 0:
                audit["interfaces"]["counts"] = counts
                audit["interfaces"]["half_duplex_ports"] = hd_ports
                if hd_ports:
                    hd_txt = ", ".join(p["port"] for p in hd_ports[:4])
                    collector.add("WARN", "Duplex", f"Puertos activos en half-duplex: {hd_txt}", "Verificar autonegociacion en ambos extremos")

        # VLANs
        vlan_out = command_outputs.get("vlans", "")
        if vlan_out:
            vlans_list = [
                {"id": mv.group(1), "name": mv.group(2).strip().rstrip("|").strip(), "status": "active"}
                for ln in vlan_out.splitlines()
                for mv in (_VLAN_ROW_RE.match(ln.strip()),)
                if mv
            ]
            if vlans_list:
                audit["switching"]["vlans"] = {"count": len(vlans_list), "vlans": vlans_list[:32], "suspended_vlans": []}

        # MAC table
        mac_out = command_outputs.get("mac_dynamic", "")
        if mac_out:
            per_port: Dict[str, Set[str]] = defaultdict(set)
            total_macs = 0
            for ln in mac_out.splitlines():
                mm = _MAC_ROW_RE.match(ln.strip())
                if mm:
                    total_macs += 1
                    per_port[mm.group(2)].add(mm.group(1).lower())
            multi = [
                {"port": p, "count": len(ms), "vlans": [], "is_trunk": p.lower().startswith(("trk", "dyn"))}
                for p, ms in per_port.items()
                if not p.lower().startswith(("trk", "dyn")) and len(ms) > 5
            ]
            audit["switching"]["mac_table"] = {
                "total_macs": total_macs,
                "entries_parsed": total_macs,
                "top_ports": [
                    {"port": p, "count": len(ms), "vlans": [], "is_trunk": p.lower().startswith(("trk", "dyn"))}
                    for p, ms in sorted(per_port.items(), key=lambda kv: len(kv[1]), reverse=True)[:10]
                ],
                "multi_mac_access_ports": multi,
                "duplicate_macs": [],
                "macflap_events": [],
                "sample_entries": [],
            }
            if multi:
                mp = ", ".join(f"{p['port']} ({p['count']} MACs)" for p in multi[:3])
                collector.add("WARN", "Tabla MAC", f"Puerto(s) con multiples MACs: {mp}", "Verificar si existe mini-switch no autorizado")

        # STP + Loop-Protect
        stp_out = command_outputs.get("stp", "")
        if stp_out:
            stp_mode = regex_first_group(r"Force\s+Version[ \t]*:[ \t]*([^\r\n]+)", stp_out, re.IGNORECASE) or "RSTP"
            audit["switching"]["stp"] = {"mode": stp_mode, "root_for": "N/D", "forwarding": 0, "blocking": 0, "active": 0}
        lp_out = command_outputs.get("loop_protect", "")
        if lp_out and re.search(r"Loop\s+Detected\s*:\s*Yes", lp_out, re.IGNORECASE):
            collector.add("CRIT", "Loop-Protect", "Bucle L2 detectado por Aruba Loop-Protect", "Revisar puertos afectados con: show loop-protect")

        # LACP
        lacp_out = command_outputs.get("etherchannel", "")
        if lacp_out:
            by_trk: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for ln in lacp_out.splitlines():
                ml = _LACP_ROW_RE.match(ln.strip())
                if ml:
                    by_trk[ml.group(2)].append({"port": ml.group(1), "flag": ml.group(3), "active": ml.group(3).lower() == "up"})
            lag = [
                {
                    "group": trk,
                    "port_channel": trk,
                    "flags": "UP" if any(m["active"] for m in members) else "DOWN",
                    "protocol": "LACP",
                    "status": "up" if any(m["active"] for m in members) else "down",
                    "members": members,
                    "degraded": any(not m["active"] for m in members),
                }
                for trk, members in by_trk.items()
            ]
            audit["interfaces"]["lag"] = lag
            deg = [ch for ch in lag if ch["degraded"]]
            if deg:
                collector.add("WARN", "EtherChannel / LACP", f"{len(deg)} trunk(s) LACP degradado(s)", "Verificar con: show lacp")

        # PoE
        poe_out = command_outputs.get("poe", "")
        if poe_out and not self.is_cli_error(poe_out):
            bud_s = regex_first_group(r"Available\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            used_s = regex_first_group(r"Used\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            rem_s = regex_first_group(r"Remaining\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            powered: List[Dict[str, Any]] = []
            faulty: List[Dict[str, Any]] = []
            for ln in poe_out.splitlines():
                mp = _POE_PORT_RE.match(ln.strip())
                if not mp:
                    continue
                st_p = mp.group(4).lower()
                item = {"port": mp.group(1), "admin": mp.group(2).lower(), "oper": st_p, "watts": float(mp.group(3)), "device": ""}
                if st_p == "delivering":
                    powered.append(item)
                elif any(bad in st_p for bad in ("fault", "denied", "overload")):
                    faulty.append(item)
            if bud_s or powered or faulty:
                bud_w = float(bud_s) if bud_s else None
                used_w = float(used_s) if used_s else None
                rem_w = float(rem_s) if rem_s else None
                pct = round((used_w / bud_w) * 100.0, 1) if (bud_w and bud_w > 0 and used_w is not None) else None
                audit["poe"] = {
                    "supported": True,
                    "budget_watts": bud_w,
                    "used_watts": used_w,
                    "remaining_watts": rem_w,
                    "usage_pct": pct,
                    "active_ports": len(powered),
                    "faulty_ports": faulty,
                    "powered_ports": powered[:16],
                }
                if faulty:
                    fp = ", ".join(p["port"] for p in faulty[:4])
                    collector.add("CRIT", "PoE", f"Falla PoE en puerto(s): {fp}", "Ejecutar: show power-over-ethernet <puerto>")
                elif pct is not None and pct >= 85.0:
                    collector.add("WARN", "PoE", f"Presupuesto PoE elevado ({pct}%)", "Revisar con: show power-over-ethernet brief")

        # LLDP vecinos
        lldp_out = command_outputs.get("lldp", "")
        if lldp_out:
            nbs = []
            for ln in lldp_out.splitlines():
                ml = _LLDP_ROW_RE.match(ln.strip())
                if ml:
                    nbs.append({"device_id": ml.group(3).strip(), "local_intf": ml.group(1), "platform": "LLDP", "port_id": ml.group(2), "protocol": "LLDP"})
            audit["switching"]["neighbors"] = nbs[:16]

        # DHCP Snooping / L3
        ip_out = command_outputs.get("ip_int_brief", "")
        snoop_out = command_outputs.get("dhcp_snooping", "")
        arp_out = command_outputs.get("arp", "")
        if ip_out or snoop_out or arp_out:
            gw_ip = regex_first_group(r"Default\s+Gateway[ \t]*:[ \t]*(\d{1,3}(?:\.\d{1,3}){3})", ip_out, re.IGNORECASE)
            if not gw_ip:
                gw_ip = regex_first_group(r"0\.0\.0\.0/0\s+.*?(\d{1,3}(?:\.\d{1,3}){3})", command_outputs.get("default_gw", ""), re.IGNORECASE)
            snoop_on = bool(re.search(r"DHCP\s+Snooping[ \t]*:[ \t]*Yes", snoop_out, re.IGNORECASE))
            op_vlans = regex_first_group(r"Enabled\s+VLANs[ \t]*:[ \t]*([^\r\n]+)", snoop_out, re.IGNORECASE)
            trust_raw = regex_first_group(r"Trusted\s+Ports[ \t]*:[ \t]*([^\r\n]+)", snoop_out, re.IGNORECASE)
            trusted = [t for t in trust_raw.replace(",", " ").split() if t.lower() not in ("none", "")] if trust_raw else []
            arp_entries = [m.group(1) for ln in arp_out.splitlines() for m in (_ARP_ROW_RE.match(ln.strip()),) if m]

            audit["l3"] = {
                "default_gateway": gw_ip,
                "management_interfaces": [],
                "arp": {"total_entries": len(arp_entries), "incomplete_count": 0, "unique_macs": len(arp_entries), "multi_ip_macs": [], "sample_entries": []},
            }
            audit["switching"]["l2_security"] = {
                "dhcp_snooping": {
                    "supported": bool(snoop_out),
                    "enabled": snoop_on,
                    "operational_vlans": op_vlans,
                    "trusted_ports": trusted,
                    "stats": {},
                },
                "dai": {},
            }
            if snoop_on and op_vlans and not trusted:
                collector.add(
                    "CRIT",
                    "DHCP Snooping",
                    "DHCP Snooping activo sin puertos trusted en ArubaOS-Switch",
                    "Configurar 'dhcp-snooping trust' en el puerto uplink hacia el servidor DHCP",
                )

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
                    {"label": "Marca", "value": "HPE ARUBA-OS"},
                    {"label": "Puerto", "value": f"{port_dev.replace('/dev/', '')} {baudrate}"},
                    {"label": "Alert", "value": str(len(collector))},
                ],
            }
        ]
        summary = (
            f"{hostname}: {len(collector)} alerta(s) ArubaOS"
            if len(collector) > 0
            else f"{hostname}: Switch ArubaOS nominal"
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

