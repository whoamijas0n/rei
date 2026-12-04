"""
REI - Perfil de Diagnóstico HPE ArubaOS-CX (plugins/switches/hpe_aruba_cx.py)

Soporte multi-categoría de solo lectura para switches HPE Aruba CX
(series 6000, 6100, 6200, 6300, 6400, 8320, 8360).
Usa baudrate preferido 115200 8-N-1 y desactivación de paginación `no page`.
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

logger = logging.getLogger("REI.Switches.HPEArubaCX")

_ARUBA_CX_CLI_ERROR_TOKENS: Final[Tuple[str, ...]] = (
    "% invalid input",
    "% incomplete command",
    "% ambiguous command",
    "invalid input:",
    "command not supported",
    "not supported on this platform",
    "[error ejecutando",
)

_CX_IFACE_RE = re.compile(
    r"^(\d+/\d+/\d+|lag\d+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s+(up|down)\s*(.*)$",
    re.IGNORECASE,
)
_CX_VLAN_RE = re.compile(r"^(\d{1,4})\s+(\S+)\s+(up|down)\b", re.IGNORECASE)
_CX_MAC_RE = re.compile(
    r"^([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(\d{1,4})\s+(dynamic|static)\s+(\d+/\d+/\d+|lag\d+)",
    re.IGNORECASE,
)
_CX_LLDP_RE = re.compile(r"^(\d+/\d+/\d+)\s+(\S+)\s+(\S+)\s+(\S+)")
_CX_POE_PORT_RE = re.compile(
    r"^(\d+/\d+/\d+)\s+(yes|no)\s+\S+\s+(\d+(?:\.\d+)?)\s+\d+(?:\.\d+)?\s+"
    r"(delivering|searching|disabled|fault|denied|overload)",
    re.IGNORECASE,
)
_CX_ARP_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}|incomplete)\s+(\S+)",
    re.IGNORECASE,
)

_ARUBA_CX_IDENTITY_COMMANDS: Tuple[SwitchCommand, ...] = (
    SwitchCommand(
        "version",
        "show version",
        "Leyendo version AOS-CX...",
        timeout_seconds=18.0,
        fallback_commands=("show system",),
    ),
    SwitchCommand("system", "show system", "Leyendo sistema CX...", timeout_seconds=15.0, optional=True),
)

_ARUBA_CX_CATEGORY_MAP: Dict[str, Tuple[SwitchCommand, ...]] = {
    SwitchCategory.GENERAL.value: (
        SwitchCommand("env", "show environment power-supply", "Revisando fuentes PSU...", timeout_seconds=15.0, optional=True),
        SwitchCommand("poe", "show power-over-ethernet", "Revisando estado PoE...", timeout_seconds=20.0, optional=True),
        SwitchCommand("interfaces_status", "show interface brief", "Leyendo interfaces...", timeout_seconds=22.0),
        SwitchCommand("ip_int_brief", "show ip interface brief", "Revisando IP gestion...", timeout_seconds=15.0, optional=True),
        SwitchCommand("vlans", "show vlan", "Leyendo VLANs...", timeout_seconds=18.0),
        SwitchCommand("stp", "show spanning-tree summary", "Revisando STP...", timeout_seconds=15.0, optional=True),
        SwitchCommand("lldp", "show lldp neighbor-info", "Buscando vecinos LLDP...", timeout_seconds=15.0, optional=True),
        SwitchCommand("logging", "show logging -r", "Revisando logs...", requires_privileged=True, timeout_seconds=18.0, optional=True, max_lines=120),
    ),
    SwitchCategory.VLANS_TRUNKS.value: (
        SwitchCommand("vlans", "show vlan", "Leyendo tabla VLAN...", timeout_seconds=18.0),
        SwitchCommand("interfaces_status", "show interface brief", "Revisando puertos/trunks...", timeout_seconds=22.0),
    ),
    SwitchCategory.MAC_TABLE.value: (
        SwitchCommand("mac_count", "show mac-address-table count", "Contando tabla MAC...", timeout_seconds=15.0, optional=True),
        SwitchCommand("mac_dynamic", "show mac-address-table", "Leyendo tabla MAC...", timeout_seconds=25.0, max_lines=350, max_output_bytes=36864),
        SwitchCommand(
            "port_security",
            "show port-access port-security",
            "Revisando Port-Security...",
            timeout_seconds=15.0,
            optional=True,
            fallback_commands=("show port-security",),
        ),
    ),
    SwitchCategory.STP.value: (
        SwitchCommand("stp", "show spanning-tree summary", "Leyendo resumen STP...", timeout_seconds=15.0),
        SwitchCommand("stp_detail", "show spanning-tree", "Analizando STP...", timeout_seconds=20.0, optional=True, max_lines=180),
        SwitchCommand("loop_protect", "show loop-protect", "Revisando Loop-Protect...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.INTERFACES.value: (
        SwitchCommand("interfaces_status", "show interface brief", "Leyendo estado puertos...", timeout_seconds=22.0),
        SwitchCommand("interface_errors", "show interface error-statistics", "Analizando errores...", timeout_seconds=20.0, optional=True, max_lines=200),
        SwitchCommand("etherchannel", "show lacp aggregates", "Auditando LACP...", timeout_seconds=15.0, optional=True, fallback_commands=("show lacp interfaces",)),
        SwitchCommand(
            "transceivers",
            "show interface transceiver detail",
            "Midiendo optica SFP/DOM...",
            timeout_seconds=20.0,
            optional=True,
            fallback_commands=("show interface transceiver",),
            max_lines=200,
        ),
        SwitchCommand("lldp", "show lldp neighbor-info", "Buscando vecinos LLDP...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.POE.value: (
        SwitchCommand("poe", "show power-over-ethernet", "Consultando PoE CX...", timeout_seconds=20.0, optional=True, fallback_commands=("show power-over-ethernet brief",)),
        SwitchCommand("env", "show environment power-supply", "Revisando fuentes PSU...", timeout_seconds=15.0, optional=True),
    ),
    SwitchCategory.DHCP_L3.value: (
        SwitchCommand("ip_int_brief", "show ip interface brief", "Revisando interfaces L3...", timeout_seconds=15.0),
        SwitchCommand("default_gw", "show ip route", "Consultando rutas L3...", timeout_seconds=15.0, optional=True, max_lines=120),
        SwitchCommand(
            "dhcp_snooping",
            "show dhcpv4-snooping",
            "Auditando DHCP Snooping...",
            timeout_seconds=15.0,
            optional=True,
            fallback_commands=("show dhcp-snooping",),
        ),
        SwitchCommand("dhcp_snoop_stats", "show dhcpv4-snooping statistics", "Contando drops DHCP...", timeout_seconds=15.0, optional=True),
        SwitchCommand("dai_stats", "show arp-inspection statistics", "Auditando DAI...", timeout_seconds=15.0, optional=True),
        SwitchCommand("arp", "show arp", "Leyendo tabla ARP...", timeout_seconds=18.0, optional=True, max_lines=200),
    ),
}


class HPEArubaCXProfile(ISwitchProfile):
    """Perfil de solo lectura para switches HPE ArubaOS-CX."""

    @property
    def vendor_id(self) -> str:
        return "aruba_cx"

    @property
    def display_name(self) -> str:
        return "HPE ARUBA-CX"

    @property
    def netmiko_device_type(self) -> str:
        return "aruba_aoscx_serial"

    @property
    def preferred_baudrates(self) -> Tuple[int, ...]:
        return (115200, 9600, 38400)

    @property
    def probe_commands(self) -> Tuple[str, ...]:
        return ("show version", "show system")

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
        return any(tok in low for tok in _ARUBA_CX_CLI_ERROR_TOKENS)

    def match_passive(self, banner: str, prompt: str = "") -> float:
        text = f"{banner or ''}\n{prompt or ''}"
        if re.search(r"\barubaos-?cx\b|\baos-?cx\b", text, re.IGNORECASE):
            return 0.95
        if re.search(r"\baruba\s+6[0-4]00\b|\bjl6[5-8]\d[a-z]?\b", text, re.IGNORECASE):
            return 0.85
        return 0.0

    def match_probe_output(self, output: str) -> float:
        text = output or ""
        if re.search(r"ArubaOS-CX|AOS-CX|FL\.10\.|PL\.10\.|ML\.10\.|TL\.10\.", text, re.IGNORECASE):
            return 0.98
        if re.search(r"Aruba\s+6[0-4]00|Aruba\s+83[26]0", text, re.IGNORECASE):
            return 0.90
        return 0.0

    def get_identity_commands(self) -> List[SwitchCommand]:
        return list(_ARUBA_CX_IDENTITY_COMMANDS)

    def get_category_commands(
        self,
        category: str = SwitchCategory.GENERAL.value,
        is_privileged: bool = True,
    ) -> List[SwitchCommand]:
        norm = normalize_switch_category(category)
        return list(_ARUBA_CX_CATEGORY_MAP.get(norm, _ARUBA_CX_CATEGORY_MAP[SwitchCategory.GENERAL.value]))

    def prepare_session(self, connection: Any) -> None:
        if not isinstance(connection, SerialConnectionProtocol):
            return
        for cmd in ("no page", "terminal length 0"):
            try:
                out = str(connection.send_command(cmd, read_timeout=4) or "")
                if not self.is_cli_error(out):
                    return
            except (TimeoutError, OSError, RuntimeError, ValueError) as ex:
                logger.debug(f"[aruba_cx] Error aplicando '{cmd}': {ex}")
            except Exception as ex:
                logger.debug(f"[aruba_cx] Error del driver en '{cmd}': {type(ex).__name__}: {ex}")

    def get_mock_outputs(self, category: str = SwitchCategory.GENERAL.value) -> Dict[str, str]:
        norm = normalize_switch_category(category)
        ver_txt = (
            "ArubaOS-CX\n"
            "Version      : FL.10.10.1050\n"
            "Build Date   : 2023-06-15\n"
        )
        sys_txt = (
            "Hostname         : CX-6200F-CORE\n"
            "Product Name     : JL725A 6200F 24G Class4 PoE 4SFP+ Swch\n"
            "Serial Number    : SG14KLM987\n"
            "Up Time          : 22 days, 5 hours\n"
            "CPU Util (%)     : 12\n"
            "Memory Usage (%) : 41\n"
        )
        ifaces_txt = (
            "Port     Native  Mode   Type           Enabled Status Reason                   Speed\n"
            "         VLAN                                                                  (Mb/s)\n"
            "1/1/1    10      access 1GbT           yes     up     --                       1000\n"
            "1/1/2    20      access 1GbT           yes     down   Waiting for link         --\n"
            "1/1/25   1       trunk  10G-SR         yes     up     --                       10000\n"
        )
        vlans_txt = (
            "VLAN  Name          Status  Reason  Type    Interfaces\n"
            "1     DEFAULT_VLAN  up      ok      default 1/1/25\n"
            "10    DATOS         up      ok      static  1/1/1,1/1/25\n"
            "20    VOZ           down    no_port static  1/1/2\n"
        )
        if norm == SwitchCategory.VLANS_TRUNKS.value:
            return {"version": ver_txt, "system": sys_txt, "vlans": vlans_txt, "interfaces_status": ifaces_txt}
        if norm == SwitchCategory.MAC_TABLE.value:
            return {
                "version": ver_txt,
                "system": sys_txt,
                "mac_count": "Total MAC entries: 12\n",
                "mac_dynamic": (
                    "aa:bb:cc:00:00:01  10  dynamic  1/1/1\n"
                    "aa:bb:cc:00:00:02  10  dynamic  1/1/1\n"
                ),
            }
        if norm == SwitchCategory.STP.value:
            return {
                "version": ver_txt,
                "system": sys_txt,
                "stp": "Spanning tree status : Enabled Protocol: RPVST\nRoot ID : 32768 aa:bb:cc:11:22:33\n",
                "loop_protect": "Status : Enabled\n",
            }
        if norm == SwitchCategory.INTERFACES.value:
            return {
                "version": ver_txt,
                "system": sys_txt,
                "interfaces_status": ifaces_txt,
                "lldp": "1/1/25 CORE-DIST 1/1/1 00:11:22:33:44:55\n",
            }
        if norm == SwitchCategory.POE.value:
            return {
                "version": ver_txt,
                "system": sys_txt,
                "poe": (
                    "Available Power : 370.00 W\n"
                    "Used Power      : 95.50 W\n"
                    "1/1/1 yes low 15.4 30.0 delivering\n"
                ),
            }
        if norm == SwitchCategory.DHCP_L3.value:
            return {
                "version": ver_txt,
                "system": sys_txt,
                "ip_int_brief": "vlan10 192.168.10.2/24 up\n",
                "default_gw": "0.0.0.0/0, 1 unicast next-hops\n via 192.168.10.1\n",
                "dhcp_snooping": "DHCPv4 Snooping : Enabled\nTrusted Ports : 1/1/25\n",
                "arp": "192.168.10.1 aa:bb:cc:00:01:00 vlan10\n",
            }
        return {
            "version": ver_txt,
            "system": sys_txt,
            "env": "1/1 OK 370W\n",
            "poe": "Available Power : 370.00 W\nUsed Power : 95.50 W\n1/1/1 yes low 15.4 30.0 delivering\n",
            "interfaces_status": ifaces_txt,
            "ip_int_brief": "vlan10 192.168.10.2/24 up\n",
            "vlans": vlans_txt,
            "stp": "Spanning tree status : Enabled Protocol: RPVST\n",
            "lldp": "1/1/25 CORE-DIST 1/1/1 00:11:22:33:44:55\n",
        }

    def parse_outputs(
        self,
        command_outputs: Dict[str, str],
        context: Optional[Dict[str, Any]] = None,
    ) -> SwitchAuditOutcome:
        ctx = context or {}
        norm_cat = normalize_switch_category(ctx.get("category"))
        ver_out = command_outputs.get("version", "")
        sys_out = command_outputs.get("system", "")
        combined_id = f"{ver_out}\n{sys_out}"

        hostname = (
            regex_first_group(r"Hostname[ \t]*:[ \t]*([^\r\n]+)", combined_id, re.IGNORECASE)
            or str(ctx.get("hostname_hint") or "")
            or "Switch-ArubaCX"
        )
        model = (
            regex_first_group(r"Product\s+Name[ \t]*:[ \t]*([^\r\n]+)", combined_id, re.IGNORECASE)
            or "HPE ArubaOS-CX"
        )
        sw_ver = regex_first_group(r"Version[ \t]*:[ \t]*([^\r\n]+)", combined_id, re.IGNORECASE)
        serial_no = regex_first_group(r"Serial\s+Number[ \t]*:[ \t]*([A-Za-z0-9]+)", combined_id, re.IGNORECASE)
        uptime = regex_first_group(r"Up\s+Time[ \t]*:[ \t]*([^\r\n]+)", combined_id, re.IGNORECASE)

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

        # CPU / Memoria CX
        cpu_s = regex_first_group(r"CPU\s+Util\s*\(%\)[ \t]*:[ \t]*(\d+)", combined_id, re.IGNORECASE)
        mem_s = regex_first_group(r"Memory\s+Usage\s*\(%\)[ \t]*:[ \t]*(\d+)", combined_id, re.IGNORECASE)
        if cpu_s.isdigit():
            c_val = int(cpu_s)
            audit["health"]["cpu"] = {"cpu_5s": c_val, "cpu_1m": c_val, "cpu_5m": c_val}
            if c_val >= 85:
                collector.add("CRIT", "CPU", f"Carga critica de CPU ({c_val}%)", "Revisar con: show system resource-utilization")
        if mem_s.isdigit():
            m_val = float(mem_s)
            audit["health"]["memory"] = {"usage_pct": m_val}
            if m_val >= 90.0:
                collector.add("WARN", "Memoria", f"Uso elevado de memoria ({m_val}%)", "Revisar con: show system resource-utilization")

        # Interfaces CX
        if_out = command_outputs.get("interfaces_status", "")
        if if_out:
            counts = {"total": 0, "connected": 0, "notconnect": 0, "disabled": 0, "err_disabled": 0, "other": 0}
            trunks_list: List[Dict[str, Any]] = []
            for ln in if_out.splitlines():
                m = _CX_IFACE_RE.match(ln.strip())
                if not m:
                    continue
                port, native_v, st = m.group(1), m.group(2), m.group(3).lower()
                counts["total"] += 1
                if st == "up":
                    counts["connected"] += 1
                else:
                    counts["notconnect"] += 1
                if "trunk" in ln.lower():
                    trunks_list.append(
                        {
                            "port": port,
                            "mode": "trunk",
                            "encapsulation": "802.1q",
                            "status": st,
                            "native_vlan": native_v,
                            "allowed_vlans": "",
                        }
                    )
            if counts["total"] > 0:
                audit["interfaces"]["counts"] = counts
            if trunks_list:
                audit["switching"]["trunks"] = {
                    "count": len(trunks_list),
                    "trunks": trunks_list,
                    "native_vlans": sorted({t["native_vlan"] for t in trunks_list if t["native_vlan"]}),
                    "dynamic_trunks": [],
                }

        # VLANs CX
        vlan_out = command_outputs.get("vlans", "")
        if vlan_out:
            vlans_list = [
                {"id": mv.group(1), "name": mv.group(2), "status": mv.group(3).lower()}
                for ln in vlan_out.splitlines()
                for mv in (_CX_VLAN_RE.match(ln.strip()),)
                if mv
            ]
            if vlans_list:
                audit["switching"]["vlans"] = {"count": len(vlans_list), "vlans": vlans_list[:32], "suspended_vlans": []}

        # MAC table CX
        mac_out = command_outputs.get("mac_dynamic", "")
        mac_cnt_out = command_outputs.get("mac_count", "")
        if mac_out or mac_cnt_out:
            per_port: Dict[str, Set[str]] = defaultdict(set)
            parsed = 0
            for ln in mac_out.splitlines():
                mm = _CX_MAC_RE.match(ln.strip())
                if mm:
                    parsed += 1
                    per_port[mm.group(4)].add(mm.group(1).lower())
            cnt_s = regex_first_group(r"(?:Total\s+MAC\s+entries|Number\s+of\s+MAC\s+addresses)[ \t]*:[ \t]*(\d+)", mac_cnt_out, re.IGNORECASE)
            tot_macs = int(cnt_s) if cnt_s.isdigit() else parsed
            multi = [
                {"port": p, "count": len(ms), "vlans": [], "is_trunk": p.lower().startswith("lag")}
                for p, ms in per_port.items()
                if not p.lower().startswith("lag") and len(ms) > 5
            ]
            audit["switching"]["mac_table"] = {
                "total_macs": tot_macs,
                "entries_parsed": parsed,
                "top_ports": [
                    {"port": p, "count": len(ms), "vlans": [], "is_trunk": p.lower().startswith("lag")}
                    for p, ms in sorted(per_port.items(), key=lambda kv: len(kv[1]), reverse=True)[:10]
                ],
                "multi_mac_access_ports": multi,
                "duplicate_macs": [],
                "macflap_events": [],
                "sample_entries": [],
            }
            if multi:
                mp = ", ".join(f"{p['port']} ({p['count']} MACs)" for p in multi[:3])
                collector.add("WARN", "Tabla MAC", f"Puerto(s) con multiples MACs: {mp}", "Auditar posible mini-switch conectado")

        # STP + Loop-Protect CX
        stp_out = command_outputs.get("stp", "")
        if stp_out:
            proto = regex_first_group(r"Protocol[ \t]*:[ \t]*(\S+)", stp_out, re.IGNORECASE) or "RSTP"
            audit["switching"]["stp"] = {"mode": proto, "root_for": "N/D", "forwarding": 0, "blocking": 0, "active": 0}
        lp_out = command_outputs.get("loop_protect", "")
        if lp_out and re.search(r"loop\s*detected|blocked", lp_out, re.IGNORECASE):
            collector.add("CRIT", "Loop-Protect", "Bucle L2 detectado por Loop-Protect en ArubaOS-CX", "Ejecutar: show loop-protect")

        # PoE CX
        poe_out = command_outputs.get("poe", "")
        if poe_out and not self.is_cli_error(poe_out):
            bud_s = regex_first_group(r"Available\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            used_s = regex_first_group(r"(?:Used|Allocated)\s+Power[ \t]*:[ \t]*(\d+(?:\.\d+)?)", poe_out, re.IGNORECASE)
            powered: List[Dict[str, Any]] = []
            faulty: List[Dict[str, Any]] = []
            for ln in poe_out.splitlines():
                mp = _CX_POE_PORT_RE.match(ln.strip())
                if not mp:
                    continue
                st_p = mp.group(4).lower()
                item = {"port": mp.group(1), "admin": mp.group(2).lower(), "oper": st_p, "watts": float(mp.group(3)), "device": ""}
                if st_p == "delivering":
                    powered.append(item)
                elif st_p in ("fault", "denied", "overload"):
                    faulty.append(item)
            if bud_s or powered or faulty:
                bud_w = float(bud_s) if bud_s else None
                used_w = float(used_s) if used_s else None
                rem_w = round(bud_w - used_w, 1) if (bud_w is not None and used_w is not None) else None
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
                    collector.add("CRIT", "PoE", f"Falla PoE en {len(faulty)} puerto(s)", "Ejecutar: show power-over-ethernet brief")

        # LLDP CX
        lldp_out = command_outputs.get("lldp", "")
        if lldp_out:
            nbs = [
                {"device_id": ml.group(2), "local_intf": ml.group(1), "platform": "LLDP", "port_id": ml.group(3), "protocol": "LLDP"}
                for ln in lldp_out.splitlines()
                for ml in (_CX_LLDP_RE.match(ln.strip()),)
                if ml
            ]
            audit["switching"]["neighbors"] = nbs[:16]

        # DHCP / L3 CX
        snoop_out = command_outputs.get("dhcp_snooping", "")
        gw_out = command_outputs.get("default_gw", "")
        arp_out = command_outputs.get("arp", "")
        if snoop_out or gw_out or arp_out:
            gw_ip = regex_first_group(r"via\s+(\d{1,3}(?:\.\d{1,3}){3})", gw_out, re.IGNORECASE)
            snoop_on = bool(re.search(r"DHCPv?4?\s+Snooping[ \t]*:[ \t]*Enabled", snoop_out, re.IGNORECASE))
            trust_raw = regex_first_group(r"Trusted\s+Ports[ \t]*:[ \t]*([^\r\n]+)", snoop_out, re.IGNORECASE)
            trusted = [t for t in trust_raw.replace(",", " ").split() if t.lower() not in ("none", "")] if trust_raw else []
            arp_rows = [m.group(1) for ln in arp_out.splitlines() for m in (_CX_ARP_RE.match(ln.strip()),) if m]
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
                collector.add("CRIT", "DHCP Snooping", "DHCPv4 Snooping activo sin puertos trusted en ArubaOS-CX", "Configurar 'dhcpv4-snooping trust' en el uplink")

        audit["findings"] = collector.to_list()
        status = collector.overall_status
        port_dev = str(ctx.get("port_device", "/dev/ttyUSB0"))
        baudrate = int(ctx.get("baudrate", 115200))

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
                    {"label": "Marca", "value": "HPE ARUBA-CX"},
                    {"label": "Puerto", "value": f"{port_dev.replace('/dev/', '')} {baudrate}"},
                    {"label": "Alert", "value": str(len(collector))},
                ],
            }
        ]
        summary = (
            f"{hostname}: {len(collector)} alerta(s) Aruba-CX"
            if len(collector) > 0
            else f"{hostname}: Switch Aruba-CX nominal"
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

