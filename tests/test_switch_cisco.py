"""
Pruebas unitarias para el contrato base multi-vendor, registro de perfiles de
switches y parsers de Cisco IOS / IOS-XE, TP-Link JetStream y Genérico.
"""

import unittest
from typing import Dict, List

from plugins.switches import (
    CiscoIOSProfile,
    CommandExecStatus,
    DEFAULT_SWITCH_REGISTRY,
    FindingsCollector,
    GenericSerialProfile,
    SWITCH_AUDIT_SCHEMA_VERSION,
    SWITCH_MENU_CATEGORIES,
    SwitchCategory,
    SwitchCommand,
    TPLinkJetStreamProfile,
    build_empty_switch_audit,
    get_mock_cisco_2960s_outputs,
    get_switch_category_label,
    normalize_switch_category,
    sanitize_credentials_from_text,
    truncate_command_output,
)
from plugins.switches.cisco_ios import (
    merge_neighbors,
    parse_arp_table,
    parse_cdp_neighbors,
    parse_cpu,
    parse_dai_stats,
    parse_dhcp_snooping,
    parse_dhcp_snooping_stats,
    parse_err_disabled,
    parse_etherchannel_summary,
    parse_interface_errors,
    parse_interfaces_status,
    parse_interfaces_trunk,
    parse_ip_default_gateway,
    parse_ip_int_brief,
    parse_lldp_neighbors,
    parse_logging,
    parse_mac_count,
    parse_mac_table,
    parse_memory,
    parse_port_security,
    parse_power_inline,
    parse_power_inline_police,
    parse_show_env,
    parse_show_version,
    parse_stp_detail_tcn,
    parse_stp_inconsistent,
    parse_stp_root,
    parse_stp_summary,
    parse_transceiver_detail,
    parse_vlan_brief,
    parse_vtp_status,
    vlan_id_in_spec,
)


class _FakeNetmikoConn:
    """Conexión Netmiko falsa para validar collect_audit, fallbacks y sanitización."""

    def __init__(self, responses: Dict[str, str]):
        self._responses = responses
        self.sent_commands: List[str] = []

    def send_command(self, command: str, **kwargs) -> str:
        self.sent_commands.append(command)
        return self._responses.get(command, "")


class TestSwitchCategoriesAndRegistry(unittest.TestCase):
    """Valida normalización de categorías y detección en el registro de perfiles."""

    def test_categories_default_and_menu_list(self) -> None:
        self.assertEqual(len(SWITCH_MENU_CATEGORIES), 7)
        menu_keys = [item[0] for item in SWITCH_MENU_CATEGORIES]
        menu_labels = [item[1] for item in SWITCH_MENU_CATEGORIES]
        self.assertEqual(
            menu_keys,
            ["GENERAL", "VLANS_TRUNKS", "MAC_TABLE", "STP", "INTERFACES", "POE", "DHCP_L3"],
        )
        self.assertEqual(
            menu_labels,
            [
                "PROBLEMAS GENERALES",
                "VLANS Y TRUNKS",
                "TABLA MAC / SEG.",
                "BUCLES Y STP",
                "PUERTOS Y ENLACES",
                "POE Y ENERGIA",
                "DHCP, ARP Y L3",
            ],
        )

        cases = [
            ("PROBLEMAS GENERALES", SwitchCategory.GENERAL.value),
            ("vlans y trunks", SwitchCategory.VLANS_TRUNKS.value),
            ("trunk mismatch", SwitchCategory.VLANS_TRUNKS.value),
            ("tabla mac", SwitchCategory.MAC_TABLE.value),
            ("port-security", SwitchCategory.MAC_TABLE.value),
            ("bucles y stp", SwitchCategory.STP.value),
            ("spanning tree", SwitchCategory.STP.value),
            ("puertos y enlaces", SwitchCategory.INTERFACES.value),
            ("poe y energia", SwitchCategory.POE.value),
            ("dhcp snooping", SwitchCategory.DHCP_L3.value),
            ("desconocida", SwitchCategory.GENERAL.value),
            (SwitchCategory.STP, SwitchCategory.STP.value),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(normalize_switch_category(raw), expected)

        self.assertEqual(get_switch_category_label("GENERAL"), "PROBLEMAS GENERALES")
        self.assertEqual(get_switch_category_label("VLANS_TRUNKS"), "VLANS Y TRUNKS")
        self.assertEqual(get_switch_category_label("MAC_TABLE"), "TABLA MAC / SEG.")
        self.assertEqual(get_switch_category_label("STP"), "BUCLES Y STP")

    def test_registry_passive_and_probe_detection(self) -> None:
        p_cisco = DEFAULT_SWITCH_REGISTRY.detect_passive("Cisco Catalyst 2960-S", "SW#")
        self.assertIsNotNone(p_cisco)
        self.assertEqual(p_cisco.vendor_id, "cisco_ios")

        p_tplink = DEFAULT_SWITCH_REGISTRY.detect_passive("TP-LINK JetStream", "User:")
        self.assertIsNotNone(p_tplink)
        self.assertEqual(p_tplink.vendor_id, "tplink_jetstream")

        p_none = DEFAULT_SWITCH_REGISTRY.detect_passive("Banner Privado", "SW01#")
        self.assertIsNone(p_none)

        p_probe = DEFAULT_SWITCH_REGISTRY.detect_from_probe(
            "Cisco IOS Software, C2960S Software (C2960S-UNIVERSALK9-M), Version 15.2(2)E8"
        )
        self.assertEqual(p_probe.vendor_id, "cisco_ios")

        p_fallback = DEFAULT_SWITCH_REGISTRY.detect_from_probe("Unknown OS 1.0")
        self.assertEqual(p_fallback.vendor_id, "generic")

    def test_sanitize_credentials_scrubs_secrets(self) -> None:
        raw = "Password: MiClaveSecreta123\nEnable: SuperEnable99\nOK"
        cleaned = sanitize_credentials_from_text(raw, ("MiClaveSecreta123", "SuperEnable99"))
        self.assertNotIn("MiClaveSecreta123", cleaned)
        self.assertNotIn("SuperEnable99", cleaned)
        self.assertIn("***", cleaned)


class TestSwitchBaseContract(unittest.TestCase):
    """Valida garantías de retrocompatibilidad del contrato base multi-vendor."""

    def test_findings_collector_and_empty_audit_schema_v2(self) -> None:
        collector = FindingsCollector()
        self.assertEqual(collector.overall_status, "OK")
        collector.add("INFO", "VTP", "Modo transparente")
        self.assertEqual(collector.overall_status, "OK")
        collector.add("WARN", "VLANs", "VLAN 30 suspendida", "state active")
        self.assertEqual(collector.overall_status, "WARN")
        collector.add("CRIT", "STP", "Puerto inconsistente")
        self.assertEqual(collector.overall_status, "CRIT")
        self.assertEqual(len(collector), 3)
        self.assertEqual(collector.to_list()[1]["recommendation"], "state active")

        audit = build_empty_switch_audit(
            vendor_id="test_vendor",
            vendor_name="TEST",
            category="MAC_TABLE",
            hostname="SW-TEST",
            support_level="partial",
        )
        self.assertEqual(audit["schema_version"], SWITCH_AUDIT_SCHEMA_VERSION)
        self.assertEqual(audit["support_level"], "partial")
        self.assertIn("trunks", audit["switching"])
        self.assertIn("mac_table", audit["switching"])
        self.assertIn("l2_security", audit["switching"])
        self.assertIn("lag", audit["interfaces"])
        self.assertIn("transceivers", audit["interfaces"])
        self.assertIn("l3", audit)

    def test_truncate_command_output_bounds_lines_and_bytes(self) -> None:
        text = "\n".join(f"linea-{i}" for i in range(50))
        out, trunc = truncate_command_output(text, max_lines=10, max_bytes=4096)
        self.assertTrue(trunc)
        self.assertEqual(len(out.splitlines()), 10)

        out_b, trunc_b = truncate_command_output("A" * 500, max_lines=None, max_bytes=120)
        self.assertTrue(trunc_b)
        self.assertLessEqual(len(out_b.encode("utf-8")), 120)

    def test_collect_audit_fallbacks_optional_truncation_and_prefetch(self) -> None:
        profile = CiscoIOSProfile()
        mock_mac = get_mock_cisco_2960s_outputs("MAC_TABLE")
        big_mac_table = "\n".join(
            f"  10    001a.2b3c.{i:04x}    DYNAMIC     Gi1/0/6" for i in range(450)
        )
        # Simular IOS 12.2 que rechaza 'show mac address-table' y exige guion
        cmd_map = {
            "show mac address-table count": "% Invalid input detected at '^' marker.",
            "show mac-address-table count": mock_mac["mac_count"] + "\nSECRET_XYZ",
            "show mac address-table dynamic": "% Invalid input detected at '^' marker.",
            "show mac-address-table dynamic": big_mac_table,
            "show interfaces trunk": mock_mac["trunks"],
            "show interfaces status": mock_mac["interfaces_status"],
            "show port-security": "% Invalid input detected at '^' marker.",
            "show interfaces status err-disabled": "",
            "show logging | include MACFLAP|MATM|PORT_SECURITY": "",
        }
        conn = _FakeNetmikoConn(cmd_map)
        outcome = profile.collect_audit(
            connection=conn,
            category="MAC_TABLE",
            is_privileged=True,
            context={"port_device": "/dev/ttyUSB0", "baudrate": 9600},
            secrets_to_scrub=("SECRET_XYZ",),
            prefetched_outputs={"show version": mock_mac["version"]},
        )

        # show version vino de prefetched -> no debe enviarse de nuevo por serial
        self.assertNotIn("show version", conn.sent_commands)
        self.assertEqual(
            outcome.switch_audit["command_meta"]["version"]["status"],
            CommandExecStatus.PREFETCHED.value,
        )
        # Fallback IOS 12.2 funcionó y sanitizó el secreto
        self.assertTrue(outcome.switch_audit["command_meta"]["mac_count"]["used_fallback"])
        self.assertEqual(
            outcome.switch_audit["command_meta"]["mac_count"]["command_used"],
            "show mac-address-table count",
        )
        self.assertNotIn("SECRET_XYZ", outcome.raw_commands["mac_count"])
        # Tabla MAC grande truncada por max_lines=400
        self.assertTrue(outcome.switch_audit["command_meta"]["mac_dynamic"]["truncated"])
        # Comando optional rechazado por CLI -> UNSUPPORTED sin error fatal
        self.assertEqual(
            outcome.switch_audit["command_meta"]["port_security"]["status"],
            CommandExecStatus.UNSUPPORTED.value,
        )
        # Puerto access Gi1/0/6 con >5 MACs detectado
        multi = outcome.switch_audit["switching"]["mac_table"]["multi_mac_access_ports"]
        self.assertTrue(any(p["port"] == "Gi1/0/6" for p in multi))


class TestCisco2960SParsers(unittest.TestCase):
    """Valida todos los parsers de Cisco IOS con datos de un Catalyst 2960-S PoE 10G."""

    def setUp(self) -> None:
        self.outputs = get_mock_cisco_2960s_outputs()
        self.profile = CiscoIOSProfile()

    def test_individual_parsers(self) -> None:
        ver = parse_show_version(self.outputs["version"])
        self.assertEqual(ver["hostname"], "SW-2960S-POE")
        self.assertEqual(ver["model"], "WS-C2960S-48FPD-L")
        self.assertEqual(ver["serial_number"], "FOC1724Y1AB")
        self.assertEqual(ver["ios_version"], "15.2(2)E8")

        env = parse_show_env(self.outputs["env"])
        self.assertEqual(env["fan_status"], "OK")
        self.assertEqual(env["temperature_c"], 41)
        self.assertEqual(env["psu_status"], "OK")
        self.assertEqual(env["issues"], [])

        env_2960s_table = parse_show_env(
            "FAN is OK\nTEMPERATURE is OK\nTemperature Value: 35 Degree Celsius\n"
            "SW  PID  Serial#  Status\n 1  Built-in  Good\n"
        )
        self.assertEqual(env_2960s_table["psu_status"], "Good")
        self.assertEqual(env_2960s_table["issues"], [])

        cpu = parse_cpu(self.outputs["cpu"])
        self.assertEqual(cpu["cpu_5s"], 9)
        self.assertEqual(cpu["cpu_1m"], 11)
        self.assertEqual(cpu["cpu_5m"], 10)

        mem = parse_memory(self.outputs["memory"])
        self.assertAlmostEqual(mem["usage_pct"], 48.0, places=1)

        poe = parse_power_inline(self.outputs["poe"])
        self.assertTrue(poe["supported"])
        self.assertEqual(poe["budget_watts"], 740.0)
        self.assertEqual(poe["used_watts"], 118.4)
        self.assertEqual(poe["active_ports"], 2)
        self.assertEqual(poe["faulty_ports"], [])

        if_st = parse_interfaces_status(self.outputs["interfaces_status"])
        self.assertEqual(if_st["counts"]["connected"], 3)
        self.assertEqual(if_st["counts"]["err_disabled"], 1)
        self.assertEqual(len(if_st["uplinks_10g"]), 2)

        ips = parse_ip_int_brief(self.outputs["ip_int_brief"])
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips[0]["ip"], "192.168.10.2")

        errs = parse_interface_errors(self.outputs["interface_errors"])
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["port"], "Gi1/0/2")
        self.assertEqual(errs[0]["fcs"], 18)

        err_dis = parse_err_disabled(self.outputs["err_disabled"])
        self.assertEqual(err_dis, [{"port": "Gi1/0/3", "reason": "bpduguard"}])

        vlans = parse_vlan_brief(self.outputs["vlans"])
        self.assertEqual(vlans["count"], 4)

        stp = parse_stp_summary(self.outputs["stp"])
        self.assertEqual(stp["mode"], "rapid-pvst")
        self.assertEqual(stp["forwarding"], 3)

        cdp = parse_cdp_neighbors(self.outputs["cdp"])
        self.assertEqual(len(cdp), 2)
        self.assertEqual(cdp[0]["device_id"], "CORE-3850")

        lldp = parse_lldp_neighbors(
            "Device ID           Local Intf     Hold-time  Capability      Port ID\n"
            "CORE-3850           Te1/0/1        120        B,R             Te1/1/1\n"
            "HPE-PISO2           Gi1/0/24       120        B               24\n"
        )
        self.assertEqual(len(lldp), 2)
        merged = merge_neighbors(cdp, lldp)
        # CORE-3850 en Te1/0/1 deduplicado entre CDP y LLDP; HPE-PISO2 agregado
        self.assertEqual(len(merged), 3)

        logs = parse_logging(self.outputs["logging"])
        self.assertGreaterEqual(len(logs["critical_events"]), 2)

    def test_collect_audit_read_only_user_mode_skips_privileged_commands(self) -> None:
        cmd_map = {
            "show version": self.outputs["version"],
            "show env all": self.outputs["env"],
            "show processes cpu | include CPU": self.outputs["cpu"],
            "show processes memory | include Processor Pool": self.outputs["memory"],
            "show power inline": self.outputs["poe"],
            "show interfaces status": self.outputs["interfaces_status"],
            "show ip interface brief": self.outputs["ip_int_brief"],
            "show interfaces counters errors": self.outputs["interface_errors"],
            "show interfaces status err-disabled": self.outputs["err_disabled"],
            "show vlan brief": self.outputs["vlans"],
            "show spanning-tree summary": self.outputs["stp"],
            "show cdp neighbors": self.outputs["cdp"],
            "show lldp neighbors": self.outputs["lldp"],
            "show logging": "SECRET_LEAK_123 " + self.outputs["logging"],
        }
        conn = _FakeNetmikoConn(cmd_map)
        outcome = self.profile.collect_audit(
            connection=conn,
            category="GENERAL",
            is_privileged=False,
            context={"port_device": "/dev/ttyACM0", "baudrate": 9600},
            secrets_to_scrub=("SECRET_LEAK_123",),
        )

        # Debe haber desactivado paginación y omitido show logging (requires_privileged=True)
        self.assertIn("terminal length 0", conn.sent_commands)
        self.assertNotIn("show logging", conn.sent_commands)
        self.assertEqual(outcome.overall_status, "CRIT")  # Gi1/0/3 está en err-disabled
        self.assertIn("show logging", outcome.switch_audit["skipped_privileged"])
        self.assertGreaterEqual(len(outcome.detail_pages), 2)

    def test_vlans_trunks_parsers_and_outcome(self) -> None:
        outputs = get_mock_cisco_2960s_outputs("VLANS_TRUNKS")
        self.assertTrue(vlan_id_in_spec(20, "1,10-25,99"))
        self.assertFalse(vlan_id_in_spec(30, "1,10-25,99"))

        trunks = parse_interfaces_trunk(outputs["trunks"])
        self.assertEqual(trunks["count"], 2)
        self.assertEqual(trunks["native_vlans"], ["1", "99"])
        self.assertEqual(trunks["dynamic_trunks"], ["Gi1/0/24"])

        vtp = parse_vtp_status(outputs["vtp"])
        self.assertEqual(vtp["mode"], "Transparent")
        self.assertEqual(vtp["domain"], "CORP-LAN")

        # Dominio VTP vacío no debe absorber la siguiente línea ('VTP Pruning Mode')
        vtp_empty = parse_vtp_status(
            "VTP Operating Mode                : Server\n"
            "VTP Domain Name                   : \n"
            "VTP Pruning Mode                  : Disabled\n"
            "Configuration Revision            : 4\n"
        )
        self.assertEqual(vtp_empty["mode"], "Server")
        self.assertEqual(vtp_empty["domain"], "")
        self.assertEqual(vtp_empty["revision"], 4)

        outcome = self.profile.parse_outputs(outputs, context={"category": "VLANS_TRUNKS"})
        self.assertEqual(outcome.overall_status, "CRIT")  # Native VLAN mismatch en syslog
        sw_trunks = outcome.switch_audit["switching"]["trunks"]
        self.assertEqual(len(sw_trunks["missing_on_trunks"]), 1)  # VLAN 20 falta en Te1/0/1
        self.assertEqual(sw_trunks["missing_on_trunks"][0]["vlan_id"], "20")
        self.assertIn("Gi1/0/5", sw_trunks["vlan1_active_ports"])
        self.assertEqual(outcome.detail_pages[1]["title"], "VLANS Y TRUNKS")

    def test_mac_table_parsers_and_outcome(self) -> None:
        outputs = get_mock_cisco_2960s_outputs("MAC_TABLE")
        mac_cnt = parse_mac_count(outputs["mac_count"])
        self.assertEqual(mac_cnt["total_macs"], 18)
        self.assertEqual(mac_cnt["available_space"], 8174)
        self.assertEqual(mac_cnt["capacity"], 8192)

        mac_tbl = parse_mac_table(outputs["mac_dynamic"], trunk_ports=["Te1/0/1"], multi_mac_threshold=5)
        self.assertEqual(mac_tbl["entries_parsed"], 8)
        self.assertEqual(len(mac_tbl["multi_mac_access_ports"]), 1)
        self.assertEqual(mac_tbl["multi_mac_access_ports"][0]["port"], "Gi1/0/6")

        psec = parse_port_security(outputs["port_security"])
        self.assertTrue(psec["supported"])
        self.assertEqual(psec["total_violations"], 3)
        self.assertEqual(psec["violation_ports"][0]["port"], "Gi1/0/5")

        outcome = self.profile.parse_outputs(outputs, context={"category": "MAC_TABLE"})
        self.assertEqual(outcome.overall_status, "CRIT")  # MACFLAP + Port-Security violation
        self.assertEqual(outcome.detail_pages[1]["title"], "TABLA MAC / SEG")

    def test_stp_parsers_and_outcome(self) -> None:
        outputs = get_mock_cisco_2960s_outputs("STP")
        roots = parse_stp_root(outputs["stp_root"])
        self.assertEqual(len(roots), 2)
        self.assertEqual(roots[0]["root_port"], "Te1/0/1")
        self.assertFalse(roots[0]["is_local_root"])

        local_roots = parse_stp_root("VLAN0099   24577 aabb.cc00.9999   0   2   20   15\n")
        self.assertTrue(local_roots[0]["is_local_root"])

        inc = parse_stp_inconsistent(outputs["stp_inconsistent"])
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["port"], "Gi1/0/12")

        tcn = parse_stp_detail_tcn(outputs["stp_detail"])
        self.assertEqual(tcn["max_topology_changes"], 28)
        self.assertEqual(len(tcn["unstable_vlans"]), 1)
        self.assertEqual(tcn["unstable_vlans"][0]["vlan"], "VLAN0010")
        self.assertEqual(tcn["unstable_vlans"][0]["last_change_from"], "Gi1/0/12")

        outcome = self.profile.parse_outputs(outputs, context={"category": "STP"})
        self.assertEqual(outcome.overall_status, "CRIT")  # bpduguard + inconsistent port
        self.assertEqual(outcome.detail_pages[1]["title"], "BUCLES Y STP")

    def test_interfaces_lacp_dom_and_speed_degradation(self) -> None:
        outputs = get_mock_cisco_2960s_outputs("INTERFACES")
        lag = parse_etherchannel_summary(outputs["etherchannel"])
        self.assertEqual(len(lag), 1)
        self.assertEqual(lag[0]["port_channel"], "Po1")
        self.assertTrue(lag[0]["degraded"])  # Te1/0/2(D)

        dom = parse_transceiver_detail(outputs["transceivers"])
        self.assertEqual(len(dom), 1)
        self.assertEqual(dom[0]["port"], "Te1/0/1")
        self.assertEqual(dom[0]["status"], "CRIT")
        self.assertAlmostEqual(dom[0]["rx_dbm"], -16.8, places=1)

        dom_compact = parse_transceiver_detail(
            "Port      Temp(C)  Voltage(V)  Current(mA)  Tx Power(dBm)  Rx Power(dBm)\n"
            "Te1/0/1    39.1       3.31        6.4           -2.1          -22.5-\n"
        )
        self.assertEqual(dom_compact[0]["status"], "WARN")

        outcome = self.profile.parse_outputs(outputs, context={"category": "INTERFACES"})
        self.assertEqual(outcome.overall_status, "CRIT")
        self.assertEqual(outcome.detail_pages[1]["title"], "PUERTOS Y ENLACES")
        self.assertEqual(len(outcome.switch_audit["interfaces"]["speed_degraded_ports"]), 1)

    def test_poe_dedicated_police_and_non_poe_graceful(self) -> None:
        outputs = get_mock_cisco_2960s_outputs("POE")
        police = parse_power_inline_police(outputs["poe_police"])
        self.assertTrue(police["supported"])
        self.assertEqual(len(police["overdrawn_ports"]), 1)
        self.assertEqual(police["overdrawn_ports"][0]["port"], "Gi1/0/7")

        outcome = self.profile.parse_outputs(outputs, context={"category": "POE"})
        self.assertEqual(outcome.overall_status, "CRIT")  # faulty + overdrawn
        self.assertIn("Gi1/0/4", outcome.switch_audit["poe"]["admin_off_ports"])
        self.assertEqual(outcome.detail_pages[1]["title"], "POE Y ENERGIA")

        # Switch sin PoE no debe lanzar error ni marcar CRIT
        no_poe = self.profile.parse_outputs({"version": outputs["version"], "poe": ""}, context={"category": "POE"})
        self.assertEqual(no_poe.overall_status, "OK")
        self.assertFalse(no_poe.switch_audit["poe"]["supported"])

    def test_dhcp_l3_snooping_dai_arp_and_gateway(self) -> None:
        outputs = get_mock_cisco_2960s_outputs("DHCP_L3")
        self.assertEqual(parse_ip_default_gateway(outputs["default_gw"]), "192.168.10.1")
        self.assertEqual(
            parse_ip_default_gateway("Gateway of last resort is 10.0.0.1 to network 0.0.0.0\n"),
            "10.0.0.1",
        )
        snoop = parse_dhcp_snooping(outputs["dhcp_snooping"])
        self.assertTrue(snoop["enabled"])
        self.assertEqual(snoop["operational_vlans"], "10,20")
        self.assertEqual(snoop["trusted_ports"], [])

        s_stats = parse_dhcp_snooping_stats(outputs["dhcp_snoop_stats"])
        self.assertEqual(s_stats["dropped"], 14)

        dai = parse_dai_stats(outputs["dai_stats"])
        self.assertTrue(dai["enabled"])
        self.assertEqual(dai["total_dropped"], 8)

        arp = parse_arp_table(outputs["arp"])
        self.assertEqual(arp["total_entries"], 3)
        self.assertEqual(arp["incomplete_count"], 1)

        outcome = self.profile.parse_outputs(outputs, context={"category": "DHCP_L3"})
        self.assertEqual(outcome.overall_status, "CRIT")  # DHCP Snooping activo sin puerto trusted
        self.assertEqual(outcome.detail_pages[1]["title"], "DHCP, ARP Y L3")


class TestMultiVendorProfilesPhase1(unittest.TestCase):
    """Valida soporte multi-categoría, fallbacks y degradación en TP-Link y Genérico."""

    def test_tplink_session_prepare_loopback_and_partial_support(self) -> None:
        prof = TPLinkJetStreamProfile()
        conn = _FakeNetmikoConn(
            {
                "no clipaging": "",
                "show system-info": prof.get_mock_outputs("STP")["version"],
                "show spanning-tree summary": "Spanning Tree enabled (RSTP)\n",
                "show spanning-tree active": "Gi1/0/24 Root Forwarding\n",
                "show loopback-detection global": "Loopback Detection: Enabled\nGi1/0/8 Loop Detected Blocked\n",
            }
        )
        outcome = prof.collect_audit(connection=conn, category="STP", is_privileged=True)
        self.assertIn("no clipaging", conn.sent_commands)
        self.assertEqual(outcome.switch_audit["support_level"], "partial")
        self.assertEqual(outcome.overall_status, "CRIT")
        self.assertTrue(any("Loopback" in f["area"] for f in outcome.switch_audit["findings"]))

    def test_generic_profile_handles_display_syntax_fallback(self) -> None:
        prof = GenericSerialProfile()
        # Simular un switch HPE Comware que rechaza 'show' y responde a 'display'
        conn = _FakeNetmikoConn(
            {
                "show version": "Unrecognized command found at '^' position.",
                "show system-info": "Unrecognized command found at '^' position.",
                "display version": "HPE Comware Software, Version 7.1.070\n",
                "show vlan": "Unrecognized command",
                "show vlans": "Unrecognized command",
                "show vlan brief": "Unrecognized command",
                "display vlan brief": "VLAN 1, 10, 20\n",
                "show interfaces trunk": "Unrecognized command",
                "show interface switchport": "Unrecognized command",
                "display port trunk": "GE1/0/24 PVID 1 Pass 1,10,20\n",
            }
        )
        outcome = prof.collect_audit(connection=conn, category="VLANS_TRUNKS", is_privileged=True)
        self.assertEqual(outcome.switch_audit["support_level"], "fallback")
        self.assertEqual(outcome.switch_audit["command_meta"]["version"]["command_used"], "display version")
        self.assertEqual(outcome.switch_audit["command_meta"]["vlans"]["command_used"], "display vlan brief")
        self.assertEqual(outcome.switch_audit["command_meta"]["trunks"]["command_used"], "display port trunk")
        self.assertIn("HPE Comware", outcome.raw_commands["version"])

    def test_tplink_poe_and_generic_hpe_aruba_fallbacks(self) -> None:
        tp = TPLinkJetStreamProfile()
        tp_out = tp.parse_outputs(
            {
                "version": tp.get_mock_outputs("POE")["version"],
                "poe": "System Power Limit: 100.0 W\nSystem Power Consumption: 92.0 W\nRemain Power: 8.0 W\n",
            },
            context={"category": "POE"},
        )
        self.assertEqual(tp_out.overall_status, "WARN")
        self.assertAlmostEqual(tp_out.switch_audit["poe"]["usage_pct"], 92.0, places=1)

        gen = GenericSerialProfile()
        # Simular HPE ArubaOS-Switch respondiendo a 'show power-over-ethernet brief'
        conn = _FakeNetmikoConn(
            {
                "show version": "ArubaOS-Switch WC.16.10\n",
                "show power inline": "Invalid input: inline",
                "show power-over-ethernet brief": "Status and Counters - PoE Information\nTotal Power: 370W\n",
            }
        )
        aruba_out = gen.collect_audit(connection=conn, category="POE", is_privileged=True)
        self.assertEqual(
            aruba_out.switch_audit["command_meta"]["poe"]["command_used"],
            "show power-over-ethernet brief",
        )
        self.assertTrue(aruba_out.switch_audit["command_meta"]["poe"]["used_fallback"])


if __name__ == "__main__":
    unittest.main()
