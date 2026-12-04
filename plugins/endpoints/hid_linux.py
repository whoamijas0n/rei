"""
REI - Linux USB HID Diagnostic Plugin (plugins/endpoints/hid_linux.py)
Generates non-destructive Bash payloads and orchestrates Rubber Ducky injection
for Linux endpoints with automated JSON exfiltration to REI's local FastAPI server.
"""

import base64
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from core.ducky import DuckyInjector
from core.interfaces import DiagnosticMetric, Severity
from plugins.endpoints.base import (
    BaseEndpointHIDPlugin,
    EndpointCategory,
    normalize_endpoint_category,
    promote_severity,
    safe_float,
)
from plugins.endpoints.linux_probes import (
    LINUX_SH_HELPERS,
    build_linux_dry_run_payload,
    build_linux_probe_sh,
)

logger = logging.getLogger("REI.Plugins.Endpoints.Linux")


class LinuxPayloadGenerator:
    """
    Constructs compact, non-destructive Bash scripts and lightweight micro-stager commands
    for target Linux endpoints.
    """

    @classmethod
    def normalize_category(cls, category: str) -> str:
        """Normaliza los nombres de categoría de diagnóstico al token canónico."""
        return normalize_endpoint_category(category).value

    @classmethod
    def get_bash_script(cls, category: str, server_url: str = "http://10.0.0.1:8000") -> str:
        """
        Returns the raw Bash script that gathers telemetry and posts JSON via curl or wget.
        Escapes and cleans outputs to ensure 100% valid JSON payload.
        """
        cat_enum = normalize_endpoint_category(category)
        cat = cat_enum.value
        endpoint_uri = f"{server_url.rstrip('/')}/api/v1/endpoint/report"

        if cat == "RED":
            telemetry_sh = (
                "def_rt=$(ip -4 route show default 2>/dev/null | grep -v '10.0.0.' | head -n 1);"
                "if [ -z \"$def_rt\" ]; then def_rt=$(ip -4 route show default 2>/dev/null | head -n 1); fi;"
                "gw=$(echo \"$def_rt\" | awk '{for(i=1;i<=NF;i++) if($i==\"via\") print $(i+1); else if($i==\"default\" && $(i+1)!=\"dev\") print $3}' | head -n 1 | tr -d '\"\\\\\\r\\n');"
                "iface=$(echo \"$def_rt\" | awk '{for(i=1;i<=NF;i++) if($i==\"dev\") print $(i+1)}' | head -n 1 | tr -d '\"\\\\\\r\\n');"
                "ip=$(ip -4 addr show dev \"$iface\" 2>/dev/null | grep inet | awk '{print $2}' | head -n 1 | tr -d '\"\\\\\\r\\n');"
                "if [ -z \"$ip\" ]; then ip=$(ip -4 addr show up 2>/dev/null | grep -v '127.0.0.1' | grep inet | awk '{print $2}' | head -n 1 | tr -d '\"\\\\\\r\\n'); fi;"
                "mac=$(cat /sys/class/net/$iface/address 2>/dev/null | tr -d '\"\\\\\\r\\n');"
                "speed=$(cat /sys/class/net/$iface/speed 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'N/A');"
                "operstate=$(cat /sys/class/net/$iface/operstate 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'up');"
                "carrier=$(cat /sys/class/net/$iface/carrier 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo '1');"
                "mtu=$(cat /sys/class/net/$iface/mtu 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo '1500');"
                "dns=$(grep nameserver /etc/resolv.conf 2>/dev/null | awk '{print $2}' | tr '\\n' ',' | sed 's/,$//' | tr -d '\"\\\\\\r');"
                "dns_ok=$(rt 2 getent ahosts google.com >/dev/null 2>&1 && echo true || echo false);"
                "http_code=$(curl -s -o /dev/null -w \"%{http_code}\" --max-time 2 http://connectivitycheck.gstatic.com/generate_204 2>/dev/null | tr -cd '0-9' | sed 's/^0*//');"
                "http_code=${http_code:-0};"
                "captive=$( [ \"$http_code\" != \"204\" ] && [ \"$http_code\" != \"200\" ] && [ \"$http_code\" != \"0\" ] && echo true || echo false );"
                "tcp_conns=$(ss -t state established 2>/dev/null | wc -l | tr -d ' ' || echo 0);"
                "ping_gw=$( [ -n \"$gw\" ] && ping -c 2 -W 1 \"$gw\" >/dev/null 2>&1 && echo true || echo false );"
                "ping_ext=$(ping -c 2 -W 1 8.8.8.8 >/dev/null 2>&1 && echo true || echo false );"
                "gw_rtt=$( [ -n \"$gw\" ] && ping -c 2 -W 1 \"$gw\" 2>/dev/null | awk -F'/' '/rtt/ {print $5}' | tr -d '\"\\\\\\r\\n' || echo '0' );"
                "hops=$(rt 4 traceroute -n -q 1 -w 1 -m 4 8.8.8.8 2>/dev/null | awk 'NR>1 {print $1\":\"$2}' | tr '\\n' ';' | sed 's/;$//' | tr -d '\"\\\\\\r');"
                "arp_gw=$( [ -n \"$gw\" ] && ip neigh show \"$gw\" 2>/dev/null | awk '{print $5}' | head -n 1 | tr -d '\"\\\\\\r\\n' || echo '' );"
                "wifi_ssid=$(iwgetid -r 2>/dev/null || nmcli -t -f active,ssid dev wifi 2>/dev/null | grep -E '^(sí|yes):' | cut -d: -f2 | head -n 1 | tr -d '\"\\\\\\r\\n');"
                "wifi_sig=$(nmcli -t -f in-use,signal dev wifi 2>/dev/null | grep '^\\*' | cut -d: -f2 | head -n 1 | tr -d '\"\\\\\\r\\n' || echo '');"
                "osi=\"{\\\"l7_application\\\":{\\\"dns_servers\\\":\\\"$dns\\\",\\\"dns_ok\\\":$dns_ok,\\\"http_status\\\":$http_code,\\\"captive_portal\\\":$captive},\\\"l6_l5_session\\\":{\\\"active_tcp_conns\\\":${tcp_conns:-0}},\\\"l3_network\\\":{\\\"ip\\\":\\\"$ip\\\",\\\"gateway\\\":\\\"$gw\\\",\\\"ping_gateway\\\":$ping_gw,\\\"ping_internet\\\":$ping_ext,\\\"gateway_rtt_ms\\\":\\\"${gw_rtt:-0}\\\",\\\"mtu\\\":\\\"$mtu\\\",\\\"traceroute_hops\\\":\\\"$hops\\\"},\\\"l2_datalink\\\":{\\\"interface\\\":\\\"$iface\\\",\\\"mac\\\":\\\"$mac\\\",\\\"speed\\\":\\\"$speed\\\",\\\"gateway_arp\\\":\\\"$arp_gw\\\",\\\"wifi_ssid\\\":\\\"$wifi_ssid\\\",\\\"wifi_signal\\\":\\\"$wifi_sig\\\"},\\\"l1_physical\\\":{\\\"carrier\\\":\\\"$carrier\\\",\\\"operstate\\\":\\\"$operstate\\\"}}\";"
                "t=\"{\\\"ip\\\":\\\"$ip\\\",\\\"gateway\\\":\\\"$gw\\\",\\\"mac\\\":\\\"$mac\\\",\\\"dns\\\":\\\"$dns\\\",\\\"ping_gateway\\\":$ping_gw,\\\"ping_internet\\\":$ping_ext,\\\"hardware\\\":$hw,\\\"osi_network\\\":$osi}\";"
            )
        elif cat == "HARDWARE":
            telemetry_sh = (
                "cpu_cores=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1);"
                "cpu_cur_mhz=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null | awk '{printf(\"%.0f\", $1/1000)}' || lscpu 2>/dev/null | grep 'CPU MHz' | awk '{print $NF}' | cut -d'.' -f1 || echo 0);"
                "cpu_max_mhz=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq 2>/dev/null | awk '{printf(\"%.0f\", $1/1000)}' || lscpu 2>/dev/null | grep 'CPU max MHz' | awk '{print $NF}' | cut -d'.' -f1 || echo 0);"
                "cpu_load=$(top -bn1 2>/dev/null | grep 'Cpu(s)' | awk '{print $2 + $4}' | cut -d'.' -f1 | tr -d '\"\\\\\\r\\n');"
                "temp=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null | awk '{printf(\"%.1f\", $1/1000)}' | tr -d '\"\\\\\\r\\n' || echo 0);"
                "ram_tot=$(free -m 2>/dev/null | awk '/Mem:/ {printf(\"%.1f\", $2/1024)}' || echo 0);"
                "ram_free=$(free -m 2>/dev/null | awk '/Mem:/ {printf(\"%.1f\", $7/1024)}' || echo 0);"
                "ram_used=$(free -m 2>/dev/null | awk '/Mem:/ {printf(\"%.1f\", ($2-$7)/1024)}' || echo 0);"
                "ram_pct=$(free 2>/dev/null | grep Mem | awk '{printf(\"%.1f\", ($3/$2)*100.0)}' | tr -d '\"\\\\\\r\\n' || echo 0);"
                "board_mfr=$(cat /sys/class/dmi/id/board_vendor 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'N/A');"
                "board_prod=$(cat /sys/class/dmi/id/board_name 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'N/A');"
                "bios_ver=$(cat /sys/class/dmi/id/bios_version 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'N/A');"
                "bios_date=$(cat /sys/class/dmi/id/bios_date 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'N/A');"
                "bat_cap=$(cat /sys/class/power_supply/BAT0/capacity 2>/dev/null || cat /sys/class/power_supply/BAT1/capacity 2>/dev/null || echo '');"
                "bat_stat=$(cat /sys/class/power_supply/BAT0/status 2>/dev/null || cat /sys/class/power_supply/BAT1/status 2>/dev/null || echo '');"
                "p_disks=$(lsblk -d -n -o NAME,MODEL,SIZE,ROTA,TRAN 2>/dev/null | awk '{printf(\"{\\\"name\\\":\\\"%s\\\",\\\"model\\\":\\\"%s\\\",\\\"size\\\":\\\"%s\\\",\\\"rotational\\\":%s,\\\"bus\\\":\\\"%s\\\"},\", $1, $2, $3, ($4==\"1\"?\"true\":\"false\"), $5)}' | sed 's/,$//');"
                "vols=$(df -h -x tmpfs -x devtmpfs -x squashfs 2>/dev/null | awk 'NR>1 {printf(\"{\\\"drive\\\":\\\"%s\\\",\\\"size\\\":\\\"%s\\\",\\\"used\\\":\\\"%s\\\",\\\"free\\\":\\\"%s\\\",\\\"use_pct\\\":\\\"%s\\\",\\\"mount\\\":\\\"%s\\\"},\", $1, $2, $3, $4, $5, $6)}' | sed 's/,$//');"
                "gpu_desc=$(lspci 2>/dev/null | grep -E 'VGA|3D|Display' | cut -d: -f3 | xargs | tr -d '\"\\\\\\r\\n' || echo 'N/A');"
                "hw_audit=\"{\\\"system\\\":{\\\"manufacturer\\\":\\\"$mfr\\\",\\\"model\\\":\\\"$model\\\",\\\"serial\\\":\\\"$serial\\\",\\\"board_mfr\\\":\\\"$board_mfr\\\",\\\"board_product\\\":\\\"$board_prod\\\",\\\"bios_version\\\":\\\"$bios_ver\\\",\\\"bios_date\\\":\\\"$bios_date\\\",\\\"os_name\\\":\\\"$os_name\\\",\\\"kernel\\\":\\\"$kernel\\\"},\\\"cpu\\\":{\\\"name\\\":\\\"$cpu_m\\\",\\\"cores\\\":${cpu_cores:-1},\\\"threads\\\":${cpu_cores:-1},\\\"max_mhz\\\":${cpu_max_mhz:-0},\\\"current_mhz\\\":${cpu_cur_mhz:-0},\\\"load_pct\\\":${cpu_load:-0},\\\"temp_c\\\":${temp:-0}},\\\"memory\\\":{\\\"total_gb\\\":${ram_tot:-0},\\\"free_gb\\\":${ram_free:-0},\\\"used_gb\\\":${ram_used:-0},\\\"usage_pct\\\":${ram_pct:-0}},\\\"storage\\\":{\\\"physical_drives\\\":[${p_disks}],\\\"volumes\\\":[${vols}]},\\\"graphics\\\":[{\\\"name\\\":\\\"$gpu_desc\\\"}],\\\"battery\\\":$( [ -n \"$bat_cap\" ] && echo \"{\\\"present\\\":true,\\\"charge_pct\\\":$bat_cap,\\\"status\\\":\\\"$bat_stat\\\"}\" || echo 'null' )}\";"
                "t=\"{\\\"cpu_percent\\\":${cpu_load:-0},\\\"ram_percent\\\":${ram_pct:-0},\\\"cpu_temp_c\\\":${temp:-0},\\\"hardware\\\":$hw,\\\"hardware_audit\\\":$hw_audit}\";"
            )
        elif cat == "MALWARE":
            telemetry_sh = (
                "av_name=$(command -v clamdscan >/dev/null && echo 'ClamAV' || (command -v rkhunter >/dev/null && echo 'rkhunter' || echo 'Ninguno'));"
                "av_act=$( [ \"$av_name\" != \"Ninguno\" ] && echo true || echo false );"
                "fw_on=$( (command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'active') || iptables -L -n 2>/dev/null | grep -q 'Chain' && echo true || echo false );"
                "sec_mod=\"Ninguno\";"
                "if [ -d /sys/kernel/security/apparmor ]; then sec_mod=\"AppArmor\"; elif command -v getenforce >/dev/null 2>&1; then sec_mod=\"SELinux-$(getenforce 2>/dev/null)\"; fi;"
                "defenses=\"{\\\"antivirus_name\\\":\\\"$av_name\\\",\\\"antivirus_active\\\":$av_act,\\\"firewall_enabled\\\":$fw_on,\\\"security_module\\\":\\\"$sec_mod\\\"}\";"
                "susp_p=\"\"; susp_p_cnt=0;"
                "for exe in /proc/[0-9]*/exe; do "
                "[ -r \"$exe\" ] 2>/dev/null || continue;"
                "tgt=$(readlink \"$exe\" 2>/dev/null);"
                "[ -z \"$tgt\" ] && continue;"
                "pid=$(basename $(dirname \"$exe\"));"
                "pname=$(cat /proc/$pid/comm 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'proc');"
                "rsn=\"\";"
                "case \"$tgt\" in "
                "/tmp/*|/dev/shm/*|/var/tmp/*) rsn=\"Ejecucion desde directorio temporal\";;"
                "*\\(deleted\\)*) rsn=\"Binario eliminado en memoria (deleted)\";;"
                "esac;"
                "if [ -n \"$rsn\" ]; then "
                "susp_p=\"${susp_p}{\\\"pid\\\":$pid,\\\"name\\\":\\\"$pname\\\",\\\"path\\\":\\\"$tgt\\\",\\\"reason\\\":\\\"$rsn\\\"},\";"
                "susp_p_cnt=$((susp_p_cnt + 1));"
                "fi;"
                "done;"
                "susp_p=$(echo \"$susp_p\" | sed 's/,$//');"
                "persist=\"\";"
                "crons=$(crontab -l 2>/dev/null | grep -v '^#' | grep -E '[a-zA-Z0-9]' | head -n 5 | tr ' ' '_' | tr '\\n' ' ');"
                "for c in $crons; do "
                "c_clean=$(echo \"$c\" | tr '_' ' ' | tr -d '\"\\\\\\r\\n' | cut -c 1-50);"
                "persist=\"${persist}{\\\"type\\\":\\\"Crontab\\\",\\\"name\\\":\\\"cron\\\",\\\"path\\\":\\\"$c_clean\\\",\\\"location\\\":\\\"user_crontab\\\"},\";"
                "done;"
                "u_units=$(systemctl --user list-unit-files --state=enabled 2>/dev/null | grep -E '\\.(service|timer)' | awk '{print $1}' | head -n 5);"
                "for un in $u_units; do "
                "[ -z \"$un\" ] && continue;"
                "persist=\"${persist}{\\\"type\\\":\\\"Systemd User\\\",\\\"name\\\":\\\"$un\\\",\\\"path\\\":\\\"$un\\\",\\\"location\\\":\\\"~/.config/systemd\\\"},\";"
                "done;"
                "persist=$(echo \"$persist\" | sed 's/,$//');"
                "c2_p=\"4444|1337|6667|8888|9001|31337\";"
                "susp_conns=\"\"; c2_found=false;"
                "conns=$(ss -tunp state established 2>/dev/null | awk 'NR>1 {print $4\"#\"$5\"#\"$6}' | head -n 10);"
                "for c in $conns; do "
                "[ -z \"$c\" ] && continue;"
                "l_addr=$(echo \"$c\" | cut -d'#' -f1);"
                "r_addr=$(echo \"$c\" | cut -d'#' -f2);"
                "proc_f=$(echo \"$c\" | cut -d'#' -f3 | tr -d '\"\\\\\\r\\n');"
                "r_ip=$(echo \"$r_addr\" | cut -d: -f1);"
                "r_port=$(echo \"$r_addr\" | awk -F: '{print $NF}');"
                "l_port=$(echo \"$l_addr\" | awk -F: '{print $NF}');"
                "is_c2=false;"
                "if echo \"$r_port\" | grep -qE \"^($c2_p)$\"; then is_c2=true; c2_found=true; fi;"
                "susp_conns=\"${susp_conns}{\\\"remote_ip\\\":\\\"$r_ip\\\",\\\"remote_port\\\":${r_port:-0},\\\"local_port\\\":${l_port:-0},\\\"process\\\":\\\"$proc_f\\\",\\\"suspicious\\\":$is_c2},\";"
                "done;"
                "susp_conns=$(echo \"$susp_conns\" | sed 's/,$//');"
                "listen_p=$(ss -tulpn 2>/dev/null | grep LISTEN | awk '{print $5}' | awk -F: '{print $NF}' | sort -u | head -n 10 | awk '{printf(\"{\\\"port\\\":%s},\", $1)}' | sed 's/,$//');"
                "hosts_bad=false;"
                "if grep -qE '(?i)(google|microsoft|virustotal|kaspersky|symantec)' /etc/hosts 2>/dev/null; then hosts_bad=true; fi;"
                "temp_art=\"\"; temp_art_cnt=0;"
                "arts=$(find /tmp /dev/shm -maxdepth 2 -type f -executable -mtime -7 2>/dev/null | head -n 5);"
                "for a in $arts; do "
                "[ -z \"$a\" ] && continue;"
                "aname=$(basename \"$a\" | tr -d '\"\\\\\\r\\n');"
                "asize=$(ls -sk \"$a\" 2>/dev/null | awk '{print $1}');"
                "adate=$(date -r \"$a\" '+%Y-%m-%d' 2>/dev/null || echo 'reciente');"
                "temp_art=\"${temp_art}{\\\"name\\\":\\\"$aname\\\",\\\"path\\\":\\\"$a\\\",\\\"size_kb\\\":${asize:-0},\\\"date\\\":\\\"$adate\\\"},\";"
                "temp_art_cnt=$((temp_art_cnt + 1));"
                "done;"
                "temp_art=$(echo \"$temp_art\" | sed 's/,$//');"
                "t_score=0;"
                "if [ \"$av_act\" = \"false\" ]; then t_score=$((t_score + 25)); fi;"
                "if [ $susp_p_cnt -gt 0 ]; then t_score=$((t_score + 30 * susp_p_cnt)); fi;"
                "if [ \"$hosts_bad\" = \"true\" ]; then t_score=$((t_score + 25)); fi;"
                "if [ $temp_art_cnt -gt 0 ]; then t_score=$((t_score + 15)); fi;"
                "if [ \"$c2_found\" = \"true\" ]; then t_score=$((t_score + 35)); fi;"
                "t_lvl=\"BAJO\";"
                "if [ $t_score -ge 50 ]; then t_lvl=\"CRITICO\"; elif [ $t_score -ge 20 ]; then t_lvl=\"MEDIO\"; fi;"
                "malware_audit=\"{\\\"defenses\\\":$defenses,\\\"suspicious_processes\\\":[${susp_p}],\\\"persistence\\\":[${persist}],\\\"network_c2\\\":{\\\"established_connections\\\":[${susp_conns}],\\\"listening_ports\\\":[${listen_p}],\\\"hosts_file_hijack\\\":$hosts_bad},\\\"recent_artifacts\\\":[${temp_art}],\\\"threat_score\\\":$t_score,\\\"threat_level\\\":\\\"$t_lvl\\\"}\";"
                "top_p=$(ps -eo comm,%cpu --sort=-%cpu 2>/dev/null | head -n 6 | tail -n +2 | tr -d '\"\\\\\\r\\n' | tr '\\n' ',' | sed 's/,$//');"
                "t=\"{\\\"antivirus_enabled\\\":\\\"$av_name\\\",\\\"antivirus_active\\\":$av_act,\\\"threat_level\\\":\\\"$t_lvl\\\",\\\"top_cpu_procs\\\":\\\"$top_p\\\",\\\"malware_audit\\\":$malware_audit}\";"
            )
        else:
            # Categorías especializadas (RENDIMIENTO, ESTABILIDAD, ALMACENAMIENTO, PERIFERICOS, DOMINIO) y GENERAL
            telemetry_sh = build_linux_probe_sh(cat_enum)

        hw_sh = (
            "mfr=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || cat /proc/cpuinfo 2>/dev/null | grep -m1 'Hardware' | cut -d: -f2 | xargs || echo 'Linux');"
            "model=$(cat /sys/class/dmi/id/product_name 2>/dev/null || cat /proc/device-tree/model 2>/dev/null | tr -d '\\0' || echo 'Host');"
            "serial=$(cat /sys/class/dmi/id/product_serial 2>/dev/null || echo 'N/A');"
            "os_name=$(cat /etc/os-release 2>/dev/null | grep -m1 '^PRETTY_NAME=' | cut -d= -f2 | tr -d '\"\\\\\\r\\n' || echo 'Linux');"
            "kernel=$(uname -r 2>/dev/null | tr -d '\"\\\\\\r\\n');"
            "cpu_m=$(lscpu 2>/dev/null | grep 'Model name' | cut -d: -f2 | xargs || cat /proc/cpuinfo 2>/dev/null | grep -m1 'model name' | cut -d: -f2 | xargs || echo 'CPU');"
            "ram_t=$(free -m 2>/dev/null | awk '/Mem:/ {printf(\"%.1f\", $2/1024)}' || echo '0');"
            "ram_f=$(free -m 2>/dev/null | awk '/Mem:/ {printf(\"%.1f\", $7/1024)}' || echo '0');"
            "hw=\"{\\\"manufacturer\\\":\\\"$(je \"$mfr\")\\\",\\\"model\\\":\\\"$(je \"$model\")\\\",\\\"serial\\\":\\\"$(je \"$serial\")\\\",\\\"os_name\\\":\\\"$(je \"$os_name\")\\\",\\\"kernel\\\":\\\"$(je \"$kernel\")\\\",\\\"cpu_model\\\":\\\"$(je \"$cpu_m\")\\\",\\\"ram_total_gb\\\":$(jn \"$ram_t\"),\\\"ram_free_gb\\\":$(jn \"$ram_f\")}\";"
        )

        script = (
            f"{LINUX_SH_HELPERS}"
            f"hn=$(hostname 2>/dev/null | tr -d '\"\\\\\\r\\n' || echo 'linux-client');"
            f"{hw_sh}"
            f"osi=\"{{}}\";"
            f"hw_audit=\"{{}}\";"
            f"malware_audit=\"{{}}\";"
            f"perf_audit=\"{{}}\";"
            f"stab_audit=\"{{}}\";"
            f"stor_audit=\"{{}}\";"
            f"periph_audit=\"{{}}\";"
            f"dom_audit=\"{{}}\";"
            f"{telemetry_sh}"
            f"p=\"{{\\\"os_type\\\":\\\"linux\\\",\\\"category\\\":\\\"{cat}\\\",\\\"hostname\\\":\\\"$(je \"$hn\")\\\",\\\"hardware\\\":$hw,\\\"hardware_audit\\\":$hw_audit,\\\"malware_audit\\\":$malware_audit,\\\"osi_network\\\":$osi,\\\"performance_audit\\\":$perf_audit,\\\"stability_audit\\\":$stab_audit,\\\"storage_audit\\\":$stor_audit,\\\"peripherals_audit\\\":$periph_audit,\\\"domain_audit\\\":$dom_audit,\\\"telemetry\\\":$t}}\";"
            f"curl -s -m 10 -X POST -H 'Content-Type: application/json' -d \"$p\" {endpoint_uri} >/dev/null 2>&1 || wget -q --timeout=10 --header='Content-Type: application/json' --post-data=\"$p\" -O- {endpoint_uri} >/dev/null 2>&1"
        )
        return script

    @classmethod
    def get_bash_payload(cls, category: str, server_url: str = "http://10.0.0.1:8000") -> str:
        """
        Returns a compact micro-stager (<150 chars) that downloads and executes
        the full Bash telemetry script from REI's local web server in the background.
        """
        cat = cls.normalize_category(category)
        url = f"{server_url.rstrip('/')}/l/{cat}"
        return f"(curl -s -m 5 {url}||wget -qO- {url})|sh >/dev/null 2>&1 & disown"


class LinuxHIDPlugin(BaseEndpointHIDPlugin):
    """
    Plugin desacoplado que inyecta comandos de diagnóstico Linux vía USB HID
    y espera el reporte de telemetría estructurado sobre HTTP.
    """

    _os_key = "LINUX"
    _os_label = "Linux"
    _name_prefix = "LINUX"
    _network_hint = "Verifique cable y red RNDIS/ECM"

    @property
    def id(self) -> str:
        return "diag_linux_hid"

    def _build_stager_payload(self, category: EndpointCategory) -> str:
        return LinuxPayloadGenerator.get_bash_payload(
            category=category.value,
            server_url=self._server_url,
        )

    def _inject_stager(self, payload_cmd: str) -> None:
        # Emulate Ctrl + Alt + t to open terminal on Linux Desktop
        self._injector.press_combination("ctrl+alt", "t")
        if not self._injector.dry_run:
            time.sleep(1.2)
        # Write bash execution string and press ENTER (leading space avoids history)
        self._injector.write_text(f" {payload_cmd}\n", layout=self._layout)
        if not self._injector.dry_run:
            time.sleep(0.5)
        # Ensure process is disowned and close terminal cleanly
        self._injector.write_text("disown -a 2>/dev/null || true\nexit\n", layout=self._layout)

    def _build_dry_run_payload(self, category: EndpointCategory) -> Dict[str, Any]:
        return build_linux_dry_run_payload(category)

    def _extract_legacy_category_metrics(
        self,
        category: EndpointCategory,
        report: Any,
        hw_data: Dict[str, Any],
        osi_data: Dict[str, Any],
        hw_audit: Dict[str, Any],
        malware_audit: Dict[str, Any],
        telemetry: Dict[str, Any],
        metrics: List[DiagnosticMetric],
        details: List[str],
    ) -> Tuple[List[DiagnosticMetric], List[str], Severity]:
        t_data = telemetry
        overall_severity = Severity.OK

        # Dedicated Hardware category processing
        if category == EndpointCategory.HARDWARE and hw_audit:
            cpu_info = hw_audit.get("cpu", {})
            c_load = cpu_info.get("load_pct") or t_data.get("cpu_percent") or 0
            c_cores = cpu_info.get("cores")
            c_core_str = f" ({c_cores}C)" if c_cores else ""
            c_temp = cpu_info.get("temp_c") or t_data.get("cpu_temp_c")
            c_sev = Severity.CRITICAL if float(c_load) > 90 else (Severity.WARNING if float(c_load) > 75 else Severity.OK)
            if c_sev != Severity.OK and overall_severity != Severity.CRITICAL:
                overall_severity = c_sev
            metrics.append(DiagnosticMetric(name="CPU", value=f"{c_load}%{c_core_str}", status=c_sev))

            if c_temp and float(c_temp) > 0:
                t_sev = Severity.CRITICAL if float(c_temp) > 85 else (Severity.WARNING if float(c_temp) > 75 else Severity.OK)
                if t_sev != Severity.OK and overall_severity != Severity.CRITICAL:
                    overall_severity = t_sev
                metrics.append(DiagnosticMetric(name="Temp CPU", value=f"{c_temp}°C", status=t_sev))

            mem_info = hw_audit.get("memory", {})
            m_tot = mem_info.get("total_gb") or hw_data.get("ram_total_gb") or 0
            m_used = mem_info.get("used_gb") or 0
            m_pct = mem_info.get("usage_pct") or t_data.get("ram_percent") or 0
            m_sev = Severity.CRITICAL if float(m_pct) > 90 else (Severity.WARNING if float(m_pct) > 80 else Severity.OK)
            if m_sev != Severity.OK and overall_severity != Severity.CRITICAL:
                overall_severity = m_sev
            metrics.append(DiagnosticMetric(name="RAM", value=f"{m_used}/{m_tot} GB ({m_pct}%)", status=m_sev))

            storage_info = hw_audit.get("storage", {})
            p_drives = storage_info.get("physical_drives", [])
            vols = storage_info.get("volumes", [])
            for v in vols:
                drv = v.get("mount") or v.get("drive") or "Raiz"
                use_p_str = str(v.get("use_pct", "0%")).replace("%", "")
                try:
                    use_p = float(use_p_str)
                except ValueError:
                    use_p = 0
                f_str = v.get("free", "N/A")
                d_sev = Severity.CRITICAL if use_p > 95 else (Severity.WARNING if use_p > 90 else Severity.OK)
                if d_sev != Severity.OK and overall_severity != Severity.CRITICAL:
                    overall_severity = d_sev
                metrics.append(DiagnosticMetric(name=f"Disco {drv}", value=f"{f_str} lib ({use_p}%)", status=d_sev))

            bat_info = hw_audit.get("battery")
            if bat_info and isinstance(bat_info, dict) and bat_info.get("present"):
                ch_pct = bat_info.get("charge_pct", 0)
                metrics.append(DiagnosticMetric(name="Batería", value=f"{ch_pct}%", status=Severity.OK))

            details = [
                f"Host: {getattr(report, 'hostname', 'Linux')[:14]}",
                f"CPU: {c_load}%{c_core_str}"[:14],
                f"RAM: {m_used}/{m_tot}GB ({m_pct}%)"[:14],
                f"DSK: {len(vols)} vol {'TMP:'+str(c_temp)+'C' if c_temp else ''}"[:14],
            ]
        # Dedicated Malware category processing
        elif category == EndpointCategory.MALWARE and malware_audit:
            def_info = malware_audit.get("defenses", {})
            av_name = def_info.get("antivirus_name") or t_data.get("antivirus_enabled") or "Ninguno"
            av_act = def_info.get("antivirus_active") if "antivirus_active" in def_info else (av_name != "Ninguno")
            av_sev = Severity.OK if av_act else Severity.CRITICAL
            if av_sev == Severity.CRITICAL:
                overall_severity = Severity.CRITICAL
            metrics.append(DiagnosticMetric(name="Antivirus", value=f"{str(av_name)[:12]} ({'OK' if av_act else 'OFF'})", status=av_sev))

            th_lvl = malware_audit.get("threat_level", "BAJO")
            th_score = malware_audit.get("threat_score", 0)
            th_sev = Severity.CRITICAL if th_lvl == "CRITICO" else (Severity.WARNING if th_lvl == "MEDIO" else Severity.OK)
            if th_sev != Severity.OK and overall_severity != Severity.CRITICAL:
                overall_severity = th_sev
            metrics.append(DiagnosticMetric(name="Nivel Amenaza", value=f"{th_lvl} ({th_score}pts)", status=th_sev))

            susp_p = malware_audit.get("suspicious_processes", [])
            p_sev = Severity.CRITICAL if len(susp_p) > 0 else Severity.OK
            if p_sev != Severity.OK and overall_severity != Severity.CRITICAL:
                overall_severity = p_sev
            metrics.append(DiagnosticMetric(name="Proc Sospechosos", value=str(len(susp_p)), status=p_sev))

            persist = malware_audit.get("persistence", [])
            metrics.append(DiagnosticMetric(name="Persistencias", value=str(len(persist)), status=Severity.INFO if len(persist) < 5 else Severity.WARNING))

            net_c2 = malware_audit.get("network_c2", {})
            susp_conns = [c for c in net_c2.get("established_connections", []) if isinstance(c, dict) and c.get("suspicious")]
            c2_sev = Severity.CRITICAL if len(susp_conns) > 0 else Severity.OK
            if c2_sev != Severity.OK:
                overall_severity = Severity.CRITICAL
            metrics.append(DiagnosticMetric(name="Conexiones C2", value=str(len(susp_conns)), status=c2_sev))

            details = [
                f"Host: {getattr(report, 'hostname', 'Linux')[:14]}",
                f"AV: {'OK' if av_act else 'DESACTIVADO'}"[:14],
                f"P:{len(susp_p)} Pers:{len(persist)} C2:{len(susp_conns)}"[:14],
                f"Riesgo: {th_lvl}"[:14],
            ]
        else:
            # General / Network / Malware metrics
            cpu = t_data.get("cpu_percent")
            if cpu is not None:
                c_val = f"{cpu}%"
                c_sev = Severity.CRITICAL if float(cpu) > 90 else (Severity.WARNING if float(cpu) > 75 else Severity.OK)
                metrics.append(DiagnosticMetric(name="Uso CPU", value=c_val, status=c_sev))
                if len(details) < 4:
                    details.append(f"CPU:  {c_val}")

            ram = t_data.get("ram_percent")
            if ram is not None:
                r_val = f"{ram}%"
                r_sev = Severity.CRITICAL if float(ram) > 90 else Severity.OK
                metrics.append(DiagnosticMetric(name="Uso RAM", value=r_val, status=r_sev))

            # Network OSI Metrics
            l3 = osi_data.get("l3_network", {}) if isinstance(osi_data, dict) else {}
            l7 = osi_data.get("l7_application", {}) if isinstance(osi_data, dict) else {}
            l2 = osi_data.get("l2_datalink", {}) if isinstance(osi_data, dict) else {}

            ip_val = l3.get("ip") or t_data.get("ip")
            if ip_val:
                metrics.append(DiagnosticMetric(name="IP Host", value=str(ip_val)[:15], status=Severity.INFO))
                if len(details) < 4:
                    details.append(f"IP:   {str(ip_val)[:14]}")

            gw_val = l3.get("gateway") or t_data.get("gateway")
            gw_ping = l3.get("ping_gateway") if "ping_gateway" in l3 else t_data.get("ping_gateway")
            if gw_val:
                gw_status = Severity.OK if gw_ping else Severity.CRITICAL
                metrics.append(DiagnosticMetric(name="Gateway", value=f"{gw_val} ({'OK' if gw_ping else 'FAIL'})", status=gw_status))

            mac_val = l2.get("mac") or t_data.get("mac")
            if mac_val:
                metrics.append(DiagnosticMetric(name="MAC", value=str(mac_val), status=Severity.INFO))

            dns_ok = l7.get("dns_ok")
            if dns_ok is not None:
                dns_status = Severity.OK if dns_ok else Severity.CRITICAL
                overall_severity = promote_severity(overall_severity, dns_status)
                metrics.append(DiagnosticMetric(name="DNS Status", value="Resuelto" if dns_ok else "Fallo", status=dns_status))

            root_use = t_data.get("root_disk_use_pct")
            if root_use is not None:
                r_pct = safe_float(root_use)
                d_sev = Severity.CRITICAL if r_pct >= 95 else (Severity.WARNING if r_pct >= 85 else Severity.OK)
                overall_severity = promote_severity(overall_severity, d_sev)
                metrics.append(DiagnosticMetric(name="Disco /", value=f"{r_pct:.0f}% usado", status=d_sev))

            fail_cnt = t_data.get("failed_services_count")
            if fail_cnt is not None and int(safe_float(fail_cnt)) > 0:
                overall_severity = promote_severity(overall_severity, Severity.WARNING)
                metrics.append(DiagnosticMetric(name="Serv. Fallidos", value=str(int(safe_float(fail_cnt))), status=Severity.WARNING))

        return metrics, details[:4], overall_severity
