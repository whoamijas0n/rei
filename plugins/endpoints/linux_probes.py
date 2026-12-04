"""
REI - Sondas de Telemetría Linux (POSIX sh) para Endpoints PC (plugins/endpoints/linux_probes.py)

Genera fragmentos POSIX sh de solo lectura para las categorías especializadas
(RENDIMIENTO, ESTABILIDAD, ALMACENAMIENTO, PERIFERICOS, DOMINIO y GENERAL) y
provee reportes simulados realistas para ejecución en modo REI_DRY_RUN=1.
"""

from __future__ import annotations

from typing import Any, Dict

from plugins.endpoints.base import EndpointCategory

# Funciones auxiliares POSIX sh inyectadas al inicio del script Linux para
# garantizar JSON 100% válido (escape seguro de cadenas, números y timeouts).
LINUX_SH_HELPERS: str = (
    "LC_ALL=C; export LC_ALL;"
    "je(){ printf '%s' \"$1\" | tr '\\r\\n\\t' '   ' | sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g'; };"
    "jn(){ case \"$1\" in ''|*[!0-9.-]*|'-'|'.') echo 0;; *) echo \"$1\";; esac; };"
    "rt(){ if command -v timeout >/dev/null 2>&1; then timeout \"$@\"; else shift; \"$@\"; fi; };"
    "elevated=$([ \"$(id -u 2>/dev/null || echo 1000)\" -eq 0 ] && echo true || echo false);"
)


def build_linux_probe_sh(category: EndpointCategory) -> str:
    """Devuelve el bloque POSIX sh que rellena `telemetry_sh` y el bloque `*_audit` correspondiente."""
    if category == EndpointCategory.RENDIMIENTO:
        return (
            "uptime_h=$(awk '{printf(\"%.1f\", $1/3600)}' /proc/uptime 2>/dev/null || echo 0);"
            "last_boot=$(uptime -s 2>/dev/null || echo 'N/A');"
            "cpu_cores=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1);"
            "read _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat 2>/dev/null;"
            "sleep 0.25;"
            "read _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat 2>/dev/null;"
            "cpu_pct=$(awk -v u1=\"${u1:-0}\" -v n1=\"${n1:-0}\" -v s1=\"${s1:-0}\" -v i1=\"${i1:-0}\" -v w1=\"${w1:-0}\" -v q1=\"${q1:-0}\" -v sq1=\"${sq1:-0}\" -v st1=\"${st1:-0}\" "
            "-v u2=\"${u2:-0}\" -v n2=\"${n2:-0}\" -v s2=\"${s2:-0}\" -v i2=\"${i2:-0}\" -v w2=\"${w2:-0}\" -v q2=\"${q2:-0}\" -v sq2=\"${sq2:-0}\" -v st2=\"${st2:-0}\" "
            "'BEGIN{t1=u1+n1+s1+i1+w1+q1+sq1+st1; t2=u2+n2+s2+i2+w2+q2+sq2+st2; dt=t2-t1; di=(i2+w2)-(i1+w1); if(dt>0) printf(\"%.1f\", ((dt-di)/dt)*100); else print 0}');"
            "load_1m=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0);"
            "load_5m=$(awk '{print $2}' /proc/loadavg 2>/dev/null || echo 0);"
            "load_15m=$(awk '{print $3}' /proc/loadavg 2>/dev/null || echo 0);"
            "ram_tot=$(free -m 2>/dev/null | awk '/^Mem:/ {printf(\"%.1f\", $2/1024)}' || echo 0);"
            "ram_used=$(free -m 2>/dev/null | awk '/^Mem:/ {printf(\"%.1f\", ($2-$7)/1024)}' || echo 0);"
            "ram_pct=$(free -m 2>/dev/null | awk '/^Mem:/ {if($2>0) printf(\"%.1f\", (($2-$7)/$2)*100); else print 0}' || echo 0);"
            "swap_tot=$(free -m 2>/dev/null | awk '/^Swap:/ {print $2}' || echo 0);"
            "swap_used=$(free -m 2>/dev/null | awk '/^Swap:/ {print $3}' || echo 0);"
            "swap_pct=$(free -m 2>/dev/null | awk '/^Swap:/ {if($2>0) printf(\"%.1f\", ($3/$2)*100); else print 0}' || echo 0);"
            "power_plan=$(powerprofilesctl get 2>/dev/null || cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo 'N/A');"
            "top_cpu=\"\";"
            "for row in $(ps -eo pid,comm,%cpu,rss --sort=-%cpu 2>/dev/null | awk 'NR>1 && NR<=6 {gsub(/ /,\"_\",$2); printf(\"%s|%s|%s|%.1f\\n\", $1, $2, $3, $4/1024)}'); do "
            "p_id=$(echo \"$row\" | cut -d'|' -f1); p_nm=$(je \"$(echo \"$row\" | cut -d'|' -f2)\"); p_c=$(jn \"$(echo \"$row\" | cut -d'|' -f3)\"); p_r=$(jn \"$(echo \"$row\" | cut -d'|' -f4)\");"
            "top_cpu=\"${top_cpu}{\\\"pid\\\":$(jn \"$p_id\"),\\\"name\\\":\\\"$p_nm\\\",\\\"cpu\\\":$p_c,\\\"ram_mb\\\":$p_r},\";"
            "done; top_cpu=$(echo \"$top_cpu\" | sed 's/,$//');"
            "top_ram=\"\";"
            "for row in $(ps -eo pid,comm,%cpu,rss --sort=-rss 2>/dev/null | awk 'NR>1 && NR<=6 {gsub(/ /,\"_\",$2); printf(\"%s|%s|%s|%.1f\\n\", $1, $2, $3, $4/1024)}'); do "
            "p_id=$(echo \"$row\" | cut -d'|' -f1); p_nm=$(je \"$(echo \"$row\" | cut -d'|' -f2)\"); p_c=$(jn \"$(echo \"$row\" | cut -d'|' -f3)\"); p_r=$(jn \"$(echo \"$row\" | cut -d'|' -f4)\");"
            "top_ram=\"${top_ram}{\\\"pid\\\":$(jn \"$p_id\"),\\\"name\\\":\\\"$p_nm\\\",\\\"cpu\\\":$p_c,\\\"ram_mb\\\":$p_r},\";"
            "done; top_ram=$(echo \"$top_ram\" | sed 's/,$//');"
            "zombies=$(ps -eo stat 2>/dev/null | grep -c '^Z' || echo 0);"
            "iowait_p=$(ps -eo stat 2>/dev/null | grep -c '^D' || echo 0);"
            "startup_items=\"\"; startup_cnt=0;"
            "if [ -d \"$HOME/.config/autostart\" ]; then "
            "for f in \"$HOME/.config/autostart\"/*.desktop; do [ -f \"$f\" ] || continue; bn=$(je \"$(basename \"$f\" .desktop)\"); startup_cnt=$((startup_cnt+1)); "
            "if [ $startup_cnt -le 8 ]; then startup_items=\"${startup_items}{\\\"name\\\":\\\"$bn\\\",\\\"command\\\":\\\"autostart\\\"},\"; fi; done; fi;"
            "for un in $(systemctl --user list-unit-files --state=enabled --no-legend 2>/dev/null | awk '{print $1}' | head -n 8); do "
            "[ -z \"$un\" ] && continue; startup_cnt=$((startup_cnt+1)); "
            "if [ $startup_cnt -le 12 ]; then startup_items=\"${startup_items}{\\\"name\\\":\\\"$(je \"$un\")\\\",\\\"command\\\":\\\"systemd-user\\\"},\"; fi; done;"
            "startup_items=$(echo \"$startup_items\" | sed 's/,$//');"
            "oom_cnt=0; lim_chk=\"\";"
            "if command -v journalctl >/dev/null 2>&1; then oom_cnt=$(rt 2 journalctl -b -k --no-pager 2>/dev/null | grep -icE 'out of memory|oom-killer' || echo 0); "
            "elif dmesg >/dev/null 2>&1; then oom_cnt=$(dmesg 2>/dev/null | grep -icE 'out of memory|oom-killer' || echo 0); "
            "else lim_chk='\"OOM logs (sin permisos)\"'; fi;"
            "boot_t=$(rt 3 systemd-analyze 2>/dev/null | head -n 1 | awk -F'=' '{print $NF}' | sed 's/^ *//' || echo 'N/A');"
            "slow_u=\"\";"
            "if command -v systemd-analyze >/dev/null 2>&1; then "
            "slow_u=$(rt 3 systemd-analyze blame --no-pager 2>/dev/null | head -n 5 | while IFS= read -r ln; do "
            "ln=$(echo \"$ln\" | sed 's/^ *//'); [ -z \"$ln\" ] && continue; printf '\"%s\",' \"$(je \"$ln\")\"; done | sed 's/,$//'); fi;"
            "perf_audit=\"{\\\"elevated\\\":$elevated,\\\"uptime_hours\\\":$(jn \"$uptime_h\"),\\\"last_boot\\\":\\\"$(je \"$last_boot\")\\\",\\\"cpu_percent\\\":$(jn \"$cpu_pct\"),\\\"cpu_cores\\\":$(jn \"$cpu_cores\"),\\\"load_1m\\\":$(jn \"$load_1m\"),\\\"load_5m\\\":$(jn \"$load_5m\"),\\\"load_15m\\\":$(jn \"$load_15m\"),\\\"ram_total_gb\\\":$(jn \"$ram_tot\"),\\\"ram_used_gb\\\":$(jn \"$ram_used\"),\\\"ram_percent\\\":$(jn \"$ram_pct\"),\\\"swap_total_mb\\\":$(jn \"$swap_tot\"),\\\"swap_used_mb\\\":$(jn \"$swap_used\"),\\\"swap_percent\\\":$(jn \"$swap_pct\"),\\\"power_plan\\\":\\\"$(je \"$power_plan\")\\\",\\\"top_cpu_procs\\\":[${top_cpu}],\\\"top_ram_procs\\\":[${top_ram}],\\\"startup_count\\\":$(jn \"$startup_cnt\"),\\\"startup_items\\\":[${startup_items}],\\\"zombie_procs\\\":$(jn \"$zombies\"),\\\"io_wait_procs\\\":$(jn \"$iowait_p\"),\\\"oom_kills_recent\\\":$(jn \"$oom_cnt\"),\\\"boot_time\\\":\\\"$(je \"$boot_t\")\\\",\\\"slow_boot_units\\\":[${slow_u}],\\\"limited_checks\\\":[${lim_chk}]}\";"
            "t=\"{\\\"cpu_percent\\\":$(jn \"$cpu_pct\"),\\\"ram_percent\\\":$(jn \"$ram_pct\"),\\\"uptime_hours\\\":$(jn \"$uptime_h\"),\\\"hardware\\\":$hw,\\\"performance_audit\\\":$perf_audit}\";"
        )

    if category == EndpointCategory.ESTABILIDAD:
        return (
            "failed_s=$( { systemctl --failed --no-legend 2>/dev/null; systemctl --user --failed --no-legend 2>/dev/null; } | awk '{if($1==\"●\"||$1==\"×\"||$1==\"*\") print $2; else print $1}' | head -n 10 | while IFS= read -r sv; do [ -z \"$sv\" ] && continue; printf '\"%s\",' \"$(je \"$sv\")\"; done | sed 's/,$//');"
            "lim_chk=\"\"; k_errs=\"\"; app_cr=\"\"; unexp=0;"
            "if command -v journalctl >/dev/null 2>&1; then "
            "j_raw=$(rt 3 journalctl -b -p err..emerg --no-pager -n 10 --output=short-iso 2>/dev/null);"
            "if [ -n \"$j_raw\" ]; then "
            "k_errs=$(printf '%s\\n' \"$j_raw\" | head -n 8 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; printf '\"%s\",' \"$(je \"$(echo \"$ln\" | cut -c 1-140)\")\"; done | sed 's/,$//');"
            "fi;"
            "unexp=$(rt 2 journalctl -b -k --no-pager 2>/dev/null | grep -icE 'kernel panic|hard LOCKUP|watchdog.*reset|dirty bit' || echo 0);"
            "app_cr=$(rt 3 journalctl -b --no-pager 2>/dev/null | grep -iE 'segfault|traps:|core dumped' | tail -n 5 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; "
            "dt=$(echo \"$ln\" | awk '{print $1\" \"$2\" \"$3}'); ap=$(echo \"$ln\" | awk '{print $5}' | cut -d'[' -f1 | tr -d ':'); "
            "printf '{\"app\":\"%s\",\"date\":\"%s\",\"detail\":\"%s\"},' \"$(je \"${ap:-app}\")\" \"$(je \"$dt\")\" \"$(je \"$(echo \"$ln\" | cut -c 1-120)\")\"; done | sed 's/,$//');"
            "elif dmesg >/dev/null 2>&1; then "
            "k_errs=$(dmesg -l err,crit,alert,emerg 2>/dev/null | tail -n 8 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; printf '\"%s\",' \"$(je \"$(echo \"$ln\" | cut -c 1-140)\")\"; done | sed 's/,$//');"
            "else lim_chk='\"Registros kernel (requiere permisos/grupo systemd-journal)\"'; fi;"
            "cdumps=\"\";"
            "if command -v coredumpctl >/dev/null 2>&1; then "
            "cdumps=$(rt 3 coredumpctl list --no-legend --no-pager 2>/dev/null | tail -n 5 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; "
            "dt=$(echo \"$ln\" | awk '{print $2\" \"$3}'); sig=$(echo \"$ln\" | awk '{print $7}'); exe=$(echo \"$ln\" | awk '{print $NF}'); "
            "printf '{\"app\":\"%s\",\"date\":\"%s\",\"signal\":\"%s\"},' \"$(je \"$(basename \"$exe\")\")\" \"$(je \"$dt\")\" \"$(je \"$sig\")\"; done | sed 's/,$//'); fi;"
            "ro_m=$(awk '$3 ~ /^(ext[234]|xfs|btrfs|f2fs|vfat|ntfs|ntfs3|zfs)$/ && $4 ~ /(^|,)ro(,|$)/ && $2 !~ /^\\/(snap|boot\\/efi|media)/ {print $2}' /proc/mounts 2>/dev/null | head -n 6 | while IFS= read -r mp; do [ -z \"$mp\" ] && continue; printf '\"%s\",' \"$(je \"$mp\")\"; done | sed 's/,$//');"
            "reb_req=$([ -f /var/run/reboot-required ] && echo true || echo false);"
            "stab_audit=\"{\\\"elevated\\\":$elevated,\\\"bsod_count\\\":0,\\\"unexpected_shutdowns\\\":$(jn \"$unexp\"),\\\"minidumps\\\":[],\\\"critical_system_events\\\":[],\\\"app_crashes\\\":[${app_cr}],\\\"coredumps\\\":[${cdumps}],\\\"driver_errors\\\":[],\\\"failed_services\\\":[${failed_s}],\\\"kernel_errors\\\":[${k_errs}],\\\"readonly_mounts\\\":[${ro_m}],\\\"reboot_pending\\\":$reb_req,\\\"limited_checks\\\":[${lim_chk}]}\";"
            "t=\"{\\\"reboot_pending\\\":$reb_req,\\\"hardware\\\":$hw,\\\"stability_audit\\\":$stab_audit}\";"
        )

    if category == EndpointCategory.ALMACENAMIENTO:
        return (
            "vols=$(df -TP -k -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x tracefs 2>/dev/null | awk 'NR>1 {gsub(/%/,\"\",$6); printf(\"%s|%s|%s|%.1f|%.1f|%.1f|%.1f|%.1f\\n\", $1, $7, $2, $3/1048576, $4/1048576, $5/1048576, $6, 100-$6)}' | while IFS='|' read -r drv mp fs sz us fr up fp; do "
            "[ -z \"$mp\" ] && continue; "
            "ro_f=$(awk -v m=\"$mp\" '$2==m && $4 ~ /(^|,)ro(,|$)/ {print \"true\"; exit}' /proc/mounts 2>/dev/null); ro_f=${ro_f:-false}; "
            "printf '{\"drive\":\"%s\",\"mount\":\"%s\",\"fs\":\"%s\",\"size_gb\":%s,\"used_gb\":%s,\"free_gb\":%s,\"use_pct\":%s,\"free_pct\":%s,\"readonly\":%s},' \"$(je \"$drv\")\" \"$(je \"$mp\")\" \"$(je \"$fs\")\" \"$(jn \"$sz\")\" \"$(jn \"$us\")\" \"$(jn \"$fr\")\" \"$(jn \"$up\")\" \"$(jn \"$fp\")\" \"$ro_f\"; done | sed 's/,$//');"
            "inodes=$(df -iP -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x tracefs 2>/dev/null | awk 'NR>1 && $2 ~ /^[0-9]+$/ && $2>0 {gsub(/%/,\"\",$5); printf(\"%s|%s|%s|%s\\n\", $6, $2, $3, $5)}' | while IFS='|' read -r mp tot us pct; do "
            "[ -z \"$mp\" ] && continue; printf '{\"mount\":\"%s\",\"total\":%s,\"used\":%s,\"iuse_pct\":%s},' \"$(je \"$mp\")\" \"$(jn \"$tot\")\" \"$(jn \"$us\")\" \"$(jn \"$pct\")\"; done | sed 's/,$//');"
            "heavy=\"\";"
            "if [ -d \"$HOME\" ]; then "
            "heavy=$(rt 5 du -x -m --max-depth=1 \"$HOME\" 2>/dev/null | awk -v h=\"$HOME\" '$2 != h && $1 >= 1 {print $0}' | sort -rn | head -n 7 | while IFS= read -r ln; do "
            "mb=$(echo \"$ln\" | awk '{print $1}'); pth=$(echo \"$ln\" | cut -f2-); [ -z \"$pth\" ] && continue; "
            "lbl=$(basename \"$pth\"); printf '{\"path\":\"%s\",\"label\":\"%s\",\"size_mb\":%s},' \"$(je \"$pth\")\" \"$(je \"$lbl\")\" \"$(jn \"$mb\")\"; done | sed 's/,$//');"
            "fi;"
            "for sysd in /var/log /tmp /var/cache; do "
            "[ -r \"$sysd\" ] || continue; mb=$(rt 2 du -s -x -m \"$sysd\" 2>/dev/null | awk '{print $1}'); "
            "if [ -n \"$mb\" ] && [ \"$mb\" -ge 10 ] 2>/dev/null; then "
            "entry=\"{\\\"path\\\":\\\"$sysd\\\",\\\"label\\\":\\\"$sysd\\\",\\\"size_mb\\\":$(jn \"$mb\")}\";"
            "if [ -n \"$heavy\" ]; then heavy=\"$heavy,$entry\"; else heavy=\"$entry\"; fi; fi; done;"
            "del_open=\"\";"
            "if command -v lsof >/dev/null 2>&1; then "
            "del_open=$(rt 3 lsof +L1 2>/dev/null | awk 'NR>1 && $7 ~ /^[0-9]+$/ && $7 > 10485760 {printf(\"%s|%s|%.1f|%s\\n\", $2, $1, $7/1048576, $9)}' | head -n 5 | while IFS='|' read -r pid pr mb pth; do "
            "[ -z \"$pid\" ] && continue; printf '{\"pid\":%s,\"proc\":\"%s\",\"size_mb\":%s,\"path\":\"%s\"},' \"$(jn \"$pid\")\" \"$(je \"$pr\")\" \"$(jn \"$mb\")\" \"$(je \"$pth\")\"; done | sed 's/,$//'); fi;"
            "ro_m=$(awk '$3 ~ /^(ext[234]|xfs|btrfs|f2fs|vfat|ntfs|ntfs3|zfs)$/ && $4 ~ /(^|,)ro(,|$)/ && $2 !~ /^\\/(snap|boot\\/efi|media)/ {print $2}' /proc/mounts 2>/dev/null | head -n 6 | while IFS= read -r mp; do [ -z \"$mp\" ] && continue; printf '\"%s\",' \"$(je \"$mp\")\"; done | sed 's/,$//');"
            "d_errs=\"\";"
            "if command -v journalctl >/dev/null 2>&1; then "
            "d_errs=$(rt 2 journalctl -b -k --no-pager 2>/dev/null | grep -iE 'I/O error|blk_update_request|EXT4-fs error|XFS.*error|BTRFS error|nvme.*reset' | tail -n 5 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; printf '\"%s\",' \"$(je \"$(echo \"$ln\" | cut -c 1-140)\")\"; done | sed 's/,$//'); fi;"
            "stor_audit=\"{\\\"elevated\\\":$elevated,\\\"volumes\\\":[${vols}],\\\"inodes\\\":[${inodes}],\\\"heavy_folders\\\":[${heavy}],\\\"recycle_bin_mb\\\":0,\\\"deleted_open_files\\\":[${del_open}],\\\"bitlocker\\\":[],\\\"disk_errors\\\":[${d_errs}],\\\"readonly_mounts\\\":[${ro_m}],\\\"limited_checks\\\":[]}\";"
            "t=\"{\\\"hardware\\\":$hw,\\\"storage_audit\\\":$stor_audit}\";"
        )

    if category == EndpointCategory.PERIFERICOS:
        return (
            "sp_run=$( (systemctl is-active cups >/dev/null 2>&1 || pgrep -x cupsd >/dev/null 2>&1) && echo true || echo false );"
            "def_pr=$(rt 2 lpstat -d 2>/dev/null | awk -F': ' '{print $2}' | tr -d '\\r\\n');"
            "printers=\"\";"
            "if command -v lpstat >/dev/null 2>&1; then "
            "printers=$(rt 3 lpstat -p 2>/dev/null | awk '/^printer / {print $2\"|\"$0}' | head -n 10 | while IFS='|' read -r pn raw; do "
            "[ -z \"$pn\" ] && continue; "
            "uri=$(rt 2 lpstat -v \"$pn\" 2>/dev/null | awk -F': ' '{print $2}' | head -n 1); "
            "st=\"Normal\"; case \"$raw\" in *disabled*|*stopped*) st=\"Error\";; *offline*) st=\"Offline\";; *printing*) st=\"Printing\";; esac; "
            "is_d=$([ \"$pn\" = \"$def_pr\" ] && echo true || echo false); "
            "j_cnt=$(rt 2 lpstat -o \"$pn\" 2>/dev/null | wc -l | tr -d ' '); "
            "printf '{\"name\":\"%s\",\"port\":\"%s\",\"status\":\"%s\",\"default\":%s,\"jobs\":%s},' \"$(je \"$pn\")\" \"$(je \"${uri:-CUPS}\")\" \"$st\" \"$is_d\" \"$(jn \"$j_cnt\")\"; done | sed 's/,$//');"
            "fi;"
            "p_jobs=\"\";"
            "if command -v lpstat >/dev/null 2>&1; then "
            "p_jobs=$(rt 2 lpstat -o 2>/dev/null | head -n 8 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; "
            "jid=$(echo \"$ln\" | awk '{print $1}'); pn=$(echo \"$jid\" | sed 's/-[0-9]*$//'); usr=$(echo \"$ln\" | awk '{print $2}'); "
            "printf '{\"printer\":\"%s\",\"id\":\"%s\",\"document\":\"%s\",\"status\":\"Pending\"},' \"$(je \"$pn\")\" \"$(je \"$jid\")\" \"$(je \"$usr\")\"; done | sed 's/,$//'); fi;"
            "usb_d=\"\";"
            "if command -v lsusb >/dev/null 2>&1; then "
            "usb_d=$(rt 3 lsusb 2>/dev/null | grep -vi 'root hub' | head -n 12 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; "
            "uid=$(echo \"$ln\" | awk '{print $6}'); unm=$(echo \"$ln\" | cut -d' ' -f7-); "
            "printf '{\"id\":\"%s\",\"name\":\"%s\"},' \"$(je \"$uid\")\" \"$(je \"${unm:-USB}\")\"; done | sed 's/,$//'); fi;"
            "usb_err=\"\";"
            "if command -v journalctl >/dev/null 2>&1; then "
            "usb_err=$(rt 2 journalctl -b -k --no-pager 2>/dev/null | grep -iE 'usb.*(error|over-current|cannot enable|descriptor read)' | tail -n 5 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; printf '\"%s\",' \"$(je \"$(echo \"$ln\" | cut -c 1-140)\")\"; done | sed 's/,$//'); fi;"
            "aud_d=\"\";"
            "if command -v pactl >/dev/null 2>&1; then "
            "aud_d=$(rt 2 pactl list short sinks 2>/dev/null | awk '{print $2}' | head -n 6 | while IFS= read -r s; do [ -z \"$s\" ] && continue; printf '\"%s\",' \"$(je \"$s\")\"; done | sed 's/,$//'); fi;"
            "if [ -z \"$aud_d\" ] && [ -r /proc/asound/cards ]; then "
            "aud_d=$(grep '^ *[0-9]' /proc/asound/cards 2>/dev/null | head -n 6 | while IFS= read -r ln; do [ -z \"$ln\" ] && continue; printf '\"%s\",' \"$(je \"$(echo \"$ln\" | sed 's/^ *//')\")\"; done | sed 's/,$//'); fi;"
            "cams=\"\";"
            "for v in /sys/class/video4linux/video*; do [ -r \"$v/name\" ] || continue; cn=$(cat \"$v/name\" 2>/dev/null); [ -z \"$cn\" ] && continue; "
            "cams=\"${cams}\\\"$(je \"$cn\")\\\",\"; done; cams=$(echo \"$cams\" | sed 's/,$//');"
            "disps=\"\";"
            "for stf in /sys/class/drm/card*-*/status; do [ -r \"$stf\" ] || continue; "
            "if [ \"$(cat \"$stf\" 2>/dev/null)\" = \"connected\" ]; then dn=$(basename \"$(dirname \"$stf\")\" | sed 's/^card[0-9]*-//'); disps=\"${disps}\\\"$(je \"$dn\")\\\",\"; fi; done; disps=$(echo \"$disps\" | sed 's/,$//');"
            "periph_audit=\"{\\\"elevated\\\":$elevated,\\\"spooler_service\\\":\\\"cups\\\",\\\"spooler_running\\\":$sp_run,\\\"printers\\\":[${printers}],\\\"print_jobs\\\":[${p_jobs}],\\\"usb_devices\\\":[${usb_d}],\\\"pnp_errors\\\":[],\\\"usb_kernel_errors\\\":[${usb_err}],\\\"audio_devices\\\":[${aud_d}],\\\"cameras\\\":[${cams}],\\\"displays\\\":[${disps}],\\\"limited_checks\\\":[]}\";"
            "t=\"{\\\"spooler_running\\\":$sp_run,\\\"hardware\\\":$hw,\\\"peripherals_audit\\\":$periph_audit}\";"
        )

    if category == EndpointCategory.DOMINIO:
        return (
            "usr=$(whoami 2>/dev/null || echo 'user');"
            "prof=\"${HOME:-/home/$usr}\";"
            "grps=$(id -Gn 2>/dev/null | tr ' ' '\\n' | head -n 10 | while IFS= read -r g; do [ -z \"$g\" ] && continue; printf '\"%s\",' \"$(je \"$g\")\"; done | sed 's/,$//');"
            "is_adm=$( ( [ \"$(id -u 2>/dev/null || echo 1000)\" -eq 0 ] || id -Gn 2>/dev/null | grep -qwE 'sudo|wheel|admin' ) && echo true || echo false );"
            "dom_name=\"\"; dom_j=false; dir_svc=\"ninguno\"; dir_ok=true;"
            "if command -v realm >/dev/null 2>&1; then dom_name=$(rt 2 realm list --name-only 2>/dev/null | head -n 1); fi;"
            "if [ -n \"$dom_name\" ]; then dom_j=true; "
            "if systemctl list-unit-files sssd.service >/dev/null 2>&1; then dir_svc=\"sssd\"; dir_ok=$(systemctl is-active sssd >/dev/null 2>&1 && echo true || echo false); "
            "elif systemctl list-unit-files winbind.service >/dev/null 2>&1; then dir_svc=\"winbind\"; dir_ok=$(systemctl is-active winbind >/dev/null 2>&1 && echo true || echo false); fi; fi;"
            "krb_ok=false; krb_pr=\"\";"
            "if command -v klist >/dev/null 2>&1; then "
            "if klist -s 2>/dev/null; then krb_ok=true; fi; "
            "krb_pr=$(klist 2>/dev/null | awk -F': ' '/Default principal/ {print $2; exit}'); fi;"
            "ntp_sync=false; tz=\"N/A\"; ntp_src=\"systemd-timesyncd\"; ntp_off=0;"
            "if command -v timedatectl >/dev/null 2>&1; then "
            "td=$(rt 2 timedatectl show 2>/dev/null); "
            "if echo \"$td\" | grep -q 'NTPSynchronized=yes'; then ntp_sync=true; fi; "
            "tz=$(echo \"$td\" | awk -F'=' '/^Timezone=/ {print $2; exit}'); fi;"
            "if command -v chronyc >/dev/null 2>&1; then "
            "ct=$(rt 2 chronyc tracking 2>/dev/null); "
            "if [ -n \"$ct\" ]; then ntp_src=$(echo \"$ct\" | awk -F': ' '/Reference ID/ {print $2; exit}'); "
            "ntp_off=$(echo \"$ct\" | awk '/System time/ {print $4; exit}'); fi; fi;"
            "m_drvs=$(awk '$3 ~ /^(cifs|smb3|nfs|nfs4|sshfs|fuse\\.sshfs)$/ {print $1\"|\"$2\"|\"$3}' /proc/mounts 2>/dev/null | head -n 8 | while IFS='|' read -r src mp fst; do "
            "[ -z \"$mp\" ] && continue; acc=$(rt 2 test -r \"$mp\" 2>/dev/null && echo true || echo false); "
            "printf '{\"name\":\"%s\",\"target\":\"%s\",\"accessible\":%s,\"fs\":\"%s\"},' \"$(je \"$mp\")\" \"$(je \"$src\")\" \"$acc\" \"$(je \"$fst\")\"; done | sed 's/,$//');"
            "raw_px=\"${https_proxy:-${HTTPS_PROXY:-${http_proxy:-${HTTP_PROXY:-}}}}\";"
            "clean_px=$(printf '%s' \"$raw_px\" | sed 's|://[^/@]*@|://***@|g');"
            "px_on=$([ -n \"$clean_px\" ] && echo true || echo false);"
            "vpns=\"\";"
            "if command -v nmcli >/dev/null 2>&1; then "
            "vpns=$(rt 2 nmcli -t -f NAME,TYPE,STATE connection show --active 2>/dev/null | grep -iE ':(vpn|wireguard|tun):' | head -n 6 | while IFS=':' read -r vn vt vs; do "
            "[ -z \"$vn\" ] && continue; printf '{\"name\":\"%s\",\"type\":\"%s\",\"status\":\"%s\"},' \"$(je \"$vn\")\" \"$(je \"$vt\")\" \"$(je \"$vs\")\"; done | sed 's/,$//'); fi;"
            "if [ -z \"$vpns\" ]; then "
            "for ni in /sys/class/net/tun* /sys/class/net/wg*; do [ -e \"$ni\" ] || continue; nn=$(basename \"$ni\"); "
            "vpns=\"${vpns}{\\\"name\\\":\\\"$(je \"$nn\")\\\",\\\"type\\\":\\\"interface\\\",\\\"status\\\":\\\"Connected\\\"},\"; done; vpns=$(echo \"$vpns\" | sed 's/,$//'); fi;"
            "dom_audit=\"{\\\"elevated\\\":$elevated,\\\"identity\\\":{\\\"username\\\":\\\"$(je \"$usr\")\\\",\\\"profile_path\\\":\\\"$(je \"$prof\")\\\",\\\"temp_profile\\\":false,\\\"groups\\\":[${grps}],\\\"is_admin\\\":$is_adm},\\\"directory\\\":{\\\"domain_joined\\\":$dom_j,\\\"domain_name\\\":\\\"$(je \"${dom_name:-Local}\")\\\",\\\"entra_joined\\\":false,\\\"workplace_joined\\\":false,\\\"sso_prt\\\":false,\\\"directory_service\\\":\\\"$dir_svc\\\",\\\"directory_service_ok\\\":$dir_ok,\\\"kerberos_valid\\\":$krb_ok,\\\"kerberos_principal\\\":\\\"$(je \"$krb_pr\")\\\"},\\\"time_sync\\\":{\\\"synchronized\\\":$ntp_sync,\\\"source\\\":\\\"$(je \"$ntp_src\")\\\",\\\"timezone\\\":\\\"$(je \"${tz:-N/A}\")\\\",\\\"offset_seconds\\\":$(jn \"$ntp_off\")},\\\"mapped_drives\\\":[${m_drvs}],\\\"proxy\\\":{\\\"enabled\\\":$px_on,\\\"server\\\":\\\"$(je \"$clean_px\")\\\",\\\"pac_url\\\":\\\"\\\"},\\\"vpn_connections\\\":[${vpns}],\\\"expiring_certs\\\":[],\\\"limited_checks\\\":[]}\";"
            "t=\"{\\\"domain_joined\\\":$dom_j,\\\"ntp_synchronized\\\":$ntp_sync,\\\"hardware\\\":$hw,\\\"domain_audit\\\":$dom_audit}\";"
        )

    # ANALISIS GENERAL (Triaje rápido consolidado)
    return (
        "cpu=$(top -bn1 2>/dev/null | grep 'Cpu(s)' | awk '{print $2 + $4}' | cut -d'.' -f1 | tr -d '\"\\\\\\r\\n');"
        "ram=$(free 2>/dev/null | grep Mem | awk '{printf(\"%.1f\", $3/$2 * 100.0)}' | tr -d '\"\\\\\\r\\n');"
        "uptime_h=$(awk '{printf(\"%.1f\", $1/3600)}' /proc/uptime 2>/dev/null || echo 0);"
        "root_use=$(df -P / 2>/dev/null | awk 'NR==2 {gsub(/%/,\"\",$5); print $5}' || echo 0);"
        "fail_cnt=$(systemctl --failed --no-legend 2>/dev/null | grep -c '[a-zA-Z0-9]' || echo 0);"
        "def_rt=$(ip -4 route show default 2>/dev/null | grep -v '10.0.0.' | head -n 1);"
        "if [ -z \"$def_rt\" ]; then def_rt=$(ip -4 route show default 2>/dev/null | head -n 1); fi;"
        "gw=$(echo \"$def_rt\" | awk '{for(i=1;i<=NF;i++) if($i==\"via\") print $(i+1); else if($i==\"default\" && $(i+1)!=\"dev\") print $3}' | head -n 1 | tr -d '\"\\\\\\r\\n');"
        "iface=$(echo \"$def_rt\" | awk '{for(i=1;i<=NF;i++) if($i==\"dev\") print $(i+1)}' | head -n 1 | tr -d '\"\\\\\\r\\n');"
        "ip=$(ip -4 addr show dev \"$iface\" 2>/dev/null | grep inet | awk '{print $2}' | head -n 1 | tr -d '\"\\\\\\r\\n');"
        "if [ -z \"$ip\" ]; then ip=$(ip -4 addr show up 2>/dev/null | grep -v '127.0.0.1' | grep inet | awk '{print $2}' | head -n 1 | tr -d '\"\\\\\\r\\n'); fi;"
        "mac=$(cat /sys/class/net/$iface/address 2>/dev/null | tr -d '\"\\\\\\r\\n');"
        "ping_gw=$( [ -n \"$gw\" ] && ping -c 2 -W 1 \"$gw\" >/dev/null 2>&1 && echo true || echo false );"
        "osi=\"{\\\"l3_network\\\":{\\\"ip\\\":\\\"$(je \"$ip\")\\\",\\\"gateway\\\":\\\"$(je \"$gw\")\\\",\\\"ping_gateway\\\":$ping_gw},\\\"l2_datalink\\\":{\\\"interface\\\":\\\"$(je \"$iface\")\\\",\\\"mac\\\":\\\"$(je \"$mac\")\\\"}}\";"
        "t=\"{\\\"cpu_percent\\\":$(jn \"$cpu\"),\\\"ram_percent\\\":$(jn \"$ram\"),\\\"uptime_hours\\\":$(jn \"$uptime_h\"),\\\"root_disk_use_pct\\\":$(jn \"$root_use\"),\\\"failed_services_count\\\":$(jn \"$fail_cnt\"),\\\"ip\\\":\\\"$(je \"$ip\")\\\",\\\"gateway\\\":\\\"$(je \"$gw\")\\\",\\\"mac\\\":\\\"$(je \"$mac\")\\\",\\\"ping_gateway\\\":$ping_gw,\\\"hardware\\\":$hw,\\\"osi_network\\\":$osi}\";"
    )


def build_linux_dry_run_payload(category: EndpointCategory) -> Dict[str, Any]:
    """Construye un reporte simulado realista para Linux según la categoría elegida."""
    hw = {
        "manufacturer": "Lenovo",
        "model": "ThinkPad T14 Gen 2",
        "serial": "PF2X9Y1Z",
        "os_name": "Ubuntu 24.04 LTS",
        "kernel": "6.8.0-45-generic",
        "cpu_model": "AMD Ryzen 5 PRO 5650U",
        "ram_total_gb": 15.4,
        "ram_free_gb": 8.7,
    }
    base: Dict[str, Any] = {
        "os_type": "LINUX",
        "category": category.value,
        "hostname": "linux-client",
        "hardware": hw,
        "telemetry": {
            "cpu_percent": 14.2,
            "ram_percent": 41.5,
            "uptime_hours": 26.4,
            "root_disk_use_pct": 48.0,
            "failed_services_count": 0,
            "ip": "192.168.1.88/24",
            "gateway": "192.168.1.1",
            "mac": "34:cf:f6:12:34:56",
            "ping_gateway": True,
            "ping_internet": True,
            "antivirus_enabled": "ClamAV",
            "threat_level": "BAJO",
            "hardware": hw,
        },
    }

    if category == EndpointCategory.RENDIMIENTO:
        perf = {
            "elevated": False,
            "uptime_hours": 26.4,
            "last_boot": "2026-11-29 00:30:00",
            "cpu_percent": 24.6,
            "cpu_cores": 12,
            "load_1m": 1.12,
            "load_5m": 0.94,
            "load_15m": 0.78,
            "ram_total_gb": 15.4,
            "ram_used_gb": 6.4,
            "ram_percent": 41.5,
            "swap_total_mb": 4096,
            "swap_used_mb": 128,
            "swap_percent": 3.1,
            "power_plan": "balanced",
            "top_cpu_procs": [
                {"pid": 2410, "name": "firefox", "cpu": 14.5, "ram_mb": 980.2},
                {"pid": 1842, "name": "code", "cpu": 6.2, "ram_mb": 640.0},
            ],
            "top_ram_procs": [
                {"pid": 2410, "name": "firefox", "cpu": 14.5, "ram_mb": 980.2},
                {"pid": 1842, "name": "code", "cpu": 6.2, "ram_mb": 640.0},
            ],
            "startup_count": 4,
            "startup_items": [
                {"name": "nm-applet", "command": "autostart"},
                {"name": "pipewire.service", "command": "systemd-user"},
            ],
            "zombie_procs": 0,
            "io_wait_procs": 0,
            "oom_kills_recent": 0,
            "boot_time": "14.230s",
            "slow_boot_units": ["3.412s NetworkManager-wait-online.service", "1.120s snapd.service"],
            "limited_checks": [],
        }
        base["performance_audit"] = perf
        base["telemetry"]["performance_audit"] = perf
    elif category == EndpointCategory.ESTABILIDAD:
        stab = {
            "elevated": False,
            "bsod_count": 0,
            "unexpected_shutdowns": 0,
            "minidumps": [],
            "critical_system_events": [],
            "app_crashes": [],
            "coredumps": [],
            "driver_errors": [],
            "failed_services": [],
            "kernel_errors": [],
            "readonly_mounts": [],
            "reboot_pending": False,
            "limited_checks": [],
        }
        base["stability_audit"] = stab
        base["telemetry"]["stability_audit"] = stab
    elif category == EndpointCategory.ALMACENAMIENTO:
        stor = {
            "elevated": False,
            "volumes": [
                {"drive": "/dev/nvme0n1p2", "mount": "/", "fs": "ext4", "size_gb": 470.0, "used_gb": 165.0, "free_gb": 281.0, "use_pct": 37.0, "free_pct": 63.0, "readonly": False},
            ],
            "inodes": [
                {"mount": "/", "total": 30801920, "used": 612400, "iuse_pct": 2.0},
            ],
            "heavy_folders": [
                {"path": "/home/usuario/Descargas", "label": "Descargas", "size_mb": 4120},
                {"path": "/home/usuario/.cache", "label": ".cache", "size_mb": 1850},
                {"path": "/var/log", "label": "/var/log", "size_mb": 340},
            ],
            "recycle_bin_mb": 0,
            "deleted_open_files": [],
            "bitlocker": [],
            "disk_errors": [],
            "readonly_mounts": [],
            "limited_checks": [],
        }
        base["storage_audit"] = stor
        base["telemetry"]["storage_audit"] = stor
    elif category == EndpointCategory.PERIFERICOS:
        periph = {
            "elevated": False,
            "spooler_service": "cups",
            "spooler_running": True,
            "printers": [
                {"name": "HP_LaserJet_Oficina", "port": "ipp://192.168.1.50/ipp/print", "status": "Normal", "default": True, "jobs": 0},
            ],
            "print_jobs": [],
            "usb_devices": [
                {"id": "046d:c52b", "name": "Logitech Unifying Receiver"},
                {"id": "1d6b:0104", "name": "REI USB Composite Gadget"},
            ],
            "pnp_errors": [],
            "usb_kernel_errors": [],
            "audio_devices": ["alsa_output.pci-0000_04_00.6.analog-stereo"],
            "cameras": ["Integrated Camera"],
            "displays": ["eDP-1"],
            "limited_checks": [],
        }
        base["peripherals_audit"] = periph
        base["telemetry"]["peripherals_audit"] = periph
    elif category == EndpointCategory.DOMINIO:
        dom = {
            "elevated": False,
            "identity": {
                "username": "tecnico",
                "profile_path": "/home/tecnico",
                "temp_profile": False,
                "groups": ["tecnico", "sudo", "netdev"],
                "is_admin": True,
            },
            "directory": {
                "domain_joined": False,
                "domain_name": "Local",
                "entra_joined": False,
                "workplace_joined": False,
                "sso_prt": False,
                "directory_service": "ninguno",
                "directory_service_ok": True,
                "kerberos_valid": False,
                "kerberos_principal": "",
            },
            "time_sync": {
                "synchronized": True,
                "source": "systemd-timesyncd",
                "timezone": "America/Mexico_City",
                "offset_seconds": 0.02,
            },
            "mapped_drives": [],
            "proxy": {"enabled": False, "server": "", "pac_url": ""},
            "vpn_connections": [],
            "expiring_certs": [],
            "limited_checks": [],
        }
        base["domain_audit"] = dom
        base["telemetry"]["domain_audit"] = dom
    elif category == EndpointCategory.HARDWARE:
        hw_audit = {
            "system": {
                "manufacturer": "Lenovo",
                "model": "ThinkPad T14 Gen 2",
                "serial": "PF2X9Y1Z",
                "board_mfr": "Lenovo",
                "board_product": "20W0CTO1WW",
                "bios_version": "N34ET56W (1.56)",
                "bios_date": "2023-08-15",
                "os_name": "Ubuntu 24.04 LTS",
                "kernel": "6.8.0-45-generic",
            },
            "cpu": {"name": "AMD Ryzen 5 PRO 5650U", "cores": 6, "threads": 12, "max_mhz": 4200, "current_mhz": 1800, "load_pct": 12.4, "temp_c": 44.5},
            "memory": {"total_gb": 15.4, "free_gb": 8.7, "used_gb": 6.7, "usage_pct": 38.0},
            "storage": {
                "physical_drives": [{"name": "nvme0n1", "model": "SAMSUNG_MZVLB512HBJQ", "size": "476.9G", "rotational": False, "bus": "nvme"}],
                "volumes": [{"drive": "/dev/nvme0n1p2", "size": "470G", "used": "142G", "free": "304G", "use_pct": "32%", "mount": "/"}],
            },
            "graphics": [{"name": "AMD Radeon Vega Graphics"}],
            "battery": {"present": True, "charge_pct": 88, "status": "Discharging"},
        }
        base["hardware_audit"] = hw_audit
        base["telemetry"]["hardware_audit"] = hw_audit
    elif category == EndpointCategory.MALWARE:
        mal = {
            "defenses": {"antivirus_name": "ClamAV", "antivirus_active": True, "firewall_enabled": True, "security_module": "AppArmor"},
            "suspicious_processes": [],
            "persistence": [{"type": "Systemd User", "name": "app.service", "path": "app.service", "location": "~/.config/systemd"}],
            "network_c2": {"listening_ports": [{"port": 22}], "established_connections": [], "hosts_file_hijack": False},
            "recent_artifacts": [],
            "threat_score": 0,
            "threat_level": "BAJO",
        }
        base["malware_audit"] = mal
        base["telemetry"]["malware_audit"] = mal
    else:
        osi = {
            "l7_application": {"dns_servers": "192.168.1.1,1.1.1.1", "dns_ok": True, "http_status": 204, "captive_portal": False},
            "l6_l5_session": {"active_tcp_conns": 18},
            "l3_network": {"ip": "192.168.1.88/24", "gateway": "192.168.1.1", "ping_gateway": True, "ping_internet": True, "gateway_rtt_ms": "1.2", "mtu": "1500", "traceroute_hops": "1:192.168.1.1;2:8.8.8.8"},
            "l2_datalink": {"interface": "wlan0", "mac": "34:cf:f6:12:34:56", "speed": "N/A", "gateway_arp": "00:11:22:33:44:55", "wifi_ssid": "Corp_Lab_WiFi", "wifi_signal": "78"},
            "l1_physical": {"carrier": "1", "operstate": "up"},
        }
        base["osi_network"] = osi
        base["telemetry"]["osi_network"] = osi

    return base

