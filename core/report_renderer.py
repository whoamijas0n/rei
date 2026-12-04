"""
REI - Renderizador HTML del Portal de Resultados (core/report_renderer.py)
Genera informes técnicos optimizados para móvil y escritorio sin dependencias
externas (100% funcional en redes locales aisladas), con iconografía SVG
vectorial, tema claro/oscuro y hoja de estilos de impresión.
"""

from __future__ import annotations

import datetime
import html
import json
from typing import Any, Dict, List, Optional, Tuple


_MONTHS_ES: Tuple[str, ...] = (
    "ene",
    "feb",
    "mar",
    "abr",
    "may",
    "jun",
    "jul",
    "ago",
    "sep",
    "oct",
    "nov",
    "dic",
)

_SVG_PATHS: Dict[str, str] = {
    "brand": (
        '<rect x="3" y="3" width="18" height="18" rx="4"/>'
        '<path d="M7 12h2.2l1.8-4 2.2 8 1.6-4H17"/>'
    ),
    "check": (
        '<circle cx="12" cy="12" r="9"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "warn": (
        '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>'
        '<line x1="12" y1="9" x2="12" y2="13"/>'
        '<line x1="12" y1="17" x2="12.01" y2="17"/>'
    ),
    "crit": (
        '<circle cx="12" cy="12" r="9"/>'
        '<line x1="15" y1="9" x2="9" y2="15"/>'
        '<line x1="9" y1="9" x2="15" y2="15"/>'
    ),
    "info": (
        '<circle cx="12" cy="12" r="9"/>'
        '<line x1="12" y1="16" x2="12" y2="12"/>'
        '<line x1="12" y1="8" x2="12.01" y2="8"/>'
    ),
    "diagnosis": (
        '<path d="M3 12h4l2.5-6 4.5 12 2.5-6H21"/>'
    ),
    "layers": (
        '<polygon points="12 2 2 7 12 12 22 7 12 2"/>'
        '<polyline points="2 12 12 17 22 12"/>'
        '<polyline points="2 17 12 22 22 17"/>'
    ),
    "cpu": (
        '<rect x="6" y="6" width="12" height="12" rx="2"/>'
        '<rect x="9.5" y="9.5" width="5" height="5" rx="0.5"/>'
        '<path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>'
    ),
    "memory": (
        '<rect x="3" y="7" width="18" height="10" rx="1.5"/>'
        '<path d="M7 11v2M11 11v2M15 11v2M7 17v2M12 17v2M17 17v2"/>'
    ),
    "drive": (
        '<rect x="3" y="5" width="18" height="14" rx="2"/>'
        '<line x1="3" y1="13" x2="21" y2="13"/>'
        '<circle cx="17" cy="16" r="0.8" fill="currentColor" stroke="none"/>'
        '<line x1="7" y1="16" x2="11" y2="16"/>'
    ),
    "monitor": (
        '<rect x="2" y="3" width="20" height="14" rx="2"/>'
        '<line x1="8" y1="21" x2="16" y2="21"/>'
        '<line x1="12" y1="17" x2="12" y2="21"/>'
    ),
    "battery": (
        '<rect x="2" y="7" width="17" height="10" rx="2"/>'
        '<line x1="22" y1="10.5" x2="22" y2="13.5"/>'
        '<line x1="6" y1="10" x2="6" y2="14"/>'
        '<line x1="10" y1="10" x2="10" y2="14"/>'
    ),
    "thermometer": (
        '<path d="M14 14.76V5a2 2 0 0 0-4 0v9.76a4 4 0 1 0 4 0z"/>'
    ),
    "shield": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "shield-alert": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<line x1="12" y1="8.5" x2="12" y2="12.5"/>'
        '<line x1="12" y1="16" x2="12.01" y2="16"/>'
    ),
    "wifi": (
        '<path d="M5 12.55a11 11 0 0 1 14.08 0"/>'
        '<path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>'
        '<circle cx="12" cy="19.5" r="0.9" fill="currentColor" stroke="none"/>'
    ),
    "globe": (
        '<circle cx="12" cy="12" r="9"/>'
        '<line x1="3" y1="12" x2="21" y2="12"/>'
        '<path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'
    ),
    "terminal": (
        '<polyline points="4 17 10 11 4 5"/>'
        '<line x1="12" y1="19" x2="20" y2="19"/>'
    ),
    "clock": (
        '<circle cx="12" cy="12" r="9"/>'
        '<polyline points="12 7 12 12 15.5 14"/>'
    ),
    "file-code": (
        '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>'
        '<polyline points="14 2 14 8 20 8"/>'
        '<polyline points="10 13 8 15 10 17"/>'
        '<polyline points="14 13 16 15 14 17"/>'
    ),
    "printer": (
        '<polyline points="6 9 6 2 18 2 18 9"/>'
        '<path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/>'
        '<rect x="6" y="14" width="12" height="8"/>'
    ),
    "copy": (
        '<rect x="9" y="9" width="12" height="12" rx="2"/>'
        '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'
    ),
    "sun": (
        '<circle cx="12" cy="12" r="4"/>'
        '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'
    ),
    "moon": (
        '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
    ),
    "chevron": (
        '<polyline points="6 9 12 15 18 9"/>'
    ),
    "inbox": (
        '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/>'
        '<path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>'
    ),
    "search-x": (
        '<circle cx="11" cy="11" r="7"/>'
        '<line x1="21" y1="21" x2="16.65" y2="16.65"/>'
        '<line x1="8.5" y1="8.5" x2="13.5" y2="13.5"/>'
        '<line x1="13.5" y1="8.5" x2="8.5" y2="13.5"/>'
    ),
    "arrow-left": (
        '<line x1="19" y1="12" x2="5" y2="12"/>'
        '<polyline points="12 19 5 12 12 5"/>'
    ),
    "gauge": (
        '<path d="M12 14l4-4"/>'
        '<path d="M3.34 19a10 10 0 1 1 17.32 0"/>'
    ),
    "usb": (
        '<circle cx="10" cy="7" r="1"/>'
        '<circle cx="4" cy="20" r="1"/>'
        '<path d="M4.7 19.3 19 5"/>'
        '<path d="m21 3-3 1 2 2Z"/>'
        '<path d="M9.26 7.68 5 12l2 5"/>'
        '<path d="m10 14 5 2 3.5-3.5"/>'
        '<path d="m18 12 1-1 1 1-1 1Z"/>'
    ),
    "users": (
        '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/>'
        '<circle cx="9" cy="7" r="4"/>'
        '<path d="M22 21v-2a4 4 0 0 0-3-3.87"/>'
        '<path d="M16 3.13a4 4 0 0 1 0 7.75"/>'
    ),
}


def svg_icon(name: str, size: int = 16, extra_class: str = "") -> str:
    """Devuelve un icono SVG vectorial inline sin dependencias externas."""
    paths = _SVG_PATHS.get(name, _SVG_PATHS["info"])
    cls = f' class="icon {extra_class}"' if extra_class else ' class="icon"'
    return (
        f'<svg{cls} width="{size}" height="{size}" viewBox="0 0 24 24" '
        f'fill="none" stroke="currentColor" stroke-width="1.75" '
        f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        f"{paths}</svg>"
    )


def _esc(value: Any) -> str:
    """Escapa texto de forma segura para HTML."""
    return html.escape(str(value))


def _safe_float(value: Any) -> Optional[float]:
    """Convierte un valor numérico (o cadena con %) a float si es posible."""
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, str):
            cleaned = value.strip().rstrip("%").replace(",", ".")
            return float(cleaned)
        return float(value)
    except (ValueError, TypeError):
        return None


def _clamp_pct(value: Optional[float]) -> float:
    """Acota un porcentaje al rango [0.0, 100.0]."""
    if value is None:
        return 0.0
    return max(0.0, min(100.0, value))


def _format_timestamp(ts: float) -> str:
    """Formatea un timestamp Unix a fecha legible en español."""
    dt = datetime.datetime.fromtimestamp(ts)
    month = _MONTHS_ES[dt.month - 1]
    return f"{dt.day:02d} {month} {dt.year}, {dt.strftime('%H:%M:%S')}"


def _status_meta(raw_status: Any) -> Tuple[str, str, str]:
    """Mapea el estado crudo del informe a (tono_css, etiqueta_es, icono)."""
    token = str(raw_status or "OK").strip().upper()
    if token in ("OK", "PASS", "HEALTHY", "BAJO"):
        return ("ok", "Operativo", "check")
    if token in ("WARN", "WARNING", "MEDIO", "ALERTA"):
        return ("warn", "Atención requerida", "warn")
    if token in ("CRIT", "CRITICAL", "CRITICO", "CRÍTICO", "FAIL", "ERROR", "ALTO"):
        return ("crit", "Estado crítico", "crit")
    return ("info", str(raw_status or "Informativo"), "info")


def _format_category(raw_category: str) -> str:
    """Convierte la categoría en etiqueta legible con capitalización natural."""
    mapping = {
        "GENERAL": "Análisis general",
        "ANALISIS GENERAL": "Análisis general",
        "COMPLETO": "Análisis general",
        "ANALISIS COMPLETO": "Análisis general",
        "RED": "Diagnóstico de red",
        "RED / CONEXION": "Diagnóstico de red",
        "RENDIMIENTO": "Rendimiento y recursos",
        "ESTABILIDAD": "Estabilidad y fallos",
        "ESTAB. / FALLOS": "Estabilidad y fallos",
        "HARDWARE": "Auditoría de hardware",
        "ANALISIS HARDWARE": "Auditoría de hardware",
        "ALMACENAMIENTO": "Almacenamiento y disco",
        "PERIFERICOS": "Periféricos e impresión",
        "DOMINIO": "Dominio y sesión",
        "DOMINIO Y SESION": "Dominio y sesión",
        "MALWARE": "Seguridad y amenazas",
        "ANALISIS MALWARE": "Seguridad y amenazas",
        "PROBLEMAS GENERALES": "Problemas generales",
        "MAC_TABLE": "Tabla de direcciones MAC",
        "POE": "PoE y energía",
        "STP": "Spanning Tree / bucles",
    }
    key = str(raw_category or "GENERAL").strip().upper()
    return mapping.get(key, key.capitalize())


def _format_os(raw_os: str) -> str:
    """Normaliza la etiqueta del sistema operativo o plataforma de switch."""
    key = str(raw_os or "Desconocido").strip().upper()
    mapping = {
        "WINDOWS": "Windows",
        "LINUX": "Linux",
        "SWITCH_CISCO_IOS": "Cisco IOS / XE",
        "SWITCH_TPLINK_JETSTREAM": "TP-Link JetStream",
        "SWITCH_GENERIC": "Switch Serial",
    }
    return mapping.get(key, str(raw_os or "Desconocido"))


def _pill(text: str, tone: str = "neutral", icon: Optional[str] = None) -> str:
    """Genera una insignia de estado compacta con icono opcional."""
    ico = svg_icon(icon, 13) if icon else ""
    return f'<span class="pill pill-{tone}">{ico}<span>{_esc(text)}</span></span>'


def _copy_code(value: Any, empty_label: str = "No disponible") -> str:
    """Muestra un identificador técnico en monoespaciado con botón de copia rápida."""
    raw = str(value).strip() if value is not None else ""
    if not raw or raw.upper() in ("N/A", "NONE", "NULL"):
        return f'<span class="muted">{_esc(empty_label)}</span>'
    escaped = _esc(raw)
    return (
        f'<button type="button" class="code-copy" data-copy="{escaped}" '
        f'title="Copiar valor" aria-label="Copiar {escaped}">'
        f'<code>{escaped}</code>'
        f'<span class="copy-glyph">{svg_icon("copy", 13)}</span>'
        f"</button>"
    )


def _meter(pct: Optional[float], tone: str = "brand") -> str:
    """Genera una barra medidora horizontal limpia."""
    width = _clamp_pct(pct)
    return (
        f'<div class="meter" role="progressbar" aria-valuenow="{width:.0f}" '
        f'aria-valuemin="0" aria-valuemax="100">'
        f'<span class="meter-fill meter-{tone}" style="width:{width:.1f}%"></span>'
        f"</div>"
    )


def _kv_row(label: str, value_html: str) -> str:
    """Genera una fila clave-valor de lectura cómoda."""
    return (
        '<div class="kv-row">'
        f'<dt class="kv-key">{_esc(label)}</dt>'
        f'<dd class="kv-val">{value_html}</dd>'
        "</div>"
    )


def _extract_section_dict(report: Any, attr_name: str, *telemetry_keys: str) -> Dict[str, Any]:
    """Obtiene un sub-diccionario de reporte tolerando estructura plana o anidada."""
    direct = getattr(report, attr_name, None)
    if isinstance(direct, dict) and direct:
        return direct
    telemetry = getattr(report, "telemetry", None)
    if isinstance(telemetry, dict):
        for key in telemetry_keys:
            candidate = telemetry.get(key)
            if isinstance(candidate, dict) and candidate:
                return candidate
    return {}


def _build_switch_vitals(switch_audit: Dict[str, Any]) -> List[str]:
    """Construye hasta 4 indicadores vitales adaptados a la categoría del switch."""
    tiles: List[str] = []
    category = str(switch_audit.get("category") or "GENERAL").upper()
    ifaces = switch_audit.get("interfaces", {}) if isinstance(switch_audit.get("interfaces"), dict) else {}
    counts = ifaces.get("counts", {}) if isinstance(ifaces.get("counts"), dict) else {}
    err_dis = ifaces.get("err_disabled", []) if isinstance(ifaces.get("err_disabled"), list) else []
    poe = switch_audit.get("poe", {}) if isinstance(switch_audit.get("poe"), dict) else {}
    health = switch_audit.get("health", {}) if isinstance(switch_audit.get("health"), dict) else {}
    cpu = health.get("cpu", {}) if isinstance(health.get("cpu"), dict) else {}
    env = health.get("environment", {}) if isinstance(health.get("environment"), dict) else {}
    switching = switch_audit.get("switching", {}) if isinstance(switch_audit.get("switching"), dict) else {}
    vlans = switching.get("vlans", {}) if isinstance(switching.get("vlans"), dict) else {}
    trunks = switching.get("trunks", {}) if isinstance(switching.get("trunks"), dict) else {}
    mac_tbl = switching.get("mac_table", {}) if isinstance(switching.get("mac_table"), dict) else {}
    l2_sec = switching.get("l2_security", {}) if isinstance(switching.get("l2_security"), dict) else {}
    psec = l2_sec.get("port_security", {}) if isinstance(l2_sec.get("port_security"), dict) else {}
    stp = switching.get("stp", {}) if isinstance(switching.get("stp"), dict) else {}

    # Vitales específicos de categoría (Fase 1: VLANS_TRUNKS, MAC_TABLE, STP)
    if category == "VLANS_TRUNKS":
        susp = vlans.get("suspended_vlans", []) if isinstance(vlans.get("suspended_vlans"), list) else []
        v_tone = "warn" if susp else "ok"
        v_badge = _pill(f"{len(susp)} susp.", "warn") if susp else _pill("Activas", "ok")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("layers", 15)} VLANs</span>{v_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{v_tone}">{_esc(vlans.get("count", 0))}</span> <span class="vital-unit">definidas</span></div>'
            f'<div class="vital-sub">{_esc(f"{len(trunks.get('vlan1_active_ports', []))} puertos activos en VLAN 1")}</div>'
            "</div>"
        )
        trk_cnt = trunks.get("count", 0)
        nm_ev = trunks.get("native_mismatch_events", []) if isinstance(trunks.get("native_mismatch_events"), list) else []
        miss_trk = trunks.get("missing_on_trunks", []) if isinstance(trunks.get("missing_on_trunks"), list) else []
        t_tone = "crit" if nm_ev else ("warn" if miss_trk else "ok")
        t_badge = (
            _pill("Native Mismatch", "crit")
            if nm_ev
            else (_pill(f"{len(miss_trk)} faltantes", "warn") if miss_trk else _pill("Consistente", "ok"))
        )
        natives_txt = ", ".join(str(n) for n in trunks.get("native_vlans", [])) or "N/D"
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("globe", 15)} Trunks</span>{t_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{t_tone}">{_esc(trk_cnt)}</span> <span class="vital-unit">enlaces</span></div>'
            f'<div class="vital-sub">{_esc(f"VLAN Nativa: {natives_txt}")}</div>'
            "</div>"
        )

    if category == "MAC_TABLE":
        total_macs = mac_tbl.get("total_macs", 0)
        flaps = mac_tbl.get("macflap_events", []) if isinstance(mac_tbl.get("macflap_events"), list) else []
        dups = mac_tbl.get("duplicate_macs", []) if isinstance(mac_tbl.get("duplicate_macs"), list) else []
        multi = mac_tbl.get("multi_mac_access_ports", []) if isinstance(mac_tbl.get("multi_mac_access_ports"), list) else []
        m_tone = "crit" if (flaps or dups) else ("warn" if multi else "ok")
        m_badge = (
            _pill("MAC Flap", "crit")
            if (flaps or dups)
            else (_pill(f"{len(multi)} multi-MAC", "warn") if multi else _pill("Estable", "ok"))
        )
        cap_txt = (
            f"Uso CAM: {mac_tbl.get('usage_pct')}% ({total_macs}/{mac_tbl.get('capacity')})"
            if mac_tbl.get("capacity")
            else f"{mac_tbl.get('entries_parsed', 0)} entradas analizadas"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("layers", 15)} Tabla MAC</span>{m_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{m_tone}">{_esc(total_macs)}</span> <span class="vital-unit">MACs</span></div>'
            f'<div class="vital-sub">{_esc(cap_txt)}</div>'
            "</div>"
        )
        viol_ports = psec.get("violation_ports", []) if isinstance(psec.get("violation_ports"), list) else []
        tot_viol = int(psec.get("total_violations", 0) or 0)
        p_tone = "crit" if viol_ports else "ok"
        p_badge = _pill(f"{len(viol_ports)} puertos", "crit") if viol_ports else _pill("Sin violaciones", "ok")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("shield", 15)} Port-Security</span>{p_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{p_tone}">{_esc(tot_viol)}</span> <span class="vital-unit">violaciones</span></div>'
            f'<div class="vital-sub">{_esc(f"{len(psec.get('secured_ports', []))} puertos asegurados")}</div>'
            "</div>"
        )

    if category == "STP":
        inc_ports = stp.get("inconsistent_ports", []) if isinstance(stp.get("inconsistent_ports"), list) else []
        tcn = stp.get("tcn", {}) if isinstance(stp.get("tcn"), dict) else {}
        unstable = tcn.get("unstable_vlans", []) if isinstance(tcn.get("unstable_vlans"), list) else []
        s_tone = "crit" if (inc_ports or err_dis) else ("warn" if unstable else "ok")
        s_badge = (
            _pill(f"{len(inc_ports)} incons.", "crit")
            if inc_ports
            else (_pill(f"{len(unstable)} TCN!", "warn") if unstable else _pill("Convergente", "ok"))
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("layers", 15)} Spanning Tree</span>{s_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{s_tone}">{_esc(stp.get("mode") or "N/D")}</span></div>'
            f'<div class="vital-sub">{_esc(f"Fwd: {stp.get('forwarding', 0)} — Blk: {stp.get('blocking', 0)}")}</div>'
            "</div>"
        )
        t_tone = "warn" if unstable else "ok"
        recent_age = tcn.get("most_recent_change") or "Sin cambios"
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("diagnosis", 15)} Cambios TCN</span>'
            f'{_pill("Inestable", "warn") if unstable else _pill("Normal", "ok")}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{t_tone}">{_esc(tcn.get("max_topology_changes", 0))}</span> <span class="vital-unit">máx</span></div>'
            f'<div class="vital-sub">{_esc(f"Último cambio: {recent_age}")}</div>'
            "</div>"
        )

    if category == "INTERFACES":
        lag_list = ifaces.get("lag", []) if isinstance(ifaces.get("lag"), list) else []
        deg_lag = [ch for ch in lag_list if isinstance(ch, dict) and ch.get("degraded")]
        lag_tone = "crit" if any(ch.get("status") != "up" for ch in deg_lag) else ("warn" if deg_lag else "ok")
        lag_badge = _pill(f"{len(deg_lag)} degrad.", lag_tone) if deg_lag else _pill("Nominal", "ok")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("globe", 15)} EtherChannel</span>{lag_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{lag_tone}">{_esc(len(lag_list))}</span> <span class="vital-unit">grupos</span></div>'
            f'<div class="vital-sub">{_esc(f"{len(deg_lag)} degradado(s)" if lag_list else "Sin grupos LAG configurados")}</div>'
            "</div>"
        )
        sfps = ifaces.get("transceivers", []) if isinstance(ifaces.get("transceivers"), list) else []
        sfp_crit = sum(1 for t in sfps if isinstance(t, dict) and t.get("status") == "CRIT")
        sfp_warn = sum(1 for t in sfps if isinstance(t, dict) and t.get("status") == "WARN")
        sfp_tone = "crit" if sfp_crit else ("warn" if sfp_warn else "ok")
        sfp_badge = (
            _pill(f"{sfp_crit + sfp_warn} alerta", sfp_tone)
            if (sfp_crit or sfp_warn)
            else _pill("Óptica OK", "ok")
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("diagnosis", 15)} Óptica SFP</span>{sfp_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{sfp_tone}">{_esc(len(sfps))}</span> <span class="vital-unit">módulos</span></div>'
            f'<div class="vital-sub">{_esc(f"{sfp_crit} críticos · {sfp_warn} advertencias")}</div>'
            "</div>"
        )

    if category == "POE":
        poe_police = poe.get("police", {}) if isinstance(poe.get("police"), dict) else {}
        overdrawn = poe_police.get("overdrawn_ports", []) if isinstance(poe_police.get("overdrawn_ports"), list) else []
        faulty_n = len(poe.get("faulty_ports", [])) if isinstance(poe.get("faulty_ports"), list) else 0
        total_bad = faulty_n + len(overdrawn)
        p_tone = "crit" if total_bad else "ok"
        p_badge = _pill("Falla PoE", "crit") if total_bad else _pill("Sin fallas", "ok")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("shield", 15)} Fallas PoE</span>{p_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{p_tone}">{_esc(total_bad)}</span> <span class="vital-unit">puertos</span></div>'
            f'<div class="vital-sub">{_esc(f"Faulty: {faulty_n} — Overdrawn: {len(overdrawn)}")}</div>'
            "</div>"
        )

    if category == "DHCP_L3":
        l3 = switch_audit.get("l3", {}) if isinstance(switch_audit.get("l3"), dict) else {}
        snoop = l2_sec.get("dhcp_snooping", {}) if isinstance(l2_sec.get("dhcp_snooping"), dict) else {}
        dai = l2_sec.get("dai", {}) if isinstance(l2_sec.get("dai"), dict) else {}
        arp = l3.get("arp", {}) if isinstance(l3.get("arp"), dict) else {}
        snoop_on = bool(snoop.get("enabled"))
        trust_list = snoop.get("trusted_ports", []) if isinstance(snoop.get("trusted_ports"), list) else []
        snoop_drops = int((snoop.get("stats", {}) if isinstance(snoop.get("stats"), dict) else {}).get("dropped", 0) or 0)
        no_trust_crit = snoop_on and bool(snoop.get("operational_vlans") or snoop.get("configured_vlans")) and not trust_list
        sn_tone = "crit" if no_trust_crit else ("warn" if snoop_drops > 0 else "ok")
        sn_badge = (
            _pill("Sin Trusted!", "crit")
            if no_trust_crit
            else (_pill(f"{snoop_drops} drops", "warn") if snoop_drops > 0 else _pill("Activo" if snoop_on else "Inactivo", "ok"))
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("shield", 15)} DHCP Snooping</span>{sn_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{sn_tone}">{"ON" if snoop_on else "OFF"}</span></div>'
            f'<div class="vital-sub">{_esc(f"{len(trust_list)} puerto(s) trusted · {snoop_drops} drops")}</div>'
            "</div>"
        )
        dai_drops = int(dai.get("total_dropped", 0) or 0)
        arp_tot = int(arp.get("total_entries", 0) or 0)
        dai_tone = "warn" if dai_drops > 0 else "ok"
        dai_badge = _pill(f"{dai_drops} DAI drops", "warn") if dai_drops > 0 else _pill("Sin drops", "ok")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("globe", 15)} ARP / DAI</span>{dai_badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{dai_tone}">{_esc(arp_tot)}</span> <span class="vital-unit">ARP</span></div>'
            f'<div class="vital-sub">{_esc(f"Gateway: {l3.get('default_gateway') or 'Sin configurar'}")}</div>'
            "</div>"
        )

    # 1. Puertos activos / err-disabled
    total_ports = counts.get("total")
    conn_ports = counts.get("connected")
    if total_ports is not None and conn_ports is not None:
        tone = "crit" if err_dis else "ok"
        badge = _pill(f"{len(err_dis)} err-disabled", "crit") if err_dis else _pill("Sin bloqueos", "ok")
        notconn = counts.get("notconnect", 0)
        disabled = counts.get("disabled", 0)
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("layers", 15)} Puertos</span>{badge}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{tone}">{_esc(conn_ports)}/{_esc(total_ports)}</span> <span class="vital-unit">activos</span></div>'
            f'<div class="vital-sub">{_esc(f"{notconn} libres — {disabled} apagados")}</div>'
            "</div>"
        )

    # 2. Presupuesto PoE
    if poe.get("supported") and poe.get("budget_watts"):
        poe_pct = _safe_float(poe.get("usage_pct")) or 0.0
        faulty = poe.get("faulty_ports", [])
        tone = "crit" if faulty else ("warn" if poe_pct >= 85 else "ok")
        used_w = poe.get("used_watts", 0.0)
        bud_w = poe.get("budget_watts", 0.0)
        sub = (
            f"{len(faulty)} puerto(s) PoE en falla"
            if faulty
            else f"{used_w} W / {bud_w} W ({poe.get('active_ports', 0)} equipos)"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("battery", 15)} Energía PoE</span>'
            f'<span class="vital-num tone-{tone}">{poe_pct:g}%</span></div>'
            f"{_meter(poe_pct, tone)}"
            f'<div class="vital-sub">{_esc(sub)}</div>'
            "</div>"
        )

    # 3. CPU del Switch
    cpu_5m = _safe_float(cpu.get("cpu_5m"))
    if cpu_5m is not None:
        tone = "crit" if cpu_5m >= 85 else ("warn" if cpu_5m >= 70 else "ok")
        sub = f"5s: {cpu.get('cpu_5s', '-')}% | 1m: {cpu.get('cpu_1m', '-')}% | 5m: {cpu.get('cpu_5m', '-')}%"
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("cpu", 15)} CPU Switch</span>'
            f'<span class="vital-num tone-{tone}">{cpu_5m:g}%</span></div>'
            f"{_meter(cpu_5m, tone)}"
            f'<div class="vital-sub">{_esc(sub)}</div>'
            "</div>"
        )

    # 4. Salud física / Temperatura
    temp_c = env.get("temperature_c")
    env_issues = env.get("issues", []) if isinstance(env.get("issues"), list) else []
    if temp_c is not None or env.get("fan_status"):
        tone = "crit" if env_issues else "ok"
        label = "Revisar chasis" if env_issues else "Nominal"
        primary_val = f"{temp_c} °C" if temp_c is not None else str(env.get("temperature_status") or "OK")
        sub = f"FAN: {env.get('fan_status', 'N/D')} — PSU: {env.get('psu_status', 'N/D')}"
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("thermometer", 15)} Chasis</span>'
            f'{_pill(label, tone)}</div>'
            f'<div class="vital-primary"><span class="vital-score tone-{tone}">{_esc(primary_val)}</span></div>'
            f'<div class="vital-sub">{_esc(sub)}</div>'
            "</div>"
        )

    return tiles[:4]


def _build_vitals(
    hw_audit: Dict[str, Any],
    osi: Dict[str, Any],
    malware_audit: Dict[str, Any],
    telemetry: Dict[str, Any],
    switch_audit: Optional[Dict[str, Any]] = None,
    performance_audit: Optional[Dict[str, Any]] = None,
    stability_audit: Optional[Dict[str, Any]] = None,
    storage_audit: Optional[Dict[str, Any]] = None,
    peripherals_audit: Optional[Dict[str, Any]] = None,
    domain_audit: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Construye hasta 4 indicadores vitales clave según los datos reales del informe."""
    if isinstance(switch_audit, dict) and switch_audit:
        sw_tiles = _build_switch_vitals(switch_audit)
        if sw_tiles:
            return sw_tiles

    tiles: List[str] = []

    # 0. Fichas vitales especializadas para las nuevas categorías de endpoints
    if isinstance(performance_audit, dict) and performance_audit:
        cpu_p = _safe_float(performance_audit.get("cpu_percent"))
        ram_p = _safe_float(performance_audit.get("ram_percent"))
        swp_p = _safe_float(performance_audit.get("swap_percent"))
        up_h = _safe_float(performance_audit.get("uptime_hours"))
        if cpu_p is not None:
            tone = "crit" if cpu_p > 90 else ("warn" if cpu_p > 75 else "ok")
            cores_lbl = performance_audit.get("cpu_cores", "?")
            plan_lbl = performance_audit.get("power_plan", "N/A")
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("gauge", 15)} Carga CPU</span>'
                f'<span class="vital-num tone-{tone}">{cpu_p:g}%</span></div>'
                f"{_meter(cpu_p, tone)}"
                f'<div class="vital-sub">{_esc(f"{cores_lbl} núcleos · Plan: {plan_lbl}")}</div>'
                "</div>"
            )
        if ram_p is not None:
            tone = "crit" if ram_p > 90 else ("warn" if ram_p > 80 else "ok")
            r_used = performance_audit.get("ram_used_gb", "?")
            r_tot = performance_audit.get("ram_total_gb", "?")
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("memory", 15)} Memoria RAM</span>'
                f'<span class="vital-num tone-{tone}">{ram_p:g}%</span></div>'
                f"{_meter(ram_p, tone)}"
                f'<div class="vital-sub">{_esc(f"{r_used} / {r_tot} GB")}</div>'
                "</div>"
            )
        if swp_p is not None:
            tone = "crit" if swp_p > 85 else ("warn" if swp_p > 50 else "ok")
            s_used = performance_audit.get("swap_used_mb", 0)
            s_tot = performance_audit.get("swap_total_mb", 0)
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("drive", 15)} Swap / PageFile</span>'
                f'<span class="vital-num tone-{tone}">{swp_p:g}%</span></div>'
                f"{_meter(swp_p, tone)}"
                f'<div class="vital-sub">{_esc(f"{s_used} / {s_tot} MB")}</div>'
                "</div>"
            )
        if up_h is not None:
            up_tone = "warn" if up_h > 336 else "ok"
            st_cnt = performance_audit.get("startup_count", 0)
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("clock", 15)} Uptime</span>'
                f'{_pill("Reiniciar" if up_h > 336 else "Normal", up_tone)}</div>'
                f'<div class="vital-primary">{up_h:g} h</div>'
                f'<div class="vital-sub">{_esc(f"Inicio auto: {st_cnt} elementos")}</div>'
                "</div>"
            )
        return tiles[:4]

    if isinstance(stability_audit, dict) and stability_audit:
        bsod = int(_safe_float(stability_audit.get("bsod_count")) or 0)
        unexp = int(_safe_float(stability_audit.get("unexpected_shutdowns")) or 0)
        crashes = len(stability_audit.get("app_crashes") or []) + len(stability_audit.get("coredumps") or [])
        drvs = len(stability_audit.get("driver_errors") or [])
        svcs = len(stability_audit.get("failed_services") or [])
        reb = bool(stability_audit.get("reboot_pending", False))
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("diagnosis", 15)} BSOD / Apagados</span>'
            f'{_pill("Crítico" if (bsod + unexp) > 0 else "Limpio", "crit" if (bsod + unexp) > 0 else "ok")}</div>'
            f'<div class="vital-primary">{bsod + unexp}</div>'
            f'<div class="vital-sub">Últimos 7 días / arranque actual</div>'
            "</div>"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("warn", 15)} Crashes Apps</span>'
            f'{_pill("Atención" if crashes > 0 else "Estable", "warn" if crashes > 0 else "ok")}</div>'
            f'<div class="vital-primary">{crashes}</div>'
            f'<div class="vital-sub">Cierres forzados y coredumps</div>'
            "</div>"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("terminal", 15)} Serv. / Drivers</span>'
            f'{_pill("Revisar" if (svcs + drvs) > 0 else "OK", "warn" if (svcs + drvs) > 0 else "ok")}</div>'
            f'<div class="vital-primary">{svcs} / {drvs}</div>'
            f'<div class="vital-sub">Servicios caídos / errores PnP</div>'
            "</div>"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("clock", 15)} Reinicio</span>'
            f'{_pill("Pendiente" if reb else "Al día", "warn" if reb else "ok")}</div>'
            f'<div class="vital-primary">{"Requerido" if reb else "No requerido"}</div>'
            f'<div class="vital-sub">Estado de actualizaciones SO</div>'
            "</div>"
        )
        return tiles[:4]

    if isinstance(storage_audit, dict) and storage_audit:
        vols = storage_audit.get("volumes") if isinstance(storage_audit.get("volumes"), list) else []
        inodes = storage_audit.get("inodes") if isinstance(storage_audit.get("inodes"), list) else []
        heavy = storage_audit.get("heavy_folders") if isinstance(storage_audit.get("heavy_folders"), list) else []
        d_errs = storage_audit.get("disk_errors") if isinstance(storage_audit.get("disk_errors"), list) else []
        if vols and isinstance(vols[0], dict):
            v0 = vols[0]
            u_pct = _safe_float(v0.get("use_pct"))
            if u_pct is None and v0.get("free_pct") is not None:
                u_pct = max(0.0, 100.0 - (_safe_float(v0.get("free_pct")) or 0.0))
            u_pct = u_pct or 0.0
            v_tone = "crit" if u_pct >= 95 else ("warn" if u_pct >= 85 else "ok")
            v_lbl = v0.get("mount") or v0.get("drive") or "/"
            v_free = v0.get("free_gb", "?")
            v_size = v0.get("size_gb", "?")
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("drive", 15)} Vol. {_esc(v_lbl)}</span>'
                f'<span class="vital-num tone-{v_tone}">{u_pct:g}%</span></div>'
                f"{_meter(u_pct, v_tone)}"
                f'<div class="vital-sub">{_esc(f"Libre: {v_free} GB de {v_size} GB")}</div>'
                "</div>"
            )
        if heavy and isinstance(heavy[0], dict):
            h0 = heavy[0]
            h0_mb = h0.get("size_mb", 0)
            h0_lbl = h0.get("label") or h0.get("path") or "Carpeta"
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("inbox", 15)} Carpeta mayor</span>'
                f'{_pill(f"{h0_mb} MB", "info")}</div>'
                f'<div class="vital-primary">{_esc(h0_lbl)}</div>'
                f'<div class="vital-sub">{_esc(f"{len(heavy)} carpeta(s) pesadas detectadas")}</div>'
                "</div>"
            )
        if inodes and isinstance(inodes[0], dict):
            i_max = max((_safe_float(i.get("iuse_pct")) or 0.0) for i in inodes if isinstance(i, dict))
            i_tone = "crit" if i_max >= 95 else ("warn" if i_max >= 85 else "ok")
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("layers", 15)} Inodos máx.</span>'
                f'<span class="vital-num tone-{i_tone}">{i_max:g}%</span></div>'
                f"{_meter(i_max, i_tone)}"
                f'<div class="vital-sub">Saturación de tabla de inodos</div>'
                "</div>"
            )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("warn", 15)} Salud FS / I/O</span>'
            f'{_pill("Errores" if d_errs else "Íntegro", "crit" if d_errs else "ok")}</div>'
            f'<div class="vital-primary">{len(d_errs)} evento(s)</div>'
            f'<div class="vital-sub">Errores de disco y sistema de archivos</div>'
            "</div>"
        )
        return tiles[:4]

    if isinstance(peripherals_audit, dict) and peripherals_audit:
        sp_ok = bool(peripherals_audit.get("spooler_running", False))
        printers = peripherals_audit.get("printers") if isinstance(peripherals_audit.get("printers"), list) else []
        jobs = peripherals_audit.get("print_jobs") if isinstance(peripherals_audit.get("print_jobs"), list) else []
        usbs = peripherals_audit.get("usb_devices") if isinstance(peripherals_audit.get("usb_devices"), list) else []
        pnp_e = peripherals_audit.get("pnp_errors") if isinstance(peripherals_audit.get("pnp_errors"), list) else []
        sp_svc = peripherals_audit.get("spooler_service", "Spooler")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("printer", 15)} Impresión</span>'
            f'{_pill("Activo" if sp_ok else "Detenido", "ok" if sp_ok else ("crit" if printers else "info"))}</div>'
            f'<div class="vital-primary">{len(printers)} impresora(s)</div>'
            f'<div class="vital-sub">{_esc(f"Servicio: {sp_svc} · {len(jobs)} en cola")}</div>'
            "</div>"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("usb", 15)} Dispositivos USB</span>'
            f'{_pill(f"{len(pnp_e)} err" if pnp_e else "OK", "warn" if pnp_e else "ok")}</div>'
            f'<div class="vital-primary">{len(usbs)} conectados</div>'
            f'<div class="vital-sub">Enumeración bus USB / PnP</div>'
            "</div>"
        )
        aud = peripherals_audit.get("audio_devices") if isinstance(peripherals_audit.get("audio_devices"), list) else []
        cams = peripherals_audit.get("cameras") if isinstance(peripherals_audit.get("cameras"), list) else []
        disps = peripherals_audit.get("displays") if isinstance(peripherals_audit.get("displays"), list) else []
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("monitor", 15)} Multimedia</span>'
            f'{_pill("Detectado" if (aud or disps) else "Revisar", "ok" if (aud or disps) else "warn")}</div>'
            f'<div class="vital-primary">{len(aud)} Aud · {len(cams)} Cam</div>'
            f'<div class="vital-sub">{_esc(f"{len(disps)} pantalla(s) activas")}</div>'
            "</div>"
        )
        return tiles[:4]

    if isinstance(domain_audit, dict) and domain_audit:
        ident = domain_audit.get("identity") if isinstance(domain_audit.get("identity"), dict) else {}
        direc = domain_audit.get("directory") if isinstance(domain_audit.get("directory"), dict) else {}
        tsync = domain_audit.get("time_sync") if isinstance(domain_audit.get("time_sync"), dict) else {}
        drives = domain_audit.get("mapped_drives") if isinstance(domain_audit.get("mapped_drives"), list) else []
        certs = domain_audit.get("expiring_certs") if isinstance(domain_audit.get("expiring_certs"), list) else []
        tmp_p = bool(ident.get("temp_profile", False))
        ntp_ok = bool(tsync.get("synchronized", False))
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("users", 15)} Sesión</span>'
            f'{_pill("Perfil TEMP" if tmp_p else "Normal", "crit" if tmp_p else "ok")}</div>'
            f'<div class="vital-primary">{_esc(ident.get("username") or "Usuario")}</div>'
            f'<div class="vital-sub">{_esc(direc.get("domain_name") or "Workgroup")}</div>'
            "</div>"
        )
        ntp_src = tsync.get("source", "N/A")
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("clock", 15)} Reloj NTP</span>'
            f'{_pill("Sincronizado" if ntp_ok else "Sin sync", "ok" if ntp_ok else ("crit" if direc.get("domain_joined") else "warn"))}</div>'
            f'<div class="vital-primary">{_esc(tsync.get("timezone") or "N/A")}</div>'
            f'<div class="vital-sub">{_esc(f"Fuente: {ntp_src}")}</div>'
            "</div>"
        )
        disc_d = [d for d in drives if isinstance(d, dict) and d.get("accessible") is False]
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("drive", 15)} Unidades Red</span>'
            f'{_pill(f"{len(disc_d)} caídas" if disc_d else "OK", "warn" if disc_d else "ok")}</div>'
            f'<div class="vital-primary">{len(drives)} mapeadas</div>'
            f'<div class="vital-sub">{_esc(f"Certificados por vencer: {len(certs)}")}</div>'
            "</div>"
        )
        return tiles[:4]

    # 1. CPU
    cpu_info = hw_audit.get("cpu", {}) if isinstance(hw_audit.get("cpu"), dict) else {}
    cpu_pct = _safe_float(cpu_info.get("load_pct"))
    if cpu_pct is None and isinstance(telemetry, dict):
        cpu_pct = _safe_float(telemetry.get("cpu_percent"))
    if cpu_pct is not None:
        tone = "crit" if cpu_pct > 90 else ("warn" if cpu_pct > 75 else "ok")
        temp = _safe_float(cpu_info.get("temp_c"))
        sub_parts: List[str] = []
        if cpu_info.get("cores"):
            threads = cpu_info.get("threads")
            sub_parts.append(
                f"{cpu_info['cores']} núcleos / {threads} hilos"
                if threads
                else f"{cpu_info['cores']} núcleos"
            )
        if temp is not None and temp > 0:
            sub_parts.append(f"{temp:g} °C")
        sub = " — ".join(sub_parts) if sub_parts else "Carga instantánea"
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("cpu", 15)} Procesador</span>'
            f'<span class="vital-num tone-{tone}">{cpu_pct:g}%</span></div>'
            f"{_meter(cpu_pct, tone)}"
            f'<div class="vital-sub">{_esc(sub)}</div>'
            "</div>"
        )

    # 2. Memoria RAM
    mem_info = hw_audit.get("memory", {}) if isinstance(hw_audit.get("memory"), dict) else {}
    mem_pct = _safe_float(mem_info.get("usage_pct"))
    if mem_pct is None and isinstance(telemetry, dict):
        mem_pct = _safe_float(telemetry.get("ram_percent"))
    if mem_pct is not None:
        tone = "crit" if mem_pct > 90 else ("warn" if mem_pct > 80 else "ok")
        m_used = mem_info.get("used_gb")
        m_tot = mem_info.get("total_gb")
        sub = (
            f"{m_used} GB de {m_tot} GB en uso"
            if m_used is not None and m_tot is not None
            else "Uso de memoria física"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("memory", 15)} Memoria RAM</span>'
            f'<span class="vital-num tone-{tone}">{mem_pct:g}%</span></div>'
            f"{_meter(mem_pct, tone)}"
            f'<div class="vital-sub">{_esc(sub)}</div>'
            "</div>"
        )

    # 3. Conectividad / Red
    l3 = osi.get("l3_network", {}) if isinstance(osi.get("l3_network"), dict) else {}
    l7 = osi.get("l7_application", {}) if isinstance(osi.get("l7_application"), dict) else {}
    ip_addr = l3.get("ip") or l3.get("ipv4_address") or (telemetry.get("ip") if isinstance(telemetry, dict) else None)
    gw_ok = l3.get("ping_gateway") if "ping_gateway" in l3 else l3.get("gateway_ping_ok")
    if gw_ok is None and isinstance(telemetry, dict):
        gw_ok = telemetry.get("ping_gateway")
    ext_ok = l3.get("ping_internet") if "ping_internet" in l3 else l3.get("internet_ping_ok")
    if ext_ok is None and isinstance(telemetry, dict):
        ext_ok = telemetry.get("ping_internet")
    dns_ok = l7.get("dns_ok") if "dns_ok" in l7 else l7.get("dns_resolution_ok")

    if ip_addr or gw_ok is not None or ext_ok is not None:
        if gw_ok is False:
            net_state, net_tone = "Sin puerta de enlace", "crit"
        elif ext_ok is False:
            net_state, net_tone = "Solo red local", "warn"
        elif dns_ok is False:
            net_state, net_tone = "Fallo de DNS", "warn"
        elif ext_ok is True or gw_ok is True:
            net_state, net_tone = "Conectada", "ok"
        else:
            net_state, net_tone = "Detectada", "info"

        ip_display = f'<code class="vital-code">{_esc(ip_addr)}</code>' if ip_addr else "Dirección IP no reportada"
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon("globe", 15)} Red</span>'
            f'{_pill(net_state, net_tone)}</div>'
            f'<div class="vital-primary">{ip_display}</div>'
            f'<div class="vital-sub">{_esc("Salida externa verificada" if ext_ok else ("Enlace local activo" if gw_ok else "Revise pila OSI"))}</div>'
            "</div>"
        )

    # 4. Seguridad / Amenazas
    if malware_audit and any(
        k in malware_audit
        for k in ("threat_level", "threat_score", "defenses", "suspicious_processes")
    ):
        th_raw = str(malware_audit.get("threat_level") or "BAJO").upper()
        th_score = malware_audit.get("threat_score", 0)
        if th_raw in ("CRITICO", "CRÍTICO", "ALTO", "CRITICAL"):
            th_label, th_tone, th_ico = "Riesgo crítico", "crit", "shield-alert"
        elif th_raw in ("MEDIO", "WARN", "WARNING"):
            th_label, th_tone, th_ico = "Riesgo medio", "warn", "shield-alert"
        else:
            th_label, th_tone, th_ico = "Riesgo bajo", "ok", "shield"
        susp_count = len(malware_audit.get("suspicious_processes") or [])
        sub = (
            f"{susp_count} proceso(s) anómalo(s)"
            if susp_count > 0
            else "Sin procesos sospechosos activos"
        )
        tiles.append(
            '<div class="vital-tile">'
            f'<div class="vital-head"><span class="vital-label">{svg_icon(th_ico, 15)} Seguridad</span>'
            f'{_pill(th_label, th_tone)}</div>'
            f'<div class="vital-primary"><span class="vital-score">{_esc(th_score)}</span> <span class="vital-unit">pts heurísticos</span></div>'
            f'<div class="vital-sub">{_esc(sub)}</div>'
            "</div>"
        )

    # 5. Si solo es un reporte de red y faltan fichas, añadimos latencia DNS y enlace físico
    if len(tiles) < 3 and osi:
        dns_ms = l7.get("dns_ms") or l7.get("dns_response_time_ms")
        if dns_ms is not None or dns_ok is not None:
            d_tone = "ok" if dns_ok else "crit"
            d_val = f"{dns_ms} ms" if dns_ms is not None else ("Resuelve" if dns_ok else "Sin respuesta")
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("layers", 15)} Resolución DNS</span>'
                f'{_pill("Activa" if dns_ok else "Fallida", d_tone)}</div>'
                f'<div class="vital-primary">{_esc(d_val)}</div>'
                '<div class="vital-sub">Capa 7 de aplicación</div>'
                "</div>"
            )

        l1 = osi.get("l1_physical", {}) if isinstance(osi.get("l1_physical"), dict) else {}
        l2 = osi.get("l2_datalink", {}) if isinstance(osi.get("l2_datalink"), dict) else {}
        spd = l1.get("link_speed") or l2.get("speed") or l2.get("link_speed")
        carrier = l1.get("carrier") if "carrier" in l1 else l1.get("link_carrier", "1")
        carrier_ok = str(carrier).lower() in ("1", "true", "up")
        if spd or l1:
            tiles.append(
                '<div class="vital-tile">'
                f'<div class="vital-head"><span class="vital-label">{svg_icon("wifi", 15)} Enlace físico</span>'
                f'{_pill("Portadora activa" if carrier_ok else "Desconectado", "ok" if carrier_ok else "crit")}</div>'
                f'<div class="vital-primary">{_esc(spd or "Enlace estándar")}</div>'
                f'<div class="vital-sub">{_esc(l2.get("adapter") or l2.get("interface_name") or l2.get("interface") or "Interfaz de red")}</div>'
                "</div>"
            )

    return tiles[:4]


def _render_ai_section(ai_analysis: Optional[Dict[str, Any]], overall_status: str) -> str:
    """Renderiza el bloque ejecutivo de diagnóstico y plan de acción."""
    if not ai_analysis or not isinstance(ai_analysis, dict):
        return ""

    tone, _, _ = _status_meta(ai_analysis.get("overall_status") or overall_status)
    summary = _esc(ai_analysis.get("summary") or "Sin síntesis disponible.")
    causes = ai_analysis.get("root_causes") if isinstance(ai_analysis.get("root_causes"), list) else []
    plan = ai_analysis.get("action_plan") if isinstance(ai_analysis.get("action_plan"), list) else []

    if causes:
        causes_html = "".join(
            f'<li><span class="list-icon tone-{tone}">{svg_icon("warn" if tone != "ok" else "check", 15)}</span>'
            f"<span>{_esc(c)}</span></li>"
            for c in causes
        )
    else:
        causes_html = (
            f'<li><span class="list-icon tone-ok">{svg_icon("check", 15)}</span>'
            "<span>No se identificaron anomalías críticas en la telemetría recolectada.</span></li>"
        )

    if plan:
        plan_html = "".join(
            f'<li><span class="step-num">{idx}</span><span>{_esc(step)}</span></li>'
            for idx, step in enumerate(plan, start=1)
        )
    else:
        plan_html = (
            '<li><span class="step-num">1</span>'
            "<span>No se requieren acciones correctivas inmediatas.</span></li>"
        )

    return f"""
    <section id="sec-diagnostico" class="section diagnosis-section diagnosis-{tone}">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("diagnosis", 18)}</span>
                <div>
                    <h2>Diagnóstico y plan de acción</h2>
                    <p class="section-desc">Síntesis técnica generada a partir de la telemetría del equipo</p>
                </div>
            </div>
        </div>
        <p class="diagnosis-summary">{summary}</p>
        <div class="diagnosis-grid">
            <div class="diagnosis-col">
                <h3>Hallazgos y causas raíz</h3>
                <ul class="finding-list">{causes_html}</ul>
            </div>
            <div class="diagnosis-col">
                <h3>Pasos recomendados</h3>
                <ol class="step-list">{plan_html}</ol>
            </div>
        </div>
    </section>
    """


def _render_osi_section(osi: Dict[str, Any]) -> str:
    """Renderiza la escalera vertical de diagnóstico OSI (Capa 7 a Capa 1)."""
    if not osi:
        return ""

    l7 = osi.get("l7_application", {}) if isinstance(osi.get("l7_application"), dict) else {}
    l6_l5 = osi.get("l6_l5_session", {}) if isinstance(osi.get("l6_l5_session"), dict) else {}
    l4 = osi.get("l4_transport", {}) if isinstance(osi.get("l4_transport"), dict) else {}
    l3 = osi.get("l3_network", {}) if isinstance(osi.get("l3_network"), dict) else {}
    l2 = osi.get("l2_datalink", {}) if isinstance(osi.get("l2_datalink"), dict) else {}
    l1 = osi.get("l1_physical", {}) if isinstance(osi.get("l1_physical"), dict) else {}

    # --- Capa 7: Aplicación ---
    dns_srv = l7.get("dns_servers")
    if isinstance(dns_srv, list):
        dns_srv_html = " ".join(_copy_code(s) for s in dns_srv) if dns_srv else '<span class="muted">No reportados</span>'
    else:
        dns_srv_html = _copy_code(dns_srv)
    dns_ok = bool(l7.get("dns_ok") or l7.get("dns_resolution_ok"))
    dns_ms = l7.get("dns_ms") or l7.get("dns_response_time_ms")
    dns_time = f' <span class="muted">({ _esc(dns_ms) } ms)</span>' if dns_ms is not None else ""

    captive = bool(l7.get("captive_portal") or l7.get("captive_portal_detected"))
    captive_banner = ""
    if captive:
        captive_banner = (
            '<div class="callout callout-warn">'
            f'<span class="callout-icon">{svg_icon("warn", 18)}</span>'
            "<div><strong>Portal cautivo detectado</strong>"
            "<p>El tráfico saliente está siendo redirigido. Inicia sesión en la red desde un navegador antes de repetir las pruebas externas.</p></div>"
            "</div>"
        )

    http_st = l7.get("http_status") or l7.get("http_outbound_status")
    http_num = _safe_float(http_st)
    if http_num is not None:
        http_tone = "ok" if 200 <= http_num < 400 else "warn"
        http_html = _pill(f"HTTP {int(http_num)}", http_tone)
    elif http_st:
        http_html = _esc(http_st)
    else:
        http_html = '<span class="muted">Sin prueba HTTP</span>'

    if not dns_ok:
        l7_tone, l7_label = "crit", "Fallo DNS"
    elif captive or (http_num is not None and http_num >= 400):
        l7_tone, l7_label = "warn", "Portal cautivo" if captive else "Restricción HTTP"
    else:
        l7_tone, l7_label = "ok", "Operativa"

    # --- Capas 6 y 5: Presentación y Sesión ---
    dom_name = l6_l5.get("domain_name") or "No reportado"
    tcp_conns = l6_l5.get("active_tcp_conns")
    if tcp_conns is None:
        tcp_conns = l6_l5.get("active_established_tcp_conns", 0)
    l65_tone, l65_label = "neutral", f"{tcp_conns} sockets"

    # --- Capa 4: Transporte ---
    p53 = bool(l4.get("gateway_port53_open") or l4.get("gateway_dns_port_53_open"))
    p443 = bool(l4.get("internet_port443_open") or l4.get("internet_https_port_443_open"))
    if p53 and p443:
        l4_tone, l4_label = "ok", "Puertos abiertos"
    elif p53 or p443:
        l4_tone, l4_label = "warn", "Acceso parcial"
    else:
        l4_tone, l4_label = "crit", "Bloqueado"

    # --- Capa 3: Red ---
    ip_addr = l3.get("ip") or l3.get("ipv4_address")
    mask = l3.get("subnet") or "No reportada"
    gw_ip = l3.get("gateway") or l3.get("default_gateway")
    gw_ping = bool(l3.get("ping_gateway") or l3.get("gateway_ping_ok"))
    ext_ping = bool(l3.get("ping_internet") or l3.get("internet_ping_ok"))
    mtu_val = l3.get("mtu") or 1500

    hops = l3.get("traceroute_hops") or []
    hop_chips: List[str] = []
    if isinstance(hops, list):
        for h in hops:
            if isinstance(h, list) and len(h) >= 2:
                hop_chips.append(f'<span class="hop-chip"><b>{h[0]}</b> {_esc(h[1])}</span>')
            elif isinstance(h, dict):
                hop_chips.append(f'<span class="hop-chip"><b>{_esc(h.get("hop", "?"))}</b> {_esc(h.get("ip", "*"))}</span>')
            else:
                hop_chips.append(f'<span class="hop-chip">{_esc(h)}</span>')
    elif isinstance(hops, str) and hops.strip():
        for idx, part in enumerate(hops.split(";"), start=1):
            hop_chips.append(f'<span class="hop-chip"><b>{idx}</b> {_esc(part.strip())}</span>')
    hops_html = f'<div class="hop-trail">{"".join(hop_chips)}</div>' if hop_chips else ""

    if not gw_ping:
        l3_tone, l3_label = "crit", "Sin puerta de enlace"
    elif not ext_ping:
        l3_tone, l3_label = "warn", "Sin salida externa"
    else:
        l3_tone, l3_label = "ok", "Enrutamiento OK"

    # --- Capa 2: Enlace de datos ---
    adapter = l2.get("adapter") or l2.get("interface_name") or l2.get("interface") or "No reportado"
    mac = l2.get("mac") or l2.get("mac_address")
    dhcp_raw = l2.get("dhcp_enabled") if "dhcp_enabled" in l2 else l2.get("is_dhcp")
    dhcp_str = "DHCP automático" if dhcp_raw else ("IP estática" if dhcp_raw is False else "No reportado")
    dhcp_srv = l2.get("dhcp_server")
    arp_gw = l2.get("gateway_arp") or l2.get("gateway_mac_arp") or l2.get("gateway_mac_resolved_arp")

    wifi = l2.get("wifi", {}) if isinstance(l2.get("wifi"), dict) else {}
    wifi_ssid = wifi.get("ssid") or l2.get("wifi_ssid")
    wifi_sig = wifi.get("signal_pct") or wifi.get("signal") or l2.get("wifi_signal")
    wifi_ch = wifi.get("channel") or l2.get("wifi_channel")
    wifi_sig_num = _safe_float(wifi_sig)

    wifi_row = ""
    if wifi_ssid or wifi.get("is_wifi"):
        sig_badge = ""
        if wifi_sig_num is not None:
            sig_tone = "crit" if wifi_sig_num < 30 else ("warn" if wifi_sig_num < 50 else "ok")
            sig_badge = f" {_pill(f'{wifi_sig_num:g}%', sig_tone, 'wifi')}"
        ch_part = f' <span class="muted">Canal {_esc(wifi_ch)}</span>' if wifi_ch else ""
        wifi_row = _kv_row("Enlace Wi-Fi", f"<strong>{_esc(wifi_ssid or 'Red inalámbrica')}</strong>{sig_badge}{ch_part}")

    if wifi_sig_num is not None and wifi_sig_num < 40:
        l2_tone, l2_label = "warn", "Señal Wi-Fi baja"
    elif arp_gw and str(arp_gw).upper() != "N/A":
        l2_tone, l2_label = "ok", "ARP resuelto"
    else:
        l2_tone, l2_label = "neutral", "Verificada"

    # --- Capa 1: Física ---
    link_spd = l1.get("link_speed") or l2.get("speed") or l2.get("link_speed") or "No reportada"
    carrier = l1.get("carrier") if "carrier" in l1 else l1.get("link_carrier", "1")
    oper_st = l1.get("status") or l1.get("operstate") or "Up"
    carrier_ok = str(carrier).lower() in ("1", "true", "up")
    l1_tone = "ok" if carrier_ok else "crit"
    l1_label = "Portadora activa" if carrier_ok else "Sin portadora"

    def _layer_block(
        code: str,
        title: str,
        tone: str,
        badge_text: str,
        rows_html: str,
    ) -> str:
        return f"""
        <div class="osi-layer osi-{tone}">
            <div class="osi-rail" aria-hidden="true">
                <span class="osi-tag">{_esc(code)}</span>
                <span class="osi-line"></span>
            </div>
            <div class="osi-body">
                <div class="osi-head">
                    <h3>{_esc(title)}</h3>
                    {_pill(badge_text, tone)}
                </div>
                <dl class="kv-grid">{rows_html}</dl>
            </div>
        </div>
        """

    layers_html = "".join(
        [
            _layer_block(
                "L7",
                "Aplicación — DNS y salida HTTP",
                l7_tone,
                l7_label,
                _kv_row("Resolución DNS", f"{_pill('Correcta' if dns_ok else 'Fallida', 'ok' if dns_ok else 'crit', 'check' if dns_ok else 'crit')}{dns_time}")
                + _kv_row("Servidores DNS", dns_srv_html)
                + _kv_row("Prueba HTTP saliente", http_html),
            ),
            _layer_block(
                "L6–5",
                "Presentación y sesión",
                l65_tone,
                l65_label,
                _kv_row("Dominio o grupo", _esc(dom_name))
                + _kv_row("Sockets TCP activos", f"<strong>{_esc(tcp_conns)}</strong> conexiones establecidas"),
            ),
            _layer_block(
                "L4",
                "Transporte — Puertos de servicio",
                l4_tone,
                l4_label,
                _kv_row(
                    "Puerto 53 (DNS Gateway)",
                    _pill("Abierto", "ok", "check") if p53 else _pill("Cerrado o sin respuesta", "warn", "warn"),
                )
                + _kv_row(
                    "Puerto 443 (HTTPS Internet)",
                    _pill("Abierto", "ok", "check") if p443 else _pill("Cerrado o sin respuesta", "warn", "warn"),
                ),
            ),
            _layer_block(
                "L3",
                "Red — Direccionamiento y enrutamiento",
                l3_tone,
                l3_label,
                _kv_row("Dirección IPv4", f'{_copy_code(ip_addr)} <span class="muted">Máscara {_esc(mask)} / MTU {_esc(mtu_val)}</span>')
                + _kv_row(
                    "Puerta de enlace",
                    f'{_copy_code(gw_ip)} {_pill("Ping OK" if gw_ping else "Sin respuesta", "ok" if gw_ping else "crit")}',
                )
                + _kv_row(
                    "Conectividad Internet (8.8.8.8)",
                    _pill("Accesible", "ok", "check") if ext_ping else _pill("Sin salida", "crit", "crit"),
                )
                + (_kv_row("Ruta (Traceroute)", hops_html) if hops_html else ""),
            ),
            _layer_block(
                "L2",
                "Enlace de datos — Interfaz y tabla ARP",
                l2_tone,
                l2_label,
                _kv_row("Adaptador y MAC", f"<strong>{_esc(adapter)}</strong> {_copy_code(mac)}")
                + _kv_row(
                    "Asignación IP",
                    f"{_esc(dhcp_str)}" + (f' <span class="muted">Servidor:</span> {_copy_code(dhcp_srv)}' if dhcp_srv and str(dhcp_srv).upper() != "N/A" else ""),
                )
                + _kv_row("MAC puerta de enlace (ARP)", _copy_code(arp_gw))
                + wifi_row,
            ),
            _layer_block(
                "L1",
                "Física — Enlace y medio",
                l1_tone,
                l1_label,
                _kv_row("Estado operativo", f"<strong>{_esc(oper_st)}</strong> <span class=\"muted\">Velocidad: {_esc(link_spd)}</span>")
                + _kv_row(
                    "Detección de portadora",
                    _pill("Conectado", "ok", "check") if carrier_ok else _pill("Desconectado", "crit", "crit"),
                ),
            ),
        ]
    )

    return f"""
    <section id="sec-red" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("layers", 18)}</span>
                <div>
                    <h2>Pila de red (Modelo OSI)</h2>
                    <p class="section-desc">Inspección descendente de Capa 7 a Capa 1 para aislar el punto exacto de falla</p>
                </div>
            </div>
        </div>
        {captive_banner}
        <div class="osi-ladder">
            {layers_html}
        </div>
    </section>
    """


def _render_hardware_section(hw: Dict[str, Any], hw_audit: Dict[str, Any], os_type: str) -> str:
    """Renderiza la identidad del equipo y la auditoría profunda de subsistemas."""
    has_hw = bool(hw)
    has_audit = bool(
        hw_audit
        and any(k in hw_audit for k in ("system", "cpu", "memory", "storage", "graphics", "battery"))
    )
    if not has_hw and not has_audit:
        return ""

    sys_info = hw_audit.get("system", {}) if isinstance(hw_audit.get("system"), dict) else {}
    cpu_info = hw_audit.get("cpu", {}) if isinstance(hw_audit.get("cpu"), dict) else {}
    mem_info = hw_audit.get("memory", {}) if isinstance(hw_audit.get("memory"), dict) else {}
    storage_info = hw_audit.get("storage", {}) if isinstance(hw_audit.get("storage"), dict) else {}
    graphics_info = hw_audit.get("graphics", []) if isinstance(hw_audit.get("graphics"), list) else []
    battery_info = hw_audit.get("battery") if isinstance(hw_audit.get("battery"), dict) else None

    # Identidad unificada (prioriza hardware_audit.system y completa con hardware)
    mfr = sys_info.get("manufacturer") or hw.get("manufacturer") or hw.get("mfr") or ""
    model = sys_info.get("model") or hw.get("model") or ""
    equip_str = f"{mfr} {model}".strip() or "Equipo no identificado"
    serial = sys_info.get("serial") or hw.get("serial") or hw.get("serial_number")
    os_name = sys_info.get("os_name") or hw.get("os_name") or hw.get("os") or _format_os(os_type)
    os_ver = sys_info.get("os_build") or sys_info.get("kernel") or hw.get("os_version") or hw.get("ver") or hw.get("kernel") or hw.get("os_build") or ""
    os_full = f"{os_name} {os_ver}".strip()

    b_mfr = sys_info.get("board_mfr") or ""
    b_prod = sys_info.get("board_product") or ""
    board_str = f"{b_mfr} {b_prod}".strip()
    bios_v = sys_info.get("bios_version")
    bios_d = sys_info.get("bios_date")
    bios_str = f"{bios_v} ({bios_d})" if bios_v and bios_d else (str(bios_v) if bios_v else "")

    identity_rows = [
        _kv_row("Equipo", f"<strong>{_esc(equip_str)}</strong>"),
        _kv_row("Número de serie", _copy_code(serial)),
        _kv_row("Sistema operativo", _esc(os_full)),
    ]
    if board_str:
        identity_rows.append(_kv_row("Placa base", _esc(board_str)))
    if bios_str:
        identity_rows.append(_kv_row("Firmware BIOS / UEFI", f"<code>{_esc(bios_str)}</code>"))

    if not has_audit:
        # Solo hardware resumido disponible
        cpu_m = hw.get("cpu_model") or hw.get("cpu") or "No reportado"
        ram_tot = hw.get("ram_total_gb") or hw.get("ram_gb")
        ram_free = hw.get("ram_free_gb")
        ram_str = (
            f"{ram_tot} GB totales ({ram_free} GB libres)"
            if ram_tot is not None and ram_free is not None
            else (f"{ram_tot} GB" if ram_tot is not None else "No reportada")
        )
        identity_rows.append(_kv_row("Procesador", _esc(cpu_m)))
        identity_rows.append(_kv_row("Memoria RAM", _esc(ram_str)))

    if battery_info and battery_info.get("present"):
        ch = _safe_float(battery_info.get("charge_pct")) or 0.0
        st = str(battery_info.get("status") or "Conectada")
        b_tone = "ok" if ch > 30 else ("warn" if ch > 15 else "crit")
        identity_rows.append(
            _kv_row(
                "Batería",
                f'<div class="inline-meter">{_pill(f"{ch:g}%", b_tone, "battery")} <span class="muted">{_esc(st)}</span></div>',
            )
        )

    subsystems_html = ""
    if has_audit:
        # CPU
        c_name = cpu_info.get("name") or hw.get("cpu_model") or "No reportado"
        c_cores = cpu_info.get("cores")
        c_threads = cpu_info.get("threads")
        c_load = _safe_float(cpu_info.get("load_pct")) or 0.0
        c_tone = "crit" if c_load > 90 else ("warn" if c_load > 75 else "ok")
        c_mhz = cpu_info.get("current_mhz") or cpu_info.get("max_mhz")
        c_max = cpu_info.get("max_mhz")
        c_freq_parts: List[str] = []
        if c_cores is not None:
            c_freq_parts.append(f"{c_cores} núcleos" + (f" / {c_threads} hilos" if c_threads else ""))
        if c_mhz:
            if c_max and c_max != c_mhz:
                c_freq_parts.append(f"{c_mhz} MHz (máx. {c_max} MHz)")
            else:
                c_freq_parts.append(f"{c_mhz} MHz")

        c_temp = _safe_float(cpu_info.get("temp_c"))
        temp_row = ""
        if c_temp is not None and c_temp > 0:
            t_tone = "crit" if c_temp > 85 else ("warn" if c_temp > 75 else "ok")
            throttle_note = (
                ' <span class="tone-crit">Riesgo de estrangulamiento térmico</span>'
                if c_temp > 85
                else ""
            )
            temp_row = _kv_row(
                "Temperatura",
                f'{_pill(f"{c_temp:g} °C", t_tone, "thermometer")}{throttle_note}',
            )

        cpu_block = f"""
        <div class="subpanel">
            <div class="subpanel-head">
                <span class="subpanel-icon">{svg_icon("cpu", 16)}</span>
                <h3>Procesador y térmica</h3>
            </div>
            <dl class="kv-grid">
                {_kv_row("Modelo", f"<strong>{_esc(c_name)}</strong>")}
                {_kv_row("Arquitectura y reloj", _esc(" — ".join(c_freq_parts) if c_freq_parts else "No reportado"))}
                {_kv_row("Carga actual", f'<div class="bar-value"><span>{_pill(f"{c_load:g}%", c_tone)}</span>{_meter(c_load, c_tone)}</div>')}
                {temp_row}
            </dl>
        </div>
        """

        # Memoria RAM
        m_tot = mem_info.get("total_gb", 0)
        m_used = mem_info.get("used_gb", 0)
        m_free = mem_info.get("free_gb", 0)
        m_pct = _safe_float(mem_info.get("usage_pct")) or 0.0
        m_tone = "crit" if m_pct > 90 else ("warn" if m_pct > 80 else "ok")
        slots_used = mem_info.get("slots_used")
        slots_tot = mem_info.get("slots_total")
        slots_row = (
            _kv_row("Ranuras ocupadas", f"{slots_used} de {slots_tot} disponibles")
            if slots_tot
            else ""
        )

        dimms = mem_info.get("dimms", [])
        dimms_row = ""
        if isinstance(dimms, list) and dimms:
            dimm_items: List[str] = []
            for d in dimms:
                if isinstance(d, dict):
                    d_slot = _esc(d.get("slot") or "DIMM")
                    d_sz = _esc(d.get("size_gb") or "?")
                    d_spd = f" a {_esc(d.get('speed_mhz'))} MHz" if d.get("speed_mhz") else ""
                    d_mfr = f" ({_esc(d.get('mfr'))})" if d.get("mfr") else ""
                    dimm_items.append(
                        f'<li><code>{d_slot}</code> <strong>{d_sz} GB</strong>{d_spd}<span class="muted">{d_mfr}</span></li>'
                    )
            if dimm_items:
                dimms_row = _kv_row("Módulos instalados", f'<ul class="compact-list">{"".join(dimm_items)}</ul>')

        mem_block = f"""
        <div class="subpanel">
            <div class="subpanel-head">
                <span class="subpanel-icon">{svg_icon("memory", 16)}</span>
                <h3>Memoria RAM</h3>
            </div>
            <dl class="kv-grid">
                {_kv_row("Capacidad", f"<strong>{_esc(m_used)} GB usados</strong> de {_esc(m_tot)} GB ({_esc(m_free)} GB libres)")}
                {_kv_row("Saturación", f'<div class="bar-value"><span>{_pill(f"{m_pct:g}%", m_tone)}</span>{_meter(m_pct, m_tone)}</div>')}
                {slots_row}
                {dimms_row}
            </dl>
        </div>
        """

        # Almacenamiento y SMART
        p_drives = storage_info.get("physical_drives", [])
        drives_html = ""
        if isinstance(p_drives, list) and p_drives:
            drive_items: List[str] = []
            for pd in p_drives:
                if isinstance(pd, dict):
                    pd_name = _esc(pd.get("model") or pd.get("name") or "Unidad física")
                    pd_sz = pd.get("size_gb") or pd.get("size") or "N/A"
                    sz_str = f"{pd_sz} GB" if isinstance(pd_sz, (int, float)) else str(pd_sz)
                    pd_bus = pd.get("bus") or ""
                    rot = pd.get("rotational")
                    media = "HDD" if rot is True else ("SSD / NVMe" if rot is False else "")
                    meta_bits = [b for b in (sz_str, pd_bus, media) if b]
                    smart = pd.get("smart_fail")
                    smart_badge = ""
                    if smart is True:
                        smart_badge = _pill("Fallo SMART", "crit", "crit")
                    elif smart is False:
                        smart_badge = _pill("SMART saludable", "ok", "check")
                    drive_items.append(
                        '<li class="drive-item">'
                        f'<div><strong>{pd_name}</strong><div class="muted">{_esc(" / ".join(meta_bits))}</div></div>'
                        f"<div>{smart_badge}</div>"
                        "</li>"
                    )
            drives_html = f'<ul class="drive-list">{"".join(drive_items)}</ul>'

        vols = storage_info.get("volumes", [])
        vol_rows: List[str] = []
        if isinstance(vols, list) and vols:
            for v in vols:
                if isinstance(v, dict):
                    v_drv = _esc(v.get("drive") or v.get("mount") or "Volumen")
                    v_fs = _esc(v.get("fs") or "")
                    v_sz = v.get("size_gb") or v.get("size") or "?"
                    v_free = v.get("free_gb") or v.get("free") or "?"
                    free_pct = _safe_float(v.get("free_pct"))
                    use_pct = _safe_float(v.get("use_pct"))

                    if free_pct is not None:
                        used_pct = max(0.0, min(100.0, 100.0 - free_pct))
                        v_tone = "crit" if free_pct < 5 else ("warn" if free_pct < 10 else "ok")
                        v_label = "Crítico" if free_pct < 5 else ("Espacio bajo" if free_pct < 10 else f"{free_pct:g}% libre")
                        cap_text = f"{v_free} GB libres de {v_sz} GB"
                    elif use_pct is not None:
                        used_pct = max(0.0, min(100.0, use_pct))
                        rem = 100.0 - used_pct
                        v_tone = "crit" if rem < 5 else ("warn" if rem < 10 else "ok")
                        v_label = f"{used_pct:g}% usado"
                        cap_text = f"{v_free} libres de {v_sz}"
                    else:
                        used_pct = 0.0
                        v_tone = "neutral"
                        v_label = "Montado"
                        cap_text = f"{v_free} libres de {v_sz}"

                    fs_badge = f' <span class="muted">({v_fs})</span>' if v_fs else ""
                    vol_rows.append(
                        '<div class="volume-row">'
                        f'<div class="volume-top"><span><code>{v_drv}</code>{fs_badge}</span>{_pill(v_label, v_tone)}</div>'
                        f"{_meter(used_pct, v_tone)}"
                        f'<div class="volume-sub">{_esc(cap_text)}</div>'
                        "</div>"
                    )

        storage_block = ""
        if drives_html or vol_rows:
            storage_block = f"""
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("drive", 16)}</span>
                    <h3>Almacenamiento y salud SMART</h3>
                </div>
                {drives_html}
                {f'<div class="volume-list">{"".join(vol_rows)}</div>' if vol_rows else ''}
            </div>
            """

        # Gráficos
        gpu_block = ""
        if graphics_info:
            gpu_items: List[str] = []
            for g in graphics_info:
                if isinstance(g, dict):
                    g_name = _esc(g.get("name") or "Adaptador de video")
                    details: List[str] = []
                    if g.get("vram_mb"):
                        details.append(f"VRAM {g['vram_mb']} MB")
                    if g.get("driver"):
                        details.append(f"Controlador {g['driver']}")
                    if g.get("res"):
                        details.append(str(g["res"]))
                    gpu_items.append(
                        f'<li><strong>{g_name}</strong>'
                        + (f'<div class="muted">{_esc(" — ".join(details))}</div>' if details else "")
                        + "</li>"
                    )
            if gpu_items:
                gpu_block = f"""
                <div class="subpanel">
                    <div class="subpanel-head">
                        <span class="subpanel-icon">{svg_icon("monitor", 16)}</span>
                        <h3>Gráficos y pantalla</h3>
                    </div>
                    <ul class="compact-list">{"".join(gpu_items)}</ul>
                </div>
                """

        subsystems_html = f'<div class="subsystem-grid">{cpu_block}{mem_block}{storage_block}{gpu_block}</div>'

    return f"""
    <section id="sec-hardware" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("cpu", 18)}</span>
                <div>
                    <h2>Equipo y hardware</h2>
                    <p class="section-desc">Identidad física del host, firmware y estado de los subsistemas principales</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(identity_rows)}
            </dl>
        </div>
        {subsystems_html}
    </section>
    """


def _render_security_section(malware_audit: Dict[str, Any]) -> str:
    """Renderiza el triaje de seguridad, defensas, procesos, persistencia y sockets."""
    if not malware_audit or not any(
        k in malware_audit
        for k in ("defenses", "suspicious_processes", "persistence", "network_c2", "recent_artifacts", "threat_score", "threat_level")
    ):
        return ""

    th_lvl = str(malware_audit.get("threat_level") or "BAJO").upper()
    th_score = malware_audit.get("threat_score", 0)
    if th_lvl in ("CRITICO", "CRÍTICO", "ALTO", "CRITICAL"):
        th_tone, th_text, sec_icon = "crit", "Nivel crítico", "shield-alert"
    elif th_lvl in ("MEDIO", "WARN", "WARNING"):
        th_tone, th_text, sec_icon = "warn", "Nivel medio", "shield-alert"
    else:
        th_tone, th_text, sec_icon = "ok", "Nivel bajo", "shield"

    defs = malware_audit.get("defenses", {}) if isinstance(malware_audit.get("defenses"), dict) else {}
    av_name = str(defs.get("antivirus_name") or "Ninguno detectado")
    av_act = bool(defs.get("antivirus_active", False))
    fw = defs.get("firewall_enabled")
    sec_mod = defs.get("security_module")

    net_c2 = malware_audit.get("network_c2", {}) if isinstance(malware_audit.get("network_c2"), dict) else {}
    hosts_hijack = bool(net_c2.get("hosts_file_hijack", False))

    defense_rows = [
        _kv_row("Evaluación heurística", f'{_pill(th_text, th_tone, sec_icon)} <span class="muted">Puntaje: <strong>{_esc(th_score)} pts</strong></span>'),
        _kv_row("Antivirus", f"<strong>{_esc(av_name)}</strong> {_pill('Activo', 'ok', 'check') if av_act else _pill('Inactivo', 'crit', 'crit')}"),
        _kv_row(
            "Cortafuegos",
            (_pill("Habilitado", "ok", "check") if fw else _pill("Deshabilitado", "crit", "crit"))
            if fw is not None
            else _pill("No reportado", "warn"),
        ),
        _kv_row(
            "Integridad archivo Hosts",
            _pill("Alterado o secuestrado", "crit", "crit") if hosts_hijack else _pill("Íntegro", "ok", "check"),
        ),
    ]
    if sec_mod:
        defense_rows.append(_kv_row("Módulo de seguridad", f"<strong>{_esc(sec_mod)}</strong>"))

    # Procesos sospechosos
    susp_procs = malware_audit.get("suspicious_processes", []) if isinstance(malware_audit.get("suspicious_processes"), list) else []
    if susp_procs:
        proc_cards: List[str] = []
        for p in susp_procs:
            if isinstance(p, dict):
                p_pid = p.get("pid", "?")
                p_n = _esc(p.get("name") or "proceso")
                p_path = p.get("path") or ""
                p_rsn = _esc(p.get("reason") or "Comportamiento anómalo")
                proc_cards.append(
                    '<li class="alert-item">'
                    f'<div class="alert-item-head">{_pill(f"PID {p_pid}", "crit")} <strong>{p_n}</strong></div>'
                    f'<div class="alert-item-path">{_copy_code(p_path)}</div>'
                    f'<div class="alert-item-reason">Motivo: {p_rsn}</div>'
                    "</li>"
                )
        procs_html = f'<ul class="alert-list">{"".join(proc_cards)}</ul>'
    else:
        procs_html = f'<div class="clean-state">{svg_icon("check", 16)} <span>Sin procesos sospechosos ni ejecución desde carpetas temporales.</span></div>'

    # Persistencia
    persist = malware_audit.get("persistence", []) if isinstance(malware_audit.get("persistence"), list) else []
    if persist:
        p_items: List[str] = []
        for pr in persist:
            if isinstance(pr, dict):
                pr_t = _esc(pr.get("type") or "Inicio")
                pr_n = _esc(pr.get("name") or "Entrada")
                pr_p = pr.get("path") or ""
                pr_loc = f' <span class="muted">({_esc(pr.get("location"))})</span>' if pr.get("location") else ""
                p_items.append(
                    '<li class="entry-item">'
                    f'<div>{_pill(pr_t, "neutral")} <strong>{pr_n}</strong>{pr_loc}</div>'
                    f'<div class="entry-path">{_copy_code(pr_p)}</div>'
                    "</li>"
                )
        persist_html = f'<ul class="entry-list">{"".join(p_items)}</ul>'
    else:
        persist_html = f'<div class="clean-state">{svg_icon("check", 16)} <span>Sin entradas de persistencia automática registradas.</span></div>'

    # Conexiones establecidas y puertos en escucha
    conns = net_c2.get("established_connections", []) if isinstance(net_c2.get("established_connections"), list) else []
    if conns:
        c_items: List[str] = []
        for c in conns:
            if isinstance(c, dict):
                rip = c.get("remote_ip") or ""
                rport = c.get("remote_port", 0)
                proc = _esc(c.get("process") or "desconocido")
                is_susp = bool(c.get("suspicious", False))
                badge = _pill("Sospechosa", "crit", "crit") if is_susp else _pill("Activa", "neutral")
                c_items.append(
                    f'<li class="entry-item"><div>{badge} {_copy_code(f"{rip}:{rport}")} '
                    f'<span class="muted">Proceso: {proc}</span></div></li>'
                )
        conns_html = f'<ul class="entry-list">{"".join(c_items)}</ul>'
    else:
        conns_html = f'<div class="clean-state">{svg_icon("check", 16)} <span>Sin conexiones salientes externas activas en el muestreo.</span></div>'

    l_ports = net_c2.get("listening_ports", []) if isinstance(net_c2.get("listening_ports"), list) else []
    ports_html = ""
    if l_ports:
        port_chips: List[str] = []
        for lp in l_ports:
            if isinstance(lp, dict):
                port_num = lp.get("port", "?")
                proc_lbl = f" ({_esc(lp['process'])})" if lp.get("process") else ""
                port_chips.append(f'<span class="port-chip"><code>:{_esc(port_num)}</code>{proc_lbl}</span>')
            else:
                port_chips.append(f'<span class="port-chip"><code>:{_esc(lp)}</code></span>')
        ports_html = (
            '<div class="sub-block">'
            "<h4>Puertos en escucha</h4>"
            f'<div class="chip-wrap">{"".join(port_chips)}</div>'
            "</div>"
        )

    # Artefactos recientes en Temp
    recent_art = malware_audit.get("recent_artifacts", []) if isinstance(malware_audit.get("recent_artifacts"), list) else []
    if recent_art:
        art_items: List[str] = []
        for a in recent_art:
            if isinstance(a, dict):
                a_n = _esc(a.get("name") or "archivo")
                a_p = a.get("path") or ""
                a_sz = _esc(a.get("size_kb", 0))
                a_dt = _esc(a.get("date") or "")
                art_items.append(
                    '<li class="entry-item">'
                    f'<div><strong>{a_n}</strong> <span class="muted">{a_sz} KB — {a_dt}</span></div>'
                    f'<div class="entry-path">{_copy_code(a_p)}</div>'
                    "</li>"
                )
        art_html = f'<ul class="entry-list">{"".join(art_items)}</ul>'
    else:
        art_html = f'<div class="clean-state">{svg_icon("check", 16)} <span>No se hallaron binarios recientes en carpetas temporales (&lt; 7 días).</span></div>'

    return f"""
    <section id="sec-seguridad" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon(sec_icon, 18)}</span>
                <div>
                    <h2>Seguridad y análisis de amenazas</h2>
                    <p class="section-desc">Defensas activas, procesos en memoria, persistencia y actividad de red</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(defense_rows)}
            </dl>
        </div>
        <div class="subsystem-grid">
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("terminal", 16)}</span>
                    <h3>Procesos en memoria</h3>
                </div>
                {procs_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("clock", 16)}</span>
                    <h3>Persistencia y arranque</h3>
                </div>
                {persist_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("globe", 16)}</span>
                    <h3>Sockets y conexiones de red</h3>
                </div>
                {conns_html}
                {ports_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("file-code", 16)}</span>
                    <h3>Artefactos temporales recientes</h3>
                </div>
                {art_html}
            </div>
        </div>
    </section>
    """


def _render_limited_banner(limited_checks: Any) -> str:
    """Muestra un aviso discreto si ciertas sondas requirieron permisos elevados."""
    items = [str(x).strip() for x in (limited_checks or []) if str(x).strip()] if isinstance(limited_checks, list) else []
    if not items:
        return ""
    joined = ", ".join(items)
    return (
        '<div class="clean-state" style="margin-top:10px">'
        f'{svg_icon("info", 15)} <span>Sondas acotadas por permisos/tiempo: {_esc(joined)}</span>'
        "</div>"
    )


def _render_performance_section(perf_audit: Dict[str, Any]) -> str:
    """Renderiza el informe detallado de rendimiento, procesos, arranque y paginación."""
    if not isinstance(perf_audit, dict) or not perf_audit:
        return ""

    cpu_pct = _safe_float(perf_audit.get("cpu_percent")) or 0.0
    ram_pct = _safe_float(perf_audit.get("ram_percent")) or 0.0
    swp_pct = _safe_float(perf_audit.get("swap_percent")) or 0.0
    up_h = _safe_float(perf_audit.get("uptime_hours")) or 0.0
    l1 = perf_audit.get("load_1m")
    l5 = perf_audit.get("load_5m")
    l15 = perf_audit.get("load_15m")

    summary_rows = [
        _kv_row("Tiempo encendido", f"<strong>{up_h:g} horas</strong> ({_esc(perf_audit.get('last_boot') or 'N/A')})"),
        _kv_row("Carga CPU / Núcleos", f"<strong>{cpu_pct:g}%</strong> ({_esc(perf_audit.get('cpu_cores') or '?')} núcleos)"),
        _kv_row("Memoria RAM", f"<strong>{ram_pct:g}%</strong> ({_esc(perf_audit.get('ram_used_gb', '?'))} / {_esc(perf_audit.get('ram_total_gb', '?'))} GB)"),
        _kv_row("Swap / PageFile", f"<strong>{swp_pct:g}%</strong> ({_esc(perf_audit.get('swap_used_mb', 0))} / {_esc(perf_audit.get('swap_total_mb', 0))} MB)"),
        _kv_row("Plan de energía", f"<strong>{_esc(perf_audit.get('power_plan') or 'N/A')}</strong>"),
        _kv_row("Elementos en inicio", f"<strong>{_esc(perf_audit.get('startup_count', 0))}</strong>"),
    ]
    if l1 is not None:
        summary_rows.append(_kv_row("Load Average (1/5/15m)", f"<code>{_esc(l1)} / {_esc(l5)} / {_esc(l15)}</code>"))
    boot_t = str(perf_audit.get("boot_time") or "")
    if boot_t and boot_t != "N/A":
        summary_rows.append(_kv_row("Tiempo de arranque", f"<strong>{_esc(boot_t)}</strong>"))

    def _proc_list_html(items: Any, empty_msg: str) -> str:
        if not isinstance(items, list) or not items:
            return f'<div class="clean-state">{svg_icon("info", 15)} <span>{_esc(empty_msg)}</span></div>'
        rows: List[str] = []
        for p in items:
            if not isinstance(p, dict):
                continue
            p_nm = _esc(p.get("name") or "proc")
            p_pid = _esc(p.get("pid", "?"))
            p_cpu = _esc(p.get("cpu", 0))
            p_ram = _esc(p.get("ram_mb", 0))
            rows.append(
                '<li class="entry-item">'
                f'<div><strong>{p_nm}</strong> {_pill(f"PID {p_pid}", "neutral")}</div>'
                f'<div class="muted">CPU: <strong>{p_cpu}</strong> · RAM: <strong>{p_ram} MB</strong></div>'
                "</li>"
            )
        return f'<ul class="entry-list">{"".join(rows)}</ul>' if rows else f'<div class="clean-state">{_esc(empty_msg)}</div>'

    top_cpu_html = _proc_list_html(perf_audit.get("top_cpu_procs"), "Sin datos de procesos por CPU.")
    top_ram_html = _proc_list_html(perf_audit.get("top_ram_procs"), "Sin datos de procesos por RAM.")

    startup_items = perf_audit.get("startup_items") if isinstance(perf_audit.get("startup_items"), list) else []
    if startup_items:
        st_rows: List[str] = []
        for it in startup_items:
            if not isinstance(it, dict):
                continue
            st_rows.append(
                '<li class="entry-item">'
                f'<div><strong>{_esc(it.get("name") or "Inicio")}</strong></div>'
                f'<div class="entry-path">{_copy_code(it.get("command") or "")}</div>'
                "</li>"
            )
        startup_html = f'<ul class="entry-list">{"".join(st_rows)}</ul>'
    else:
        startup_html = f'<div class="clean-state">{svg_icon("check", 15)} <span>Sin programas pesados registrados en el arranque.</span></div>'

    slow_units = perf_audit.get("slow_boot_units") if isinstance(perf_audit.get("slow_boot_units"), list) else []
    zomb = int(_safe_float(perf_audit.get("zombie_procs")) or 0)
    iow = int(_safe_float(perf_audit.get("io_wait_procs")) or 0)
    oom = int(_safe_float(perf_audit.get("oom_kills_recent")) or 0)
    health_rows = [
        _kv_row("Procesos zombi (Z)", _pill(str(zomb), "warn" if zomb > 0 else "ok")),
        _kv_row("Bloqueados en I/O (D)", _pill(str(iow), "warn" if iow >= 3 else "ok")),
        _kv_row("Eventos OOM-Killer", _pill(str(oom), "crit" if oom > 0 else "ok")),
    ]
    if slow_units:
        joined_u = ", ".join(str(u) for u in slow_units[:5])
        health_rows.append(_kv_row("Servicios lentos al boot", f"<code>{_esc(joined_u)}</code>"))

    return f"""
    <section id="sec-rendimiento" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("gauge", 18)}</span>
                <div>
                    <h2>Rendimiento y cuellos de botella</h2>
                    <p class="section-desc">Procesos con mayor consumo, paginación, arranque y presión del sistema</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(summary_rows)}
            </dl>
            {_render_limited_banner(perf_audit.get("limited_checks"))}
        </div>
        <div class="subsystem-grid">
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("cpu", 16)}</span>
                    <h3>Top procesos por CPU</h3>
                </div>
                {top_cpu_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("memory", 16)}</span>
                    <h3>Top procesos por RAM</h3>
                </div>
                {top_ram_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("clock", 16)}</span>
                    <h3>Inicio automático</h3>
                </div>
                {startup_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("diagnosis", 16)}</span>
                    <h3>Salud de procesos y arranque</h3>
                </div>
                <dl class="kv-grid">{"".join(health_rows)}</dl>
            </div>
        </div>
    </section>
    """


def _render_stability_section(stab_audit: Dict[str, Any]) -> str:
    """Renderiza el informe de estabilidad: BSOD, apagados, crashes, drivers y servicios."""
    if not isinstance(stab_audit, dict) or not stab_audit:
        return ""

    bsod = int(_safe_float(stab_audit.get("bsod_count")) or 0)
    unexp = int(_safe_float(stab_audit.get("unexpected_shutdowns")) or 0)
    reb = bool(stab_audit.get("reboot_pending", False))
    ro_mounts = stab_audit.get("readonly_mounts") if isinstance(stab_audit.get("readonly_mounts"), list) else []
    failed_svcs = stab_audit.get("failed_services") if isinstance(stab_audit.get("failed_services"), list) else []
    drv_errs = stab_audit.get("driver_errors") if isinstance(stab_audit.get("driver_errors"), list) else []
    sys_ev = stab_audit.get("critical_system_events") if isinstance(stab_audit.get("critical_system_events"), list) else []
    dumps = stab_audit.get("minidumps") if isinstance(stab_audit.get("minidumps"), list) else []
    app_cr = stab_audit.get("app_crashes") if isinstance(stab_audit.get("app_crashes"), list) else []
    cdumps = stab_audit.get("coredumps") if isinstance(stab_audit.get("coredumps"), list) else []
    k_errs = stab_audit.get("kernel_errors") if isinstance(stab_audit.get("kernel_errors"), list) else []

    summary_rows = [
        _kv_row("Pantallazos azules (BSOD)", _pill(str(bsod), "crit" if bsod > 0 else "ok")),
        _kv_row("Apagados inesperados", _pill(str(unexp), "crit" if unexp > 0 else "ok")),
        _kv_row("Servicios fallidos/detenidos", _pill(str(len(failed_svcs)), "warn" if failed_svcs else "ok")),
        _kv_row("Dispositivos con error", _pill(str(len(drv_errs)), "warn" if drv_errs else "ok")),
        _kv_row("Reinicio pendiente", _pill("Requerido" if reb else "No", "warn" if reb else "ok")),
        _kv_row("Montajes solo lectura (ro)", _pill(", ".join(str(m) for m in ro_mounts) if ro_mounts else "Ninguno", "crit" if ro_mounts else "ok")),
    ]

    crash_items: List[str] = []
    for d in dumps:
        if isinstance(d, dict):
            crash_items.append(
                f'<li class="alert-item"><div class="alert-item-head">{_pill("Minidump", "crit")} <strong>{_esc(d.get("name"))}</strong></div>'
                f'<div class="muted">Fecha: {_esc(d.get("date"))}</div></li>'
            )
    for ev in sys_ev:
        if isinstance(ev, dict):
            ev_id = ev.get("id", "?")
            crash_items.append(
                f'<li class="alert-item"><div class="alert-item-head">{_pill(f"Event {ev_id}", "crit")} <strong>{_esc(ev.get("source"))}</strong></div>'
                f'<div class="alert-item-reason">{_esc(ev.get("date"))} — {_esc(ev.get("message"))}</div></li>'
            )
    for ac in app_cr:
        if isinstance(ac, dict):
            crash_items.append(
                f'<li class="entry-item"><div>{_pill("App Crash", "warn")} <strong>{_esc(ac.get("app"))}</strong> <span class="muted">{_esc(ac.get("date"))}</span></div>'
                f'<div class="muted">{_esc(ac.get("detail"))}</div></li>'
            )
    for cd in cdumps:
        if isinstance(cd, dict):
            sig = cd.get("signal", "?")
            crash_items.append(
                f'<li class="entry-item"><div>{_pill(f"Signal {sig}", "warn")} <strong>{_esc(cd.get("app"))}</strong></div>'
                f'<div class="muted">{_esc(cd.get("date"))}</div></li>'
            )
    crashes_html = (
        f'<ul class="alert-list">{"".join(crash_items)}</ul>'
        if crash_items
        else f'<div class="clean-state">{svg_icon("check", 15)} <span>No se registraron BSOD, apagados abruptos ni cierres críticos recientes.</span></div>'
    )

    svc_items: List[str] = []
    for s in failed_svcs:
        svc_items.append(f'<li class="entry-item"><div>{_pill("Servicio", "warn")} <code>{_esc(s)}</code></div></li>')
    for de in drv_errs:
        if isinstance(de, dict):
            code = de.get("code", "?")
            svc_items.append(
                f'<li class="alert-item"><div class="alert-item-head">{_pill(f"Código {code}", "warn")} <strong>{_esc(de.get("name"))}</strong></div>'
                f'<div class="entry-path">{_copy_code(de.get("device_id") or "")}</div></li>'
            )
    svcs_html = (
        f'<ul class="entry-list">{"".join(svc_items)}</ul>'
        if svc_items
        else f'<div class="clean-state">{svg_icon("check", 15)} <span>Todos los servicios y controladores evaluados operan sin fallos.</span></div>'
    )

    k_html = (
        '<ul class="entry-list">' + "".join(f'<li class="entry-item"><code>{_esc(line)}</code></li>' for line in k_errs[:8]) + "</ul>"
        if k_errs
        else f'<div class="clean-state">{svg_icon("check", 15)} <span>Sin errores críticos de kernel en el arranque actual.</span></div>'
    )

    return f"""
    <section id="sec-estabilidad" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("diagnosis", 18)}</span>
                <div>
                    <h2>Estabilidad, fallos y registros críticos</h2>
                    <p class="section-desc">BSOD, reinicios inesperados, crashes de aplicaciones, drivers y servicios caídos</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(summary_rows)}
            </dl>
            {_render_limited_banner(stab_audit.get("limited_checks"))}
        </div>
        <div class="subsystem-grid">
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("warn", 16)}</span>
                    <h3>Fallos de sistema y aplicaciones</h3>
                </div>
                {crashes_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("terminal", 16)}</span>
                    <h3>Servicios y controladores</h3>
                </div>
                {svcs_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("file-code", 16)}</span>
                    <h3>Eventos de kernel / arranque</h3>
                </div>
                {k_html}
            </div>
        </div>
    </section>
    """


def _render_storage_section(stor_audit: Dict[str, Any]) -> str:
    """Renderiza el análisis lógico de almacenamiento: volúmenes, carpetas pesadas, inodos y FS."""
    if not isinstance(stor_audit, dict) or not stor_audit:
        return ""

    vols = stor_audit.get("volumes") if isinstance(stor_audit.get("volumes"), list) else []
    inodes = stor_audit.get("inodes") if isinstance(stor_audit.get("inodes"), list) else []
    heavy = stor_audit.get("heavy_folders") if isinstance(stor_audit.get("heavy_folders"), list) else []
    del_open = stor_audit.get("deleted_open_files") if isinstance(stor_audit.get("deleted_open_files"), list) else []
    bl = stor_audit.get("bitlocker") if isinstance(stor_audit.get("bitlocker"), list) else []
    d_errs = stor_audit.get("disk_errors") if isinstance(stor_audit.get("disk_errors"), list) else []
    rb_mb = _safe_float(stor_audit.get("recycle_bin_mb")) or 0.0

    vol_items: List[str] = []
    for v in vols:
        if not isinstance(v, dict):
            continue
        u_pct = _safe_float(v.get("use_pct"))
        if u_pct is None and v.get("free_pct") is not None:
            u_pct = max(0.0, 100.0 - (_safe_float(v.get("free_pct")) or 0.0))
        u_pct = u_pct or 0.0
        tone = "crit" if u_pct >= 95 else ("warn" if u_pct >= 85 else "ok")
        v_name = _esc(v.get("mount") or v.get("drive") or "Volumen")
        v_fs = _esc(v.get("fs") or "FS")
        ro_badge = _pill("SOLO LECTURA", "crit") if v.get("readonly") else ""
        vol_items.append(
            '<li class="entry-item">'
            f'<div><strong>{v_name}</strong> {_pill(v_fs, "neutral")} {_pill(f"{u_pct:g}% usado", tone)} {ro_badge}</div>'
            f"{_meter(u_pct, tone)}"
            f'<div class="muted">Libre: <strong>{_esc(v.get("free_gb", "?"))} GB</strong> / Total: {_esc(v.get("size_gb", "?"))} GB</div>'
            "</li>"
        )
    vols_html = f'<ul class="entry-list">{"".join(vol_items)}</ul>' if vol_items else '<div class="clean-state">Sin volúmenes reportados.</div>'

    heavy_items: List[str] = []
    for h in heavy:
        if not isinstance(h, dict):
            continue
        sz = _safe_float(h.get("size_mb")) or 0.0
        sz_str = f"{sz / 1024:.2f} GB" if sz >= 1024 else f"{sz:g} MB"
        heavy_items.append(
            '<li class="entry-item">'
            f'<div><strong>{_esc(h.get("label") or "Carpeta")}</strong> {_pill(sz_str, "warn" if sz >= 5120 else "info")}</div>'
            f'<div class="entry-path">{_copy_code(h.get("path") or "")}</div>'
            "</li>"
        )
    if rb_mb > 0:
        heavy_items.append(f'<li class="entry-item"><div><strong>Papelera de reciclaje</strong> {_pill(f"{rb_mb:g} MB", "info")}</div></li>')
    heavy_html = (
        f'<ul class="entry-list">{"".join(heavy_items)}</ul>'
        if heavy_items
        else f'<div class="clean-state">{svg_icon("check", 15)} <span>Sin carpetas de consumo elevado detectadas en el perfil.</span></div>'
    )

    extra_rows: List[str] = []
    for ino in inodes:
        if isinstance(ino, dict):
            ipct = _safe_float(ino.get("iuse_pct")) or 0.0
            i_tone = "crit" if ipct >= 95 else ("warn" if ipct >= 85 else "ok")
            extra_rows.append(_kv_row(f"Inodos {ino.get('mount', '/')}", _pill(f"{ipct:g}% ({ino.get('used', 0)}/{ino.get('total', 0)})", i_tone)))
    for b in bl:
        if isinstance(b, dict):
            b_st = str(b.get("status") or "N/A")
            extra_rows.append(_kv_row(f"BitLocker {b.get('drive', '')}", f"<strong>{_esc(b_st)}</strong> ({_esc(b.get('method') or 'N/A')})"))
    for df_it in del_open:
        if isinstance(df_it, dict):
            df_mb = df_it.get("size_mb", 0)
            extra_rows.append(
                _kv_row(
                    f"Borrado abierto ({df_it.get('proc', 'proc')})",
                    f'{_pill(f"{df_mb} MB", "warn")} <code>{_esc(df_it.get("path") or "")}</code>',
                )
            )
    extra_html = (
        f'<dl class="kv-grid">{"".join(extra_rows)}</dl>'
        if extra_rows
        else f'<div class="clean-state">{svg_icon("check", 15)} <span>Sin saturación de inodos ni archivos eliminados reteniendo espacio.</span></div>'
    )

    errs_html = (
        '<ul class="alert-list">' + "".join(f'<li class="alert-item"><code>{_esc(e)}</code></li>' for e in d_errs[:6]) + "</ul>"
        if d_errs
        else f'<div class="clean-state">{svg_icon("check", 15)} <span>Sin errores de disco o sistema de archivos en los registros recientes.</span></div>'
    )

    return f"""
    <section id="sec-almacenamiento" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("drive", 18)}</span>
                <div>
                    <h2>Almacenamiento y ocupación lógica</h2>
                    <p class="section-desc">Volúmenes, carpetas con mayor consumo, inodos, cifrado y salud del sistema de archivos</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            {_render_limited_banner(stor_audit.get("limited_checks")) or f'<div class="clean-state">{svg_icon("drive", 15)} <span>Volúmenes evaluados: {len(vols)} · Carpetas principales analizadas: {len(heavy)}</span></div>'}
        </div>
        <div class="subsystem-grid">
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("drive", 16)}</span>
                    <h3>Particiones y volúmenes</h3>
                </div>
                {vols_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("inbox", 16)}</span>
                    <h3>Carpetas con mayor uso</h3>
                </div>
                {heavy_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("layers", 16)}</span>
                    <h3>Inodos, cifrado y archivos abiertos</h3>
                </div>
                {extra_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("warn", 16)}</span>
                    <h3>Errores de disco y FS</h3>
                </div>
                {errs_html}
            </div>
        </div>
    </section>
    """


def _render_peripherals_section(periph_audit: Dict[str, Any]) -> str:
    """Renderiza el estado de impresoras, colas, dispositivos USB, audio, cámara y pantallas."""
    if not isinstance(periph_audit, dict) or not periph_audit:
        return ""

    sp_svc = str(periph_audit.get("spooler_service") or "Spooler")
    sp_ok = bool(periph_audit.get("spooler_running", False))
    printers = periph_audit.get("printers") if isinstance(periph_audit.get("printers"), list) else []
    jobs = periph_audit.get("print_jobs") if isinstance(periph_audit.get("print_jobs"), list) else []
    usbs = periph_audit.get("usb_devices") if isinstance(periph_audit.get("usb_devices"), list) else []
    pnp_e = periph_audit.get("pnp_errors") if isinstance(periph_audit.get("pnp_errors"), list) else []
    usb_ke = periph_audit.get("usb_kernel_errors") if isinstance(periph_audit.get("usb_kernel_errors"), list) else []
    aud = periph_audit.get("audio_devices") if isinstance(periph_audit.get("audio_devices"), list) else []
    cams = periph_audit.get("cameras") if isinstance(periph_audit.get("cameras"), list) else []
    disps = periph_audit.get("displays") if isinstance(periph_audit.get("displays"), list) else []

    pr_rows: List[str] = []
    for p in printers:
        if not isinstance(p, dict):
            continue
        st = str(p.get("status") or "Normal")
        tone = "crit" if "error" in st.lower() else ("warn" if "offline" in st.lower() else "ok")
        def_tag = _pill("Predeterminada", "info") if p.get("default") else ""
        pr_rows.append(
            '<li class="entry-item">'
            f'<div><strong>{_esc(p.get("name"))}</strong> {_pill(st, tone)} {def_tag}</div>'
            f'<div class="entry-path">{_copy_code(p.get("port") or "Puerto local")}</div>'
            "</li>"
        )
    pr_html = (
        f'<ul class="entry-list">{"".join(pr_rows)}</ul>'
        if pr_rows
        else f'<div class="clean-state">{svg_icon("info", 15)} <span>No hay impresoras configuradas en el equipo.</span></div>'
    )

    if jobs:
        jb_rows = [
            f'<li class="alert-item"><div class="alert-item-head">{_pill(str(j.get("status") or "Cola"), "warn")} <strong>{_esc(j.get("printer"))}</strong></div>'
            f'<div class="muted">Doc: {_esc(j.get("document"))} (ID: {_esc(j.get("id"))})</div></li>'
            for j in jobs if isinstance(j, dict)
        ]
        jobs_html = f'<ul class="alert-list">{"".join(jb_rows)}</ul>'
    else:
        jobs_html = f'<div class="clean-state">{svg_icon("check", 15)} <span>Cola de impresión despejada (sin trabajos atascados).</span></div>'

    usb_rows: List[str] = []
    for pe in pnp_e:
        if isinstance(pe, dict):
            pe_code = pe.get("code", "?")
            usb_rows.append(
                f'<li class="alert-item"><div class="alert-item-head">{_pill(f"Error PnP {pe_code}", "warn")} <strong>{_esc(pe.get("name"))}</strong></div></li>'
            )
    for ke in usb_ke:
        usb_rows.append(f'<li class="alert-item"><code>{_esc(ke)}</code></li>')
    for u in usbs:
        if isinstance(u, dict):
            usb_rows.append(
                f'<li class="entry-item"><div>{_pill(str(u.get("id") or "USB"), "neutral")} <strong>{_esc(u.get("name"))}</strong></div></li>'
            )
    usb_html = (
        f'<ul class="entry-list">{"".join(usb_rows)}</ul>'
        if usb_rows
        else f'<div class="clean-state">{svg_icon("info", 15)} <span>Sin dispositivos USB adicionales detectados.</span></div>'
    )

    mm_rows = [
        _kv_row("Servicio de impresión", f"<strong>{_esc(sp_svc)}</strong> {_pill('Activo', 'ok') if sp_ok else _pill('Detenido', 'crit' if printers else 'info')}"),
        _kv_row("Audio", ", ".join(_esc(a) for a in aud) if aud else '<span class="muted">Ninguno detectado</span>'),
        _kv_row("Cámaras", ", ".join(_esc(c) for c in cams) if cams else '<span class="muted">Ninguna detectada</span>'),
        _kv_row("Pantallas", ", ".join(_esc(d) for d in disps) if disps else '<span class="muted">Sin datos</span>'),
    ]

    return f"""
    <section id="sec-perifericos" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("printer", 18)}</span>
                <div>
                    <h2>Periféricos, impresión y multimedia</h2>
                    <p class="section-desc">Colas de impresión, dispositivos USB/PnP, audio, cámaras y pantallas conectadas</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(mm_rows)}
            </dl>
            {_render_limited_banner(periph_audit.get("limited_checks"))}
        </div>
        <div class="subsystem-grid">
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("printer", 16)}</span>
                    <h3>Impresoras configuradas</h3>
                </div>
                {pr_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("inbox", 16)}</span>
                    <h3>Cola de impresión</h3>
                </div>
                {jobs_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("usb", 16)}</span>
                    <h3>Dispositivos USB y errores PnP</h3>
                </div>
                {usb_html}
            </div>
        </div>
    </section>
    """


def _render_domain_section(dom_audit: Dict[str, Any]) -> str:
    """Renderiza el estado de dominio corporativo, identidad, NTP, unidades de red, VPN y certificados."""
    if not isinstance(dom_audit, dict) or not dom_audit:
        return ""

    ident = dom_audit.get("identity") if isinstance(dom_audit.get("identity"), dict) else {}
    direc = dom_audit.get("directory") if isinstance(dom_audit.get("directory"), dict) else {}
    tsync = dom_audit.get("time_sync") if isinstance(dom_audit.get("time_sync"), dict) else {}
    proxy = dom_audit.get("proxy") if isinstance(dom_audit.get("proxy"), dict) else {}
    drives = dom_audit.get("mapped_drives") if isinstance(dom_audit.get("mapped_drives"), list) else []
    vpns = dom_audit.get("vpn_connections") if isinstance(dom_audit.get("vpn_connections"), list) else []
    certs = dom_audit.get("expiring_certs") if isinstance(dom_audit.get("expiring_certs"), list) else []

    tmp_p = bool(ident.get("temp_profile", False))
    dom_j = bool(direc.get("domain_joined", False))
    entra_j = bool(direc.get("entra_joined", False))
    ntp_ok = bool(tsync.get("synchronized", False))
    off_s = _safe_float(tsync.get("offset_seconds")) or 0.0

    id_rows = [
        _kv_row("Usuario activo", f"<strong>{_esc(ident.get('username') or 'N/A')}</strong> {_pill('Admin', 'info') if ident.get('is_admin') else _pill('Estándar', 'neutral')}"),
        _kv_row("Perfil local", f"{_copy_code(ident.get('profile_path') or '')} {_pill('PERFIL TEMPORAL', 'crit') if tmp_p else _pill('OK', 'ok')}"),
        _kv_row("Active Directory / Dominio", f"<strong>{_esc(direc.get('domain_name') or 'Workgroup')}</strong> {_pill('Unido', 'ok') if dom_j else _pill('Local', 'neutral')}"),
        _kv_row("Entra ID / Nube", _pill("Unido (SSO/PRT)" if direc.get("sso_prt") else "Unido", "ok") if entra_j else _pill("No unido", "neutral")),
        _kv_row("Reloj y NTP", f"{_pill('Sincronizado', 'ok') if ntp_ok else _pill('Desfasado / Sin sync', 'crit' if dom_j else 'warn')} <span class=\"muted\">Fuente: {_esc(tsync.get('source') or 'N/A')} ({off_s:g}s)</span>"),
        _kv_row("Zona horaria", f"<strong>{_esc(tsync.get('timezone') or 'N/A')}</strong>"),
        _kv_row("Proxy corporativo", f"{_pill('Habilitado', 'info')} {_copy_code(proxy.get('server') or proxy.get('pac_url') or '')}" if proxy.get("enabled") else _pill("Directo (sin proxy)", "ok")),
    ]
    if direc.get("kerberos_principal"):
        k_ok = bool(direc.get("kerberos_valid", False))
        id_rows.append(_kv_row("Ticket Kerberos", f"{_pill('Válido', 'ok') if k_ok else _pill('Expirado/Ausente', 'warn')} <code>{_esc(direc.get('kerberos_principal'))}</code>"))

    if drives:
        drv_items = []
        for d in drives:
            if not isinstance(d, dict):
                continue
            acc = d.get("accessible")
            drv_items.append(
                '<li class="entry-item">'
                f'<div><strong>{_esc(d.get("name"))}</strong> {_pill(str(d.get("fs") or "RED"), "neutral")} {_pill("Accesible", "ok") if acc else _pill("Inaccesible", "warn")}</div>'
                f'<div class="entry-path">{_copy_code(d.get("target") or "")}</div>'
                "</li>"
            )
        drives_html = f'<ul class="entry-list">{"".join(drv_items)}</ul>'
    else:
        drives_html = f'<div class="clean-state">{svg_icon("info", 15)} <span>Sin unidades de red o montajes SMB/NFS mapeados.</span></div>'

    if vpns:
        vpn_items = [
            f'<li class="entry-item"><div><strong>{_esc(v.get("name"))}</strong> {_pill(str(v.get("type") or "VPN"), "neutral")} {_pill(str(v.get("status") or ""), "ok" if "conn" in str(v.get("status", "")).lower() or "activ" in str(v.get("status", "")).lower() else "info")}</div></li>'
            for v in vpns if isinstance(v, dict)
        ]
        vpn_html = f'<ul class="entry-list">{"".join(vpn_items)}</ul>'
    else:
        vpn_html = f'<div class="clean-state">{svg_icon("info", 15)} <span>Sin perfiles ni túneles VPN activos detectados.</span></div>'

    if certs:
        cert_items = []
        for c in certs:
            if not isinstance(c, dict):
                continue
            dl = int(_safe_float(c.get("days_left")) or 0)
            c_tone = "crit" if dl <= 0 else "warn"
            c_lbl = "Vencido" if dl <= 0 else f"Vence en {dl} días"
            cert_items.append(
                '<li class="alert-item">'
                f'<div class="alert-item-head">{_pill(c_lbl, c_tone)} <strong>{_esc(c.get("expires"))}</strong></div>'
                f'<div class="muted">{_esc(c.get("subject"))}</div>'
                "</li>"
            )
        certs_html = f'<ul class="alert-list">{"".join(cert_items)}</ul>'
    else:
        certs_html = f'<div class="clean-state">{svg_icon("check", 15)} <span>Sin certificados personales vencidos o por vencer en los próximos 30 días.</span></div>'

    return f"""
    <section id="sec-dominio" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("users", 18)}</span>
                <div>
                    <h2>Dominio, sesión e identidad corporativa</h2>
                    <p class="section-desc">Active Directory / Entra ID, sincronización NTP, unidades compartidas, VPN, proxy y certificados</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(id_rows)}
            </dl>
            {_render_limited_banner(dom_audit.get("limited_checks"))}
        </div>
        <div class="subsystem-grid">
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("drive", 16)}</span>
                    <h3>Unidades y recursos de red</h3>
                </div>
                {drives_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("shield", 16)}</span>
                    <h3>Conexiones VPN</h3>
                </div>
                {vpn_html}
            </div>
            <div class="subpanel">
                <div class="subpanel-head">
                    <span class="subpanel-icon">{svg_icon("clock", 16)}</span>
                    <h3>Certificados próximos a vencer</h3>
                </div>
                {certs_html}
            </div>
        </div>
    </section>
    """


def _render_switch_section(switch_audit: Dict[str, Any]) -> str:
    """Renderiza el panel técnico dedicado para switches gestionables por consola serial."""
    if not isinstance(switch_audit, dict) or not switch_audit:
        return ""

    category = str(switch_audit.get("category") or "GENERAL").upper()
    category_label = str(switch_audit.get("category_label") or "PROBLEMAS GENERALES")
    support_level = str(switch_audit.get("support_level") or "full").lower()
    support_notice = str(switch_audit.get("support_notice") or "").strip()

    ident = switch_audit.get("identity", {}) if isinstance(switch_audit.get("identity"), dict) else {}
    conn = switch_audit.get("connection", {}) if isinstance(switch_audit.get("connection"), dict) else {}
    health = switch_audit.get("health", {}) if isinstance(switch_audit.get("health"), dict) else {}
    env = health.get("environment", {}) if isinstance(health.get("environment"), dict) else {}
    cpu = health.get("cpu", {}) if isinstance(health.get("cpu"), dict) else {}
    mem = health.get("memory", {}) if isinstance(health.get("memory"), dict) else {}
    poe = switch_audit.get("poe", {}) if isinstance(switch_audit.get("poe"), dict) else {}
    ifaces = switch_audit.get("interfaces", {}) if isinstance(switch_audit.get("interfaces"), dict) else {}
    switching = switch_audit.get("switching", {}) if isinstance(switch_audit.get("switching"), dict) else {}
    logs = switch_audit.get("logging", {}) if isinstance(switch_audit.get("logging"), dict) else {}
    cmd_meta = switch_audit.get("command_meta", {}) if isinstance(switch_audit.get("command_meta"), dict) else {}
    raw_cmds = switch_audit.get("raw_commands", {}) if isinstance(switch_audit.get("raw_commands"), dict) else {}

    priv_pill = (
        _pill("Privilegiado (#)", "ok", "check")
        if conn.get("privileged")
        else _pill("Solo lectura (>)", "warn", "warn")
    )
    support_pill = ""
    if support_level == "partial":
        support_pill = f" {_pill('Soporte parcial', 'info')}"
    elif support_level == "fallback":
        support_pill = f" {_pill('Modo genérico', 'warn')}"

    conn_desc = f"{conn.get('port', '/dev/ttyUSB0')} @ {conn.get('baudrate', 9600)} bps"

    identity_rows = [
        _kv_row("Fabricante / Perfil", f"<strong>{_esc(switch_audit.get('vendor_name') or 'Switch')}</strong>{support_pill}"),
        _kv_row("Diagnóstico", f"<strong>{_esc(category_label)}</strong>"),
        _kv_row("Modelo", f"<strong>{_esc(ident.get('model') or 'No reportado')}</strong>"),
        _kv_row("Número de serie", _copy_code(ident.get("serial_number"))),
        _kv_row("Versión SO", _copy_code(ident.get("os_version"))),
        _kv_row("IP de gestión", _copy_code(ident.get("management_ip"))),
        _kv_row("Tiempo activo (Uptime)", _esc(ident.get("uptime") or "No disponible")),
        _kv_row("Conexión consola", f"<code>{_esc(conn_desc)}</code> {priv_pill}"),
    ]
    if ident.get("reload_reason"):
        identity_rows.append(_kv_row("Último reinicio", _esc(ident["reload_reason"])))

    notice_html = ""
    if support_notice:
        notice_html = (
            f'<div class="clean-state" style="margin-top:0.75rem">'
            f'{svg_icon("info", 16)} <span>{_esc(support_notice)}</span></div>'
        )

    subpanels: List[str] = []

    # --- Subpanel condicional: VLANS Y TRUNKS ---
    vlans = switching.get("vlans", {}) if isinstance(switching.get("vlans"), dict) else {}
    trunks = switching.get("trunks", {}) if isinstance(switching.get("trunks"), dict) else {}
    if category == "VLANS_TRUNKS" or trunks.get("trunks") or trunks.get("missing_on_trunks"):
        trk_blocks: List[str] = []
        nm_events = trunks.get("native_mismatch_events", []) if isinstance(trunks.get("native_mismatch_events"), list) else []
        if nm_events:
            trk_blocks.append(
                '<ul class="alert-list"><li class="alert-item">'
                f'<div class="alert-item-head">{_pill("NATIVE VLAN MISMATCH", "crit", "crit")} '
                f'<strong>{len(nm_events)} evento(s) en syslog</strong></div>'
                f'<div class="alert-item-reason"><code>{_esc(nm_events[0])}</code></div>'
                "</li></ul>"
            )
        suspended = vlans.get("suspended_vlans", []) if isinstance(vlans.get("suspended_vlans"), list) else []
        if suspended:
            s_txt = ", ".join(f"VLAN {v.get('id')} ({v.get('name')})" for v in suspended if isinstance(v, dict))
            trk_blocks.append(f'<div class="sub-block">{_pill("VLANs suspendidas", "warn")} <span>{_esc(s_txt)}</span></div>')

        miss_trk = trunks.get("missing_on_trunks", []) if isinstance(trunks.get("missing_on_trunks"), list) else []
        if miss_trk:
            m_items = [
                f'<li class="entry-item"><div>{_pill("Faltante", "warn")} <strong>VLAN {_esc(m.get("vlan_id"))} ({_esc(m.get("vlan_name"))})</strong> '
                f'<span class="muted">no permitida en: {_esc(", ".join(m.get("trunks", [])))}</span></div></li>'
                for m in miss_trk[:8]
                if isinstance(m, dict)
            ]
            trk_blocks.append(f'<div class="sub-block"><h4>VLANs ausentes en Trunks</h4><ul class="entry-list">{"".join(m_items)}</ul></div>')

        trk_list = trunks.get("trunks", []) if isinstance(trunks.get("trunks"), list) else []
        if trk_list:
            t_items: List[str] = []
            for t in trk_list[:10]:
                if not isinstance(t, dict):
                    continue
                nat_lbl = f"Nativa {t.get('native_vlan', '?')}"
                t_items.append(
                    '<li class="entry-item">'
                    f'<div><strong>{_esc(t.get("port"))}</strong> {_pill(nat_lbl, "info")} '
                    f'<span class="muted">Modo: {_esc(t.get("mode"))} · {_esc(t.get("encapsulation"))}</span></div>'
                    f'<div class="muted">Permitidas: <code>{_esc(t.get("allowed_vlans") or "N/D")}</code></div>'
                    "</li>"
                )
            trk_blocks.append(f'<div class="sub-block"><h4>Enlaces Trunk detectados ({len(trk_list)})</h4><ul class="entry-list">{"".join(t_items)}</ul></div>')

        v1_ports = trunks.get("vlan1_active_ports", []) if isinstance(trunks.get("vlan1_active_ports"), list) else []
        if v1_ports:
            trk_blocks.append(
                f'<div class="sub-block">{_pill("VLAN 1 activa", "warn")} <code>{_esc(", ".join(str(p) for p in v1_ports[:8]))}</code></div>'
            )

        vtp = trunks.get("vtp", {}) if isinstance(trunks.get("vtp"), dict) else {}
        if vtp:
            vtp_txt = f"Modo: {vtp.get('mode', 'N/D')} · Dominio: {vtp.get('domain') or 'N/A'} · Rev: {vtp.get('revision', 0)}"
            trk_blocks.append(f'<div class="sub-block"><h4>Estado VTP</h4><div class="muted">{_esc(vtp_txt)}</div></div>')

        if not trk_blocks:
            trk_blocks.append(
                f'<div class="clean-state">{svg_icon("info", 16)} <span>Sin trunks 802.1Q estructurados capturados.</span></div>'
            )

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("layers", 16)}</span><h3>Trunks y Segmentación VLAN</h3></div>'
            f'{"".join(trk_blocks)}'
            "</div>"
        )

    # --- Subpanel condicional: TABLA MAC Y PORT-SECURITY ---
    mac_tbl = switching.get("mac_table", {}) if isinstance(switching.get("mac_table"), dict) else {}
    l2_sec = switching.get("l2_security", {}) if isinstance(switching.get("l2_security"), dict) else {}
    psec = l2_sec.get("port_security", {}) if isinstance(l2_sec.get("port_security"), dict) else {}
    if category == "MAC_TABLE" or mac_tbl.get("total_macs") or psec.get("secured_ports"):
        mac_blocks: List[str] = []
        mac_rows = [
            _kv_row("MACs aprendidas", f"<strong>{_esc(mac_tbl.get('total_macs', 0))}</strong>"),
            _kv_row(
                "Capacidad tabla CAM",
                f"{_esc(mac_tbl.get('usage_pct'))}% ({_esc(mac_tbl.get('total_macs', 0))}/{_esc(mac_tbl.get('capacity'))})"
                if mac_tbl.get("capacity")
                else "No reportada",
            ),
            _kv_row("Puertos Port-Security", str(len(psec.get("secured_ports", [])))),
            _kv_row("Violaciones Port-Sec", str(psec.get("total_violations", 0))),
        ]
        mac_blocks.append(f'<dl class="kv-grid">{"".join(mac_rows)}</dl>')

        flaps = mac_tbl.get("macflap_events", []) if isinstance(mac_tbl.get("macflap_events"), list) else []
        if flaps:
            f_items = [
                f'<li class="alert-item"><div class="alert-item-head">{_pill("MAC FLAP", "crit", "crit")} <span>Evento de flappeo L2</span></div>'
                f'<div class="alert-item-reason"><code>{_esc(ev)}</code></div></li>'
                for ev in flaps[:4]
            ]
            mac_blocks.append(f'<ul class="alert-list">{"".join(f_items)}</ul>')

        dups = mac_tbl.get("duplicate_macs", []) if isinstance(mac_tbl.get("duplicate_macs"), list) else []
        if dups:
            d_items = [
                f'<li class="alert-item"><div class="alert-item-head">{_pill("MAC DUPLICADA", "crit")} <code>{_esc(d.get("mac"))}</code></div>'
                f'<div class="alert-item-reason">VLAN {_esc(d.get("vlan"))} en puertos: <code>{_esc(", ".join(d.get("ports", [])))}</code></div></li>'
                for d in dups[:5]
                if isinstance(d, dict)
            ]
            mac_blocks.append(f'<ul class="alert-list">{"".join(d_items)}</ul>')

        multi_ports = mac_tbl.get("multi_mac_access_ports", []) if isinstance(mac_tbl.get("multi_mac_access_ports"), list) else []
        if multi_ports:
            mp_items: List[str] = []
            for mp in multi_ports[:6]:
                if not isinstance(mp, dict):
                    continue
                mp_lbl = f"{mp.get('count', 0)} MACs"
                mp_items.append(
                    f'<li class="entry-item"><div>{_pill(mp_lbl, "warn")} <strong>{_esc(mp.get("port"))}</strong> '
                    f'<span class="muted">Posible mini-switch/hub en puerto access</span></div></li>'
                )
            mac_blocks.append(f'<div class="sub-block"><h4>Puertos access con múltiples MACs</h4><ul class="entry-list">{"".join(mp_items)}</ul></div>')

        viol_ports = psec.get("violation_ports", []) if isinstance(psec.get("violation_ports"), list) else []
        if viol_ports:
            vp_items = [
                f'<li class="alert-item"><div class="alert-item-head">{_pill("VIOLACION", "crit")} <strong>{_esc(vp.get("port"))}</strong></div>'
                f'<div class="alert-item-reason">Conteo: {_esc(vp.get("violations"))} · Acción: <code>{_esc(vp.get("action"))}</code></div></li>'
                for vp in viol_ports[:6]
                if isinstance(vp, dict)
            ]
            mac_blocks.append(f'<div class="sub-block"><h4>Violaciones Port-Security</h4><ul class="alert-list">{"".join(vp_items)}</ul></div>')

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("shield", 16)}</span><h3>Tabla MAC y Port-Security</h3></div>'
            f'{"".join(mac_blocks)}'
            "</div>"
        )

    # --- Subpanel condicional: SPANNING TREE Y BUCLES ---
    stp = switching.get("stp", {}) if isinstance(switching.get("stp"), dict) else {}
    if category == "STP" or stp.get("inconsistent_ports") or stp.get("roots"):
        stp_blocks: List[str] = []
        tcn = stp.get("tcn", {}) if isinstance(stp.get("tcn"), dict) else {}
        stp_rows = [
            _kv_row("Modo STP", _esc(stp.get("mode") or "N/D")),
            _kv_row("Puertos Fwd / Blk", f"{_esc(stp.get('forwarding', 0))} / {_esc(stp.get('blocking', 0))}"),
            _kv_row("Cambios TCN máx.", str(tcn.get("max_topology_changes", 0))),
            _kv_row("Último cambio TCN", _esc(tcn.get("most_recent_change") or "Sin registro")),
        ]
        stp_blocks.append(f'<dl class="kv-grid">{"".join(stp_rows)}</dl>')

        inc_ports = stp.get("inconsistent_ports", []) if isinstance(stp.get("inconsistent_ports"), list) else []
        if inc_ports:
            i_items = [
                f'<li class="alert-item"><div class="alert-item-head">{_pill("INCONSISTENTE", "crit", "crit")} <strong>{_esc(ip.get("port"))}</strong></div>'
                f'<div class="alert-item-reason">{_esc(ip.get("vlan"))} — <code>{_esc(ip.get("reason"))}</code></div></li>'
                for ip in inc_ports[:8]
                if isinstance(ip, dict)
            ]
            stp_blocks.append(f'<ul class="alert-list">{"".join(i_items)}</ul>')

        unstable = tcn.get("unstable_vlans", []) if isinstance(tcn.get("unstable_vlans"), list) else []
        if unstable:
            u_items: List[str] = []
            for u in unstable[:6]:
                if not isinstance(u, dict):
                    continue
                tcn_lbl = f"{u.get('topology_changes', 0)} TCN"
                u_items.append(
                    f'<li class="entry-item"><div>{_pill(tcn_lbl, "warn")} <strong>{_esc(u.get("vlan"))}</strong> '
                    f'<span class="muted">Último hace {_esc(u.get("last_change"))} desde <code>{_esc(u.get("last_change_from") or "N/D")}</code></span></div></li>'
                )
            stp_blocks.append(f'<div class="sub-block"><h4>VLANs con inestabilidad TCN</h4><ul class="entry-list">{"".join(u_items)}</ul></div>')

        roots = stp.get("roots", []) if isinstance(stp.get("roots"), list) else []
        if roots:
            r_items: List[str] = []
            for r in roots[:8]:
                if not isinstance(r, dict):
                    continue
                port_lbl = f"Port {r.get('root_port', 'N/D')}"
                role_pill = _pill("ROOT LOCAL", "info") if r.get("is_local_root") else _pill(port_lbl, "ok")
                r_items.append(
                    f'<li class="entry-item"><div><strong>{_esc(r.get("vlan"))}</strong> {role_pill} '
                    f'<span class="muted">ID: <code>{_esc(r.get("priority"))}/{_esc(r.get("root_mac"))}</code> · Costo: {_esc(r.get("cost"))}</span></div></li>'
                )
            stp_blocks.append(f'<div class="sub-block"><h4>Root Bridge por VLAN</h4><ul class="entry-list">{"".join(r_items)}</ul></div>')

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("diagnosis", 16)}</span><h3>Spanning Tree y Bucles L2</h3></div>'
            f'{"".join(stp_blocks)}'
            "</div>"
        )

    # Panel base 1: Puertos err-disabled, errores CRC/FCS y uplinks 10G
    err_dis = ifaces.get("err_disabled", []) if isinstance(ifaces.get("err_disabled"), list) else []
    err_counters = ifaces.get("error_counters", []) if isinstance(ifaces.get("error_counters"), list) else []
    uplinks = ifaces.get("uplinks_10g", []) if isinstance(ifaces.get("uplinks_10g"), list) else []
    hd_ports = ifaces.get("half_duplex_ports", []) if isinstance(ifaces.get("half_duplex_ports"), list) else []

    if category == "GENERAL" or err_dis or err_counters or uplinks or hd_ports:
        iface_blocks: List[str] = []
        if err_dis:
            items = [
                '<li class="alert-item">'
                f'<div class="alert-item-head">{_pill("ERR-DISABLED", "crit", "crit")} '
                f'<strong>{_esc(e.get("port"))}</strong></div>'
                f'<div class="alert-item-reason">Motivo: <code>{_esc(e.get("reason"))}</code></div>'
                "</li>"
                for e in err_dis
                if isinstance(e, dict)
            ]
            iface_blocks.append(f'<ul class="alert-list">{"".join(items)}</ul>')
        else:
            iface_blocks.append(
                f'<div class="clean-state">{svg_icon("check", 16)} <span>Sin puertos bloqueados en estado err-disabled.</span></div>'
            )

        if err_counters:
            err_items: List[str] = []
            for ec in err_counters[:8]:
                if not isinstance(ec, dict):
                    continue
                err_lbl = f"{ec.get('total', 0)} err"
                err_items.append(
                    '<li class="entry-item">'
                    f'<div>{_pill(err_lbl, "warn")} <strong>{_esc(ec.get("port"))}</strong> '
                    f'<span class="muted">FCS/CRC: {_esc(ec.get("fcs", 0))} · Rcv: {_esc(ec.get("rcv", 0))} · Align: {_esc(ec.get("align", 0))}</span></div>'
                    "</li>"
                )
            iface_blocks.append(f'<div class="sub-block"><h4>Errores de trama L1/L2</h4><ul class="entry-list">{"".join(err_items)}</ul></div>')

        if uplinks:
            up_chips = [
                f'<span class="port-chip"><code>{_esc(u.get("port"))}</code> {_esc(u.get("status"))} ({_esc(u.get("speed"))})</span>'
                for u in uplinks
                if isinstance(u, dict)
            ]
            iface_blocks.append(f'<div class="sub-block"><h4>Uplinks 10G / SFP+</h4><div class="chip-wrap">{"".join(up_chips)}</div></div>')

        if hd_ports:
            hd_txt = ", ".join(str(p.get("port", "")) for p in hd_ports if isinstance(p, dict))
            iface_blocks.append(f'<div class="sub-block">{_pill("Half-Duplex", "warn")} <code>{_esc(hd_txt)}</code></div>')

        speed_deg = ifaces.get("speed_degraded_ports", []) if isinstance(ifaces.get("speed_degraded_ports"), list) else []
        if speed_deg:
            sd_txt = ", ".join(
                f"{p.get('port')} ({p.get('speed')})" for p in speed_deg[:6] if isinstance(p, dict)
            )
            sd_tone = "warn" if any(p.get("severity") == "WARN" for p in speed_deg if isinstance(p, dict)) else "info"
            iface_blocks.append(f'<div class="sub-block">{_pill("Velocidad reducida", sd_tone)} <code>{_esc(sd_txt)}</code></div>')

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("globe", 16)}</span><h3>Interfaces y Capa 1/2</h3></div>'
            f'{"".join(iface_blocks)}'
            "</div>"
        )

    # --- Subpanel condicional: ETHERCHANNEL / LACP Y ÓPTICA SFP (DOM) ---
    lag_list = ifaces.get("lag", []) if isinstance(ifaces.get("lag"), list) else []
    transceivers = ifaces.get("transceivers", []) if isinstance(ifaces.get("transceivers"), list) else []
    if category == "INTERFACES" or lag_list or transceivers:
        opt_blocks: List[str] = []
        if lag_list:
            lag_items: List[str] = []
            for ch in lag_list[:8]:
                if not isinstance(ch, dict):
                    continue
                deg = bool(ch.get("degraded"))
                ch_tone = "crit" if ch.get("status") != "up" else ("warn" if deg else "ok")
                ch_badge = _pill("Degradado" if deg else "Activo", ch_tone)
                mem_txt = ", ".join(
                    f"{m.get('port')}({m.get('flag')})"
                    for m in (ch.get("members") or [])
                    if isinstance(m, dict)
                )
                lag_items.append(
                    '<li class="entry-item">'
                    f'<div><strong>{_esc(ch.get("port_channel"))}</strong> {ch_badge} '
                    f'<span class="muted">{_esc(ch.get("protocol"))} ({_esc(ch.get("flags"))})</span></div>'
                    f'<div class="muted">Miembros: <code>{_esc(mem_txt or "Sin miembros")}</code></div>'
                    "</li>"
                )
            opt_blocks.append(f'<div class="sub-block"><h4>EtherChannel / LACP ({len(lag_list)})</h4><ul class="entry-list">{"".join(lag_items)}</ul></div>')
        else:
            opt_blocks.append(
                f'<div class="clean-state">{svg_icon("info", 16)} <span>Sin grupos EtherChannel / LACP activos.</span></div>'
            )

        if transceivers:
            tr_items: List[str] = []
            for tr in transceivers[:10]:
                if not isinstance(tr, dict):
                    continue
                st_tr = str(tr.get("status") or "OK").upper()
                tr_tone = "crit" if st_tr == "CRIT" else ("warn" if st_tr == "WARN" else "ok")
                alerts_txt = " · ".join(str(a) for a in (tr.get("alerts") or [])[:2])
                metrics_txt = (
                    f"Temp: {tr.get('temp_c', '-')}°C · TX: {tr.get('tx_dbm', '-')} dBm · RX: {tr.get('rx_dbm', '-')} dBm"
                )
                tr_items.append(
                    '<li class="entry-item">'
                    f'<div><strong>{_esc(tr.get("port"))}</strong> {_pill(st_tr, tr_tone)} '
                    f'<span class="muted">{_esc(metrics_txt)}</span></div>'
                    + (f'<div class="muted">{_esc(alerts_txt)}</div>' if alerts_txt else "")
                    + "</li>"
                )
            opt_blocks.append(f'<div class="sub-block"><h4>Óptica SFP / SFP+ (DOM)</h4><ul class="entry-list">{"".join(tr_items)}</ul></div>')

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("diagnosis", 16)}</span><h3>EtherChannel / LACP y Óptica SFP</h3></div>'
            f'{"".join(opt_blocks)}'
            "</div>"
        )

    # --- Subpanel condicional: DHCP SNOOPING, DAI Y GESTIÓN L3 ---
    l3_data = switch_audit.get("l3", {}) if isinstance(switch_audit.get("l3"), dict) else {}
    snoop = l2_sec.get("dhcp_snooping", {}) if isinstance(l2_sec.get("dhcp_snooping"), dict) else {}
    dai = l2_sec.get("dai", {}) if isinstance(l2_sec.get("dai"), dict) else {}
    if category == "DHCP_L3" or l3_data or snoop.get("supported") or dai.get("enabled"):
        l3_blocks: List[str] = []
        snoop_stats = snoop.get("stats", {}) if isinstance(snoop.get("stats"), dict) else {}
        arp_data = l3_data.get("arp", {}) if isinstance(l3_data.get("arp"), dict) else {}
        trust_ports = snoop.get("trusted_ports", []) if isinstance(snoop.get("trusted_ports"), list) else []
        snoop_on = bool(snoop.get("enabled"))
        no_trust = snoop_on and bool(snoop.get("operational_vlans") or snoop.get("configured_vlans")) and not trust_ports

        if no_trust:
            l3_blocks.append(
                '<ul class="alert-list"><li class="alert-item">'
                f'<div class="alert-item-head">{_pill("CRITICO", "crit", "crit")} '
                "<strong>DHCP Snooping sin puerto trusted</strong></div>"
                '<div class="alert-item-reason">Las respuestas del servidor DHCP serán descartadas hasta configurar <code>ip dhcp snooping trust</code> en el uplink.</div>'
                "</li></ul>"
            )

        l3_rows = [
            _kv_row("Default Gateway", _copy_code(l3_data.get("default_gateway") or "Sin configurar")),
            _kv_row("DHCP Snooping", "Activo" if snoop_on else "Desactivado"),
            _kv_row("VLANs Snooping", _esc(snoop.get("operational_vlans") or snoop.get("configured_vlans") or "Ninguna")),
            _kv_row("Puertos Trusted", _esc(", ".join(trust_ports) if trust_ports else "Ninguno")),
            _kv_row("Drops DHCP Snooping", str(snoop_stats.get("dropped", 0))),
            _kv_row("Drops DAI (ARP Insp.)", str(dai.get("total_dropped", 0))),
            _kv_row(
                "Entradas ARP",
                f"{_esc(arp_data.get('total_entries', 0))} (incompletas: {_esc(arp_data.get('incomplete_count', 0))})",
            ),
        ]
        l3_blocks.append(f'<dl class="kv-grid">{"".join(l3_rows)}</dl>')

        multi_ip = arp_data.get("multi_ip_macs", []) if isinstance(arp_data.get("multi_ip_macs"), list) else []
        if multi_ip:
            mi_items = [
                f'<li class="entry-item"><div><code>{_esc(m.get("mac"))}</code> — '
                f'<span class="muted">{_esc(", ".join(m.get("ips", [])))}</span></div></li>'
                for m in multi_ip[:6]
                if isinstance(m, dict)
            ]
            l3_blocks.append(f'<div class="sub-block"><h4>MACs con múltiples IPs en ARP</h4><ul class="entry-list">{"".join(mi_items)}</ul></div>')

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("shield", 16)}</span><h3>DHCP Snooping, DAI y Gestión L3</h3></div>'
            f'{"".join(l3_blocks)}'
            "</div>"
        )

    # Panel base 2: PoE (siempre en GENERAL, POE o cuando haya telemetría PoE)
    if category in ("GENERAL", "POE") or poe.get("supported"):
        if poe.get("supported"):
            poe_rows = [
                _kv_row("Presupuesto total", f"<strong>{_esc(poe.get('budget_watts', 'N/D'))} W</strong>"),
                _kv_row("Consumo actual", f"<strong>{_esc(poe.get('used_watts', 'N/D'))} W</strong> ({_esc(poe.get('usage_pct', 0))}%)"),
                _kv_row("Disponible", f"{_esc(poe.get('remaining_watts', 'N/D'))} W"),
                _kv_row("Puertos alimentados", str(poe.get("active_ports", 0))),
            ]
            poe_inner = f'<dl class="kv-grid">{"".join(poe_rows)}</dl>'
            faulty_poe = poe.get("faulty_ports", [])
            if faulty_poe:
                f_items = [
                    f'<li class="alert-item"><div class="alert-item-head">{_pill(str(fp.get("oper", "FAULT")), "crit")} <strong>{_esc(fp.get("port"))}</strong></div></li>'
                    for fp in faulty_poe
                    if isinstance(fp, dict)
                ]
                poe_inner += f'<ul class="alert-list">{"".join(f_items)}</ul>'
            poe_police = poe.get("police", {}) if isinstance(poe.get("police"), dict) else {}
            overdrawn = poe_police.get("overdrawn_ports", []) if isinstance(poe_police.get("overdrawn_ports"), list) else []
            if overdrawn:
                ov_items = [
                    f'<li class="alert-item"><div class="alert-item-head">{_pill("OVERDRAWN", "crit")} <strong>{_esc(op.get("port"))}</strong></div>'
                    f'<div class="alert-item-reason">Consumo: {_esc(op.get("oper_watts"))} W / Límite: {_esc(op.get("cutoff_watts"))} W · Acción: <code>{_esc(op.get("action"))}</code></div></li>'
                    for op in overdrawn[:6]
                    if isinstance(op, dict)
                ]
                poe_inner += f'<div class="sub-block"><h4>Sobreconsumo PoE Police</h4><ul class="alert-list">{"".join(ov_items)}</ul></div>'
            admin_off = poe.get("admin_off_ports", []) if isinstance(poe.get("admin_off_ports"), list) else []
            if admin_off:
                poe_inner += f'<div class="sub-block">{_pill("PoE apagado (off)", "info")} <code>{_esc(", ".join(str(p) for p in admin_off[:8]))}</code></div>'
            powered = poe.get("powered_ports", [])
            if powered:
                p_items = [
                    f'<li class="entry-item"><div><strong>{_esc(pp.get("port"))}</strong> — {_esc(pp.get("watts"))} W <span class="muted">{_esc(pp.get("device"))}</span></div></li>'
                    for pp in powered[:8]
                    if isinstance(pp, dict)
                ]
                poe_inner += f'<div class="sub-block"><h4>Equipos PoE activos</h4><ul class="entry-list">{"".join(p_items)}</ul></div>'
        else:
            poe_inner = f'<div class="clean-state">{svg_icon("info", 16)} <span>Sin telemetría PoE o equipo sin soporte PoE.</span></div>'

        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("battery", 16)}</span><h3>Energía PoE</h3></div>'
            f"{poe_inner}"
            "</div>"
        )

    # Panel base 3: Salud física y recursos (en GENERAL o cuando existan datos de sensores/CPU)
    if category == "GENERAL" or env.get("fan_status") or cpu.get("cpu_5m") is not None:
        health_rows = [
            _kv_row("Ventiladores", _esc(env.get("fan_status") or "N/D")),
            _kv_row(
                "Temperatura",
                f"{_esc(env.get('temperature_c'))} °C ({_esc(env.get('temperature_status') or 'OK')})"
                if env.get("temperature_c") is not None
                else _esc(env.get("temperature_status") or "N/D"),
            ),
            _kv_row("Fuente (PSU)", _esc(env.get("psu_status") or "N/D")),
            _kv_row(
                "CPU (5s / 1m / 5m)",
                f"{_esc(cpu.get('cpu_5s', '-'))}% / {_esc(cpu.get('cpu_1m', '-'))}% / {_esc(cpu.get('cpu_5m', '-'))}%",
            ),
            _kv_row(
                "Memoria RAM",
                f"{_esc(mem.get('usage_pct'))}%" if mem.get("usage_pct") is not None else "N/D",
            ),
        ]
        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("thermometer", 16)}</span><h3>Salud física y recursos</h3></div>'
            f'<dl class="kv-grid">{"".join(health_rows)}</dl>'
            "</div>"
        )

    # Panel base 4: VLANs, Spanning Tree y Vecinos CDP/LLDP (en GENERAL o si hay vecinos)
    neighbors = switching.get("neighbors", []) if isinstance(switching.get("neighbors"), list) else []
    if category == "GENERAL" or neighbors:
        sw_rows = [
            _kv_row("VLANs activas", str(vlans.get("count", 0))),
            _kv_row("Modo STP", _esc(stp.get("mode") or "N/D")),
            _kv_row(
                "Puertos STP",
                f"Fwd: {_esc(stp.get('forwarding', 0))} · Blk: {_esc(stp.get('blocking', 0))} · Activos: {_esc(stp.get('active', 0))}",
            ),
        ]
        sw_inner = f'<dl class="kv-grid">{"".join(sw_rows)}</dl>'
        if neighbors:
            n_items = [
                '<li class="entry-item">'
                f'<div><strong>{_esc(nb.get("device_id"))}</strong> <span class="muted">({_esc(nb.get("platform"))})</span></div>'
                f'<div class="muted">Local: <code>{_esc(nb.get("local_intf"))}</code> → Remoto: <code>{_esc(nb.get("port_id"))}</code></div>'
                "</li>"
                for nb in neighbors[:8]
                if isinstance(nb, dict)
            ]
            sw_inner += f'<div class="sub-block"><h4>Vecinos CDP / LLDP</h4><ul class="entry-list">{"".join(n_items)}</ul></div>'
        subpanels.append(
            '<div class="subpanel">'
            f'<div class="subpanel-head"><span class="subpanel-icon">{svg_icon("layers", 16)}</span><h3>VLANs, STP y Vecinos</h3></div>'
            f"{sw_inner}"
            "</div>"
        )

    # Anexo colapsable de logs críticos y salida cruda
    recent_logs = logs.get("recent_lines", []) if isinstance(logs.get("recent_lines"), list) else []
    logs_html = ""
    if recent_logs:
        logs_blob = "\n".join(str(line) for line in recent_logs)
        logs_html = (
            '<details class="collapsible" style="margin-top:1rem">'
            f'<summary class="collapsible-summary">{svg_icon("terminal", 15)} '
            f'<span>Eventos recientes de Syslog ({len(recent_logs)} líneas)</span></summary>'
            f'<div class="collapsible-body"><pre>{_esc(logs_blob)}</pre></div>'
            "</details>"
        )

    raw_html = ""
    if raw_cmds:
        raw_parts: List[str] = []
        for k, v in raw_cmds.items():
            if not v:
                continue
            meta = cmd_meta.get(k, {}) if isinstance(cmd_meta.get(k), dict) else {}
            badges = ""
            if meta.get("used_fallback"):
                badges += f" {_pill('fallback', 'info')}"
            if meta.get("truncated"):
                badges += f" {_pill('truncado', 'warn')}"
            raw_parts.append(f'<div class="sub-block"><h4>{_copy_code(k)}{badges}</h4><pre>{_esc(v)}</pre></div>')
        if raw_parts:
            raw_html = (
                '<details class="collapsible" style="margin-top:0.75rem">'
                f'<summary class="collapsible-summary">{svg_icon("file-code", 15)} '
                f'<span>Salida CLI capturada ({len(raw_parts)} comandos)</span></summary>'
                f'<div class="collapsible-body">{"".join(raw_parts)}</div>'
                "</details>"
            )

    return f"""
    <section id="sec-switch" class="section">
        <div class="section-head">
            <div class="section-title-group">
                <span class="section-icon">{svg_icon("layers", 18)}</span>
                <div>
                    <h2>Auditoría de Switch — {_esc(category_label)}</h2>
                    <p class="section-desc">Telemetría por consola serial ({_esc(switch_audit.get("vendor_name") or "Switch")})</p>
                </div>
            </div>
        </div>
        <div class="identity-box">
            <dl class="kv-grid kv-two-col">
                {"".join(identity_rows)}
            </dl>
            {notice_html}
        </div>
        <div class="subsystem-grid">
            {"".join(subpanels)}
        </div>
        {logs_html}
        {raw_html}
    </section>
    """


def _render_telemetry_section(telemetry: Dict[str, Any], default_open: bool = False) -> str:
    """Renderiza métricas adicionales de telemetría en un anexo colapsable limpio."""
    if not isinstance(telemetry, dict):
        return ""

    ignored = {"hardware", "hardware_audit", "malware_audit", "osi_network", "osi", "switch_audit"}
    extra_items = [(k, v) for k, v in telemetry.items() if k not in ignored]
    if not extra_items:
        return ""

    rows: List[str] = []
    for k, v in extra_items:
        label = str(k).replace("_", " ").strip().capitalize()
        if isinstance(v, bool):
            val_html = _pill("Sí", "ok") if v else _pill("No", "neutral")
        elif isinstance(v, (dict, list)):
            pretty = json.dumps(v, indent=2, ensure_ascii=False)
            val_html = f"<pre>{_esc(pretty)}</pre>"
        else:
            val_html = _esc(v)
        rows.append(_kv_row(label, val_html))

    open_attr = " open" if default_open else ""
    count = len(extra_items)
    return f"""
    <section id="sec-telemetria" class="section">
        <details class="collapsible"{open_attr}>
            <summary class="collapsible-summary">
                <div class="section-title-group">
                    <span class="section-icon">{svg_icon("terminal", 18)}</span>
                    <div>
                        <h2>Telemetría adicional</h2>
                        <p class="section-desc">{count} campo(s) complementarios reportados por el equipo</p>
                    </div>
                </div>
                <span class="chevron">{svg_icon("chevron", 18)}</span>
            </summary>
            <div class="collapsible-body">
                <dl class="kv-grid kv-two-col">
                    {"".join(rows)}
                </dl>
            </div>
        </details>
    </section>
    """


_BASE_CSS = """
:root {
    --surface-canvas: #F2F4F7;
    --surface-sheet: #FFFFFF;
    --surface-subtle: #E9EEF3;
    --surface-hover: #E1E8F0;
    --border: #D5DCE4;
    --border-strong: #BAC5D2;
    --ink-primary: #111820;
    --ink-secondary: #4B5563;
    --ink-muted: #667384;
    --accent-brand: #1D4ED8;
    --accent-soft: rgba(29, 78, 216, 0.09);

    --ok-ink: #0F766E;
    --ok-bg: #E6F4F1;
    --ok-border: #99D5C9;

    --warn-ink: #B45309;
    --warn-bg: #FEF3C7;
    --warn-border: #F5C26B;

    --crit-ink: #B91C1C;
    --crit-bg: #FEE2E2;
    --crit-border: #F5A3A3;

    --info-ink: #1D4ED8;
    --info-bg: #E8F0FE;
    --info-border: #B3CBF9;

    --neutral-ink: #334155;
    --neutral-bg: #EDF1F6;
    --neutral-border: #D5DCE4;

    --font-sans: "Inter", "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    --font-mono: "JetBrains Mono", "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --radius-sm: 6px;
    --radius-md: 10px;
    --radius-lg: 14px;
}

[data-theme="dark"] {
    --surface-canvas: #12161B;
    --surface-sheet: #1A2028;
    --surface-subtle: #232B35;
    --surface-hover: #2B3542;
    --border: #2C3643;
    --border-strong: #3E4B5B;
    --ink-primary: #EDF1F5;
    --ink-secondary: #A6B2C1;
    --ink-muted: #7F8C9D;
    --accent-brand: #60A5FA;
    --accent-soft: rgba(96, 165, 250, 0.13);

    --ok-ink: #5EEAD4;
    --ok-bg: rgba(20, 184, 166, 0.14);
    --ok-border: rgba(94, 234, 212, 0.30);

    --warn-ink: #FCD34D;
    --warn-bg: rgba(245, 158, 11, 0.14);
    --warn-border: rgba(252, 211, 77, 0.30);

    --crit-ink: #FCA5A5;
    --crit-bg: rgba(239, 68, 68, 0.16);
    --crit-border: rgba(252, 165, 165, 0.32);

    --info-ink: #93C5FD;
    --info-bg: rgba(59, 130, 246, 0.15);
    --info-border: rgba(147, 197, 253, 0.30);

    --neutral-ink: #CBD5E1;
    --neutral-bg: #252E39;
    --neutral-border: #364252;
}

*, *::before, *::after {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

html {
    scroll-behavior: smooth;
    -webkit-text-size-adjust: 100%;
}

body {
    background: var(--surface-canvas);
    color: var(--ink-primary);
    font-family: var(--font-sans);
    font-size: 15px;
    line-height: 1.55;
    font-variant-numeric: tabular-nums;
    min-height: 100vh;
}

a {
    color: var(--accent-brand);
    text-decoration: none;
}

a:hover {
    text-decoration: underline;
}

:focus-visible {
    outline: 2px solid var(--accent-brand);
    outline-offset: 2px;
}

.icon {
    flex-shrink: 0;
    display: inline-block;
    vertical-align: middle;
}

/* Barra superior utilitaria */
.topbar {
    background: var(--surface-sheet);
    border-bottom: 1px solid var(--border);
    position: relative;
    z-index: 20;
}

.topbar-inner {
    max-width: 920px;
    margin: 0 auto;
    padding: 0.7rem 1rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    flex-wrap: wrap;
}

.brand {
    display: inline-flex;
    align-items: center;
    gap: 0.55rem;
    color: var(--ink-primary);
    font-weight: 700;
    font-size: 0.95rem;
    letter-spacing: -0.01em;
}

.brand:hover {
    text-decoration: none;
}

.brand-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 30px;
    height: 30px;
    border-radius: 8px;
    background: var(--accent-soft);
    color: var(--accent-brand);
}

.brand-sep {
    color: var(--border-strong);
    font-weight: 400;
}

.report-ref {
    font-family: var(--font-mono);
    font-size: 0.82rem;
    font-weight: 500;
    color: var(--ink-secondary);
}

.topbar-actions {
    display: flex;
    align-items: center;
    gap: 0.45rem;
    flex-wrap: wrap;
}

.tool-btn {
    display: inline-flex;
    align-items: center;
    gap: 0.38rem;
    padding: 0.4rem 0.7rem;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-sheet);
    color: var(--ink-primary);
    font-family: var(--font-sans);
    font-size: 0.82rem;
    font-weight: 500;
    cursor: pointer;
    transition: background 140ms ease, border-color 140ms ease;
    text-decoration: none;
}

.tool-btn:hover {
    background: var(--surface-subtle);
    border-color: var(--border-strong);
    text-decoration: none;
}

.tool-btn-primary {
    background: var(--accent-brand);
    border-color: var(--accent-brand);
    color: #FFFFFF;
}

.tool-btn-primary:hover {
    filter: brightness(1.06);
    background: var(--accent-brand);
    border-color: var(--accent-brand);
}

/* Contenedor principal */
.page {
    max-width: 920px;
    margin: 0 auto;
    padding: 1.25rem 1rem 3rem;
}

/* Hero / Veredicto principal */
.hero {
    background: var(--surface-sheet);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 1.35rem 1.35rem 1.25rem;
    margin-bottom: 1rem;
}

.hero-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 0.9rem;
    flex-wrap: wrap;
}

.hero-host {
    font-size: clamp(1.4rem, 3.8vw, 1.95rem);
    font-weight: 700;
    letter-spacing: -0.025em;
    line-height: 1.18;
    color: var(--ink-primary);
    overflow-wrap: anywhere;
}

.hero-facts {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem 1.35rem;
    margin-top: 0.75rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--border);
    font-size: 0.86rem;
    color: var(--ink-secondary);
}

.hero-fact {
    display: inline-flex;
    align-items: baseline;
    gap: 0.4rem;
}

.hero-fact-label {
    color: var(--ink-muted);
    font-size: 0.8rem;
}

.hero-fact strong {
    color: var(--ink-primary);
    font-weight: 600;
}

/* Sello de estado principal */
.verdict-stamp {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    padding: 0.42rem 0.8rem;
    border-radius: 999px;
    font-size: 0.86rem;
    font-weight: 600;
    border: 1px solid transparent;
    white-space: nowrap;
}

.verdict-ok { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-border); }
.verdict-warn { background: var(--warn-bg); color: var(--warn-ink); border-color: var(--warn-border); }
.verdict-crit { background: var(--crit-bg); color: var(--crit-ink); border-color: var(--crit-border); }
.verdict-info { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-border); }

/* Franja de signos vitales */
.vitals-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 0.75rem;
    margin-top: 1.05rem;
}

.vital-tile {
    background: var(--surface-canvas);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 0.8rem 0.9rem;
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
}

.vital-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
}

.vital-label {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.82rem;
    font-weight: 500;
    color: var(--ink-secondary);
}

.vital-num {
    font-size: 1.08rem;
    font-weight: 700;
}

.vital-primary {
    font-size: 1.02rem;
    font-weight: 600;
    color: var(--ink-primary);
    overflow-wrap: anywhere;
}

.vital-code {
    font-family: var(--font-mono);
    font-size: 0.95rem;
    font-weight: 600;
    background: transparent;
    padding: 0;
}

.vital-score {
    font-size: 1.15rem;
    font-weight: 700;
}

.vital-unit {
    font-size: 0.8rem;
    font-weight: 400;
    color: var(--ink-secondary);
}

.vital-sub {
    font-size: 0.78rem;
    color: var(--ink-muted);
    line-height: 1.35;
}

/* Navegación rápida pegajosa */
.section-nav {
    position: sticky;
    top: 0;
    z-index: 15;
    background: var(--surface-canvas);
    padding: 0.55rem 0;
    margin-bottom: 0.85rem;
    border-bottom: 1px solid var(--border);
}

.section-nav-inner {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    overflow-x: auto;
    scrollbar-width: none;
    padding-bottom: 2px;
}

.section-nav-inner::-webkit-scrollbar {
    display: none;
}

.nav-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    padding: 0.42rem 0.8rem;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--surface-sheet);
    color: var(--ink-secondary);
    font-size: 0.84rem;
    font-weight: 500;
    white-space: nowrap;
    transition: color 140ms ease, border-color 140ms ease, background 140ms ease;
}

.nav-pill:hover {
    color: var(--ink-primary);
    border-color: var(--border-strong);
    text-decoration: none;
}

.nav-pill.is-active {
    background: var(--accent-soft);
    border-color: var(--accent-brand);
    color: var(--accent-brand);
    font-weight: 600;
}

/* Secciones principales */
.section {
    background: var(--surface-sheet);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 1.3rem 1.35rem;
    margin-bottom: 1rem;
    scroll-margin-top: 3.8rem;
}

.section-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 0.75rem;
    margin-bottom: 1.05rem;
    padding-bottom: 0.8rem;
    border-bottom: 1px solid var(--border);
}

.section-title-group {
    display: flex;
    align-items: flex-start;
    gap: 0.7rem;
}

.section-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    border-radius: 8px;
    background: var(--surface-subtle);
    color: var(--ink-primary);
    flex-shrink: 0;
    margin-top: 1px;
}

.section h2 {
    font-size: 1.08rem;
    font-weight: 700;
    letter-spacing: -0.015em;
    color: var(--ink-primary);
    line-height: 1.3;
}

.section-desc {
    font-size: 0.84rem;
    color: var(--ink-secondary);
    margin-top: 0.15rem;
}

.section h3 {
    font-size: 0.94rem;
    font-weight: 600;
    color: var(--ink-primary);
    line-height: 1.35;
}

.section h4 {
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--ink-secondary);
    margin-bottom: 0.5rem;
}

/* Sección de Diagnóstico */
.diagnosis-section {
    border-left: 4px solid var(--accent-brand);
}
.diagnosis-ok { border-left-color: var(--ok-ink); }
.diagnosis-warn { border-left-color: var(--warn-ink); }
.diagnosis-crit { border-left-color: var(--crit-ink); }

.diagnosis-summary {
    font-size: 0.97rem;
    line-height: 1.65;
    color: var(--ink-primary);
    max-width: 70ch;
    margin-bottom: 1.15rem;
}

.diagnosis-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 1.15rem;
    padding-top: 0.95rem;
    border-top: 1px solid var(--border);
}

.diagnosis-col h3 {
    margin-bottom: 0.65rem;
}

.finding-list, .step-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
}

.finding-list li, .step-list li {
    display: flex;
    align-items: flex-start;
    gap: 0.6rem;
    font-size: 0.9rem;
    line-height: 1.5;
    color: var(--ink-primary);
}

.list-icon {
    margin-top: 2px;
    flex-shrink: 0;
}

.step-num {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 22px;
    height: 22px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--accent-brand);
    font-size: 0.76rem;
    font-weight: 700;
    margin-top: 1px;
    flex-shrink: 0;
}

/* Escalera OSI */
.osi-ladder {
    display: flex;
    flex-direction: column;
}

.osi-layer {
    display: grid;
    grid-template-columns: 54px 1fr;
    gap: 0.85rem;
}

.osi-rail {
    display: flex;
    flex-direction: column;
    align-items: center;
}

.osi-tag {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 48px;
    height: 28px;
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: 0.78rem;
    font-weight: 700;
    border: 1px solid var(--neutral-border);
    background: var(--neutral-bg);
    color: var(--neutral-ink);
    flex-shrink: 0;
}

.osi-line {
    width: 2px;
    flex: 1;
    min-height: 14px;
    background: var(--border);
    margin: 4px 0;
}

.osi-layer:last-child .osi-line {
    display: none;
}

.osi-ok .osi-tag { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-border); }
.osi-ok .osi-line { background: var(--ok-border); }

.osi-warn .osi-tag { background: var(--warn-bg); color: var(--warn-ink); border-color: var(--warn-border); }
.osi-warn .osi-line { background: var(--warn-border); }

.osi-crit .osi-tag { background: var(--crit-bg); color: var(--crit-ink); border-color: var(--crit-border); }
.osi-crit .osi-line { background: var(--crit-border); }

.osi-body {
    padding-bottom: 1.15rem;
    margin-bottom: 0.35rem;
    border-bottom: 1px solid var(--border);
    min-width: 0;
}

.osi-layer:last-child .osi-body {
    padding-bottom: 0;
    margin-bottom: 0;
    border-bottom: none;
}

.osi-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.6rem;
    flex-wrap: wrap;
    margin-bottom: 0.6rem;
}

.hop-trail {
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
}

.hop-chip {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.16rem 0.48rem;
    border-radius: var(--radius-sm);
    background: var(--surface-subtle);
    font-family: var(--font-mono);
    font-size: 0.78rem;
    color: var(--ink-primary);
}

.hop-chip b {
    color: var(--ink-muted);
    font-weight: 600;
}

/* Rejillas de clave-valor */
.kv-grid {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
}

.kv-two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 0.65rem 1.5rem;
}

.kv-row {
    display: grid;
    grid-template-columns: minmax(118px, 38%) 1fr;
    gap: 0.35rem 0.85rem;
    align-items: baseline;
    font-size: 0.88rem;
    min-width: 0;
}

.kv-key {
    color: var(--ink-secondary);
    font-weight: 500;
    line-height: 1.45;
}

.kv-val {
    color: var(--ink-primary);
    min-width: 0;
    overflow-wrap: anywhere;
    line-height: 1.45;
}

/* Identidad y subpaneles */
.identity-box {
    background: var(--surface-canvas);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 0.95rem 1.05rem;
    margin-bottom: 1rem;
}

.subsystem-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
    gap: 0.9rem;
}

.subpanel {
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 1rem 1.05rem;
    background: var(--surface-sheet);
    min-width: 0;
}

.subpanel-head {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.8rem;
    padding-bottom: 0.55rem;
    border-bottom: 1px solid var(--border);
}

.subpanel-icon {
    color: var(--ink-secondary);
    display: inline-flex;
}

/* Medidores */
.meter {
    width: 100%;
    height: 7px;
    background: var(--surface-subtle);
    border-radius: 999px;
    overflow: hidden;
}

.meter-fill {
    display: block;
    height: 100%;
    border-radius: 999px;
}

.meter-ok { background: var(--ok-ink); }
.meter-warn { background: var(--warn-ink); }
.meter-crit { background: var(--crit-ink); }
.meter-brand { background: var(--accent-brand); }
.meter-neutral { background: var(--ink-muted); }

.bar-value {
    display: flex;
    align-items: center;
    gap: 0.65rem;
}

.bar-value .meter {
    flex: 1;
    min-width: 80px;
}

.inline-meter {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
}

/* Discos y volúmenes */
.drive-list, .compact-list, .alert-list, .entry-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
}

.drive-item {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 0.6rem;
    padding: 0.6rem 0.75rem;
    border-radius: var(--radius-sm);
    background: var(--surface-canvas);
    border: 1px solid var(--border);
    font-size: 0.86rem;
}

.volume-list {
    display: flex;
    flex-direction: column;
    gap: 0.7rem;
    margin-top: 0.75rem;
}

.volume-row {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
}

.volume-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
    font-size: 0.86rem;
}

.volume-sub {
    font-size: 0.78rem;
    color: var(--ink-muted);
}

/* Seguridad: estados limpios y alertas */
.clean-state {
    display: flex;
    align-items: flex-start;
    gap: 0.5rem;
    padding: 0.7rem 0.8rem;
    border-radius: var(--radius-sm);
    background: var(--ok-bg);
    color: var(--ok-ink);
    font-size: 0.86rem;
    line-height: 1.45;
}

.alert-item {
    padding: 0.7rem 0.85rem;
    border-radius: var(--radius-sm);
    background: var(--crit-bg);
    border: 1px solid var(--crit-border);
    font-size: 0.86rem;
}

.alert-item-head {
    display: flex;
    align-items: center;
    gap: 0.45rem;
    flex-wrap: wrap;
    margin-bottom: 0.35rem;
}

.alert-item-path {
    margin-bottom: 0.3rem;
}

.alert-item-reason {
    color: var(--crit-ink);
    font-size: 0.82rem;
    font-weight: 500;
}

.entry-item {
    padding: 0.55rem 0.7rem;
    border-radius: var(--radius-sm);
    background: var(--surface-canvas);
    border: 1px solid var(--border);
    font-size: 0.85rem;
}

.entry-path {
    margin-top: 0.3rem;
}

.sub-block {
    margin-top: 0.85rem;
    padding-top: 0.75rem;
    border-top: 1px solid var(--border);
}

.chip-wrap {
    display: flex;
    flex-wrap: wrap;
    gap: 0.38rem;
}

.port-chip {
    display: inline-flex;
    align-items: center;
    gap: 0.25rem;
    padding: 0.18rem 0.5rem;
    border-radius: var(--radius-sm);
    background: var(--surface-subtle);
    font-size: 0.8rem;
    color: var(--ink-secondary);
}

/* Callout de alerta */
.callout {
    display: flex;
    align-items: flex-start;
    gap: 0.7rem;
    padding: 0.85rem 1rem;
    border-radius: var(--radius-md);
    margin-bottom: 1rem;
    font-size: 0.88rem;
}

.callout-warn {
    background: var(--warn-bg);
    border: 1px solid var(--warn-border);
    color: var(--warn-ink);
}

.callout p {
    margin-top: 0.2rem;
    color: var(--ink-primary);
    font-size: 0.85rem;
}

/* Insignias y tonos */
.pill {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.14rem 0.52rem;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 600;
    line-height: 1.4;
    border: 1px solid transparent;
    white-space: nowrap;
}

.pill-ok { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-border); }
.pill-warn { background: var(--warn-bg); color: var(--warn-ink); border-color: var(--warn-border); }
.pill-crit { background: var(--crit-bg); color: var(--crit-ink); border-color: var(--crit-border); }
.pill-info { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-border); }
.pill-neutral { background: var(--neutral-bg); color: var(--neutral-ink); border-color: var(--neutral-border); }

.tone-ok { color: var(--ok-ink); }
.tone-warn { color: var(--warn-ink); }
.tone-crit { color: var(--crit-ink); }
.tone-info { color: var(--info-ink); }
.muted { color: var(--ink-muted); font-size: 0.84em; }

/* Código y copia en un clic */
code {
    font-family: var(--font-mono);
    font-size: 0.82em;
    background: var(--surface-subtle);
    color: var(--ink-primary);
    padding: 0.12rem 0.38rem;
    border-radius: 4px;
    overflow-wrap: anywhere;
}

.code-copy {
    display: inline-flex;
    align-items: center;
    gap: 0.32rem;
    padding: 0.12rem 0.42rem;
    border-radius: 5px;
    border: 1px solid transparent;
    background: var(--surface-subtle);
    color: var(--ink-primary);
    font-family: var(--font-mono);
    font-size: 0.8rem;
    cursor: pointer;
    max-width: 100%;
    text-align: left;
    transition: border-color 140ms ease, background 140ms ease;
}

.code-copy code {
    background: transparent;
    padding: 0;
    font-size: inherit;
}

.code-copy:hover {
    border-color: var(--border-strong);
    background: var(--surface-hover);
}

.copy-glyph {
    color: var(--ink-muted);
    display: inline-flex;
    flex-shrink: 0;
}

.code-copy.copied {
    border-color: var(--ok-border);
    background: var(--ok-bg);
    color: var(--ok-ink);
}

.code-copy.copied .copy-glyph {
    color: var(--ok-ink);
}

pre {
    background: var(--surface-canvas);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 0.7rem 0.8rem;
    overflow-x: auto;
    font-family: var(--font-mono);
    font-size: 0.78rem;
    line-height: 1.5;
    color: var(--ink-primary);
}

/* Colapsable nativo */
.collapsible-summary {
    list-style: none;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
}

.collapsible-summary::-webkit-details-marker {
    display: none;
}

.collapsible .chevron {
    color: var(--ink-muted);
    transition: transform 160ms ease;
}

.collapsible[open] .chevron {
    transform: rotate(180deg);
}

.collapsible-body {
    margin-top: 1rem;
    padding-top: 0.9rem;
    border-top: 1px solid var(--border);
}

/* Lista de informes (índice) y estado vacío / 404 */
.report-list {
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
}

.report-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.9rem;
    padding: 0.95rem 1.05rem;
    border-radius: var(--radius-md);
    border: 1px solid var(--border);
    background: var(--surface-sheet);
    color: var(--ink-primary);
    transition: border-color 140ms ease, background 140ms ease;
}

.report-row:hover {
    border-color: var(--accent-brand);
    background: var(--surface-canvas);
    text-decoration: none;
}

.report-row-title {
    font-weight: 600;
    font-size: 0.98rem;
}

.report-row-meta {
    font-size: 0.82rem;
    color: var(--ink-secondary);
    margin-top: 0.2rem;
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem 1rem;
}

.empty-panel {
    background: var(--surface-sheet);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 2rem 1.5rem;
    max-width: 560px;
    margin: 2rem auto;
}

.empty-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 44px;
    height: 44px;
    border-radius: 10px;
    background: var(--surface-subtle);
    color: var(--ink-secondary);
    margin-bottom: 1rem;
}

.empty-panel h1 {
    font-size: 1.25rem;
    font-weight: 700;
    margin-bottom: 0.5rem;
}

.empty-panel p {
    color: var(--ink-secondary);
    font-size: 0.92rem;
    line-height: 1.6;
    margin-bottom: 1.15rem;
}

.empty-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.6rem;
}

/* Pie de página */
.footer {
    margin-top: 1.75rem;
    padding-top: 1rem;
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.5rem;
    font-size: 0.8rem;
    color: var(--ink-muted);
}

/* Aviso flotante de copia */
.toast {
    position: fixed;
    bottom: 1.25rem;
    right: 1.25rem;
    background: var(--ink-primary);
    color: var(--surface-sheet);
    padding: 0.55rem 0.9rem;
    border-radius: var(--radius-sm);
    font-size: 0.84rem;
    font-weight: 500;
    opacity: 0;
    pointer-events: none;
    transform: translateY(6px);
    transition: opacity 150ms ease, transform 150ms ease;
    z-index: 50;
}

.toast.show {
    opacity: 1;
    transform: translateY(0);
}

/* Adaptación móvil */
@media (max-width: 600px) {
    .page { padding: 0.85rem 0.75rem 2.5rem; }
    .hero, .section { padding: 1rem 0.95rem; }
    .kv-row { grid-template-columns: 1fr; gap: 0.15rem; }
    .osi-layer { grid-template-columns: 42px 1fr; gap: 0.6rem; }
    .osi-tag { width: 40px; height: 26px; font-size: 0.74rem; }
    .topbar-inner { padding: 0.6rem 0.75rem; }
    .btn-label-sm { display: none; }
}

/* Respetar preferencia de movimiento reducido */
@media (prefers-reduced-motion: reduce) {
    html { scroll-behavior: auto; }
    *, *::before, *::after { transition: none !important; animation: none !important; }
}

/* Impresión y exportación a PDF */
@media print {
    :root, [data-theme="dark"] {
        --surface-canvas: #FFFFFF;
        --surface-sheet: #FFFFFF;
        --surface-subtle: #F3F4F6;
        --border: #D1D5DB;
        --ink-primary: #000000;
        --ink-secondary: #374151;
        --ink-muted: #4B5563;
    }
    body { background: #FFFFFF; font-size: 11pt; }
    .topbar-actions, .section-nav, .toast, .copy-glyph { display: none !important; }
    .page { max-width: 100%; padding: 0.5rem 0; }
    .hero, .section, .subpanel { break-inside: avoid; box-shadow: none; }
    .code-copy { border: none; background: transparent; padding: 0; }
}
"""

_THEME_INIT_JS = """
(function(){
  try {
    var saved = localStorage.getItem('rei-theme');
    if (saved === 'dark' || saved === 'light') {
      document.documentElement.setAttribute('data-theme', saved);
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      document.documentElement.setAttribute('data-theme', 'dark');
    }
  } catch (e) {}
})();
"""

_INTERACTION_JS = """
(function(){
  var themeBtn = document.getElementById('theme-toggle');
  function syncThemeBtn() {
    if (!themeBtn) return;
    var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    var lbl = themeBtn.querySelector('.theme-label');
    var sun = themeBtn.querySelector('.ico-sun');
    var moon = themeBtn.querySelector('.ico-moon');
    if (lbl) lbl.textContent = isDark ? 'Claro' : 'Oscuro';
    if (sun) sun.style.display = isDark ? 'inline-flex' : 'none';
    if (moon) moon.style.display = isDark ? 'none' : 'inline-flex';
  }
  syncThemeBtn();
  if (themeBtn) {
    themeBtn.addEventListener('click', function(){
      var next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem('rei-theme', next); } catch (e) {}
      syncThemeBtn();
    });
  }

  var toast = document.getElementById('copy-toast');
  var toastTimer = null;
  function showToast(msg) {
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ toast.classList.remove('show'); }, 1800);
  }

  function copyValue(text, btn) {
    function markDone() {
      btn.classList.add('copied');
      showToast('Copiado al portapapeles');
      setTimeout(function(){ btn.classList.remove('copied'); }, 1400);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markDone).catch(function(){ fallbackCopy(text, markDone); });
    } else {
      fallbackCopy(text, markDone);
    }
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); done(); } catch (e) {}
    document.body.removeChild(ta);
  }

  document.addEventListener('click', function(ev){
    var target = ev.target.closest ? ev.target.closest('[data-copy]') : null;
    if (target) {
      copyValue(target.getAttribute('data-copy') || '', target);
    }
  });

  var printBtn = document.getElementById('print-btn');
  if (printBtn) {
    printBtn.addEventListener('click', function(){
      document.querySelectorAll('details.collapsible').forEach(function(d){ d.open = true; });
      window.print();
    });
  }

  var navLinks = Array.prototype.slice.call(document.querySelectorAll('.nav-pill'));
  if (navLinks.length && 'IntersectionObserver' in window) {
    var byId = {};
    navLinks.forEach(function(a){
      var id = (a.getAttribute('href') || '').replace(/^#/, '');
      if (id) byId[id] = a;
    });
    var observer = new IntersectionObserver(function(entries){
      entries.forEach(function(entry){
        if (entry.isIntersecting && byId[entry.target.id]) {
          navLinks.forEach(function(a){ a.classList.remove('is-active'); });
          byId[entry.target.id].classList.add('is-active');
        }
      });
    }, { rootMargin: '-18% 0px -68% 0px', threshold: 0 });
    Object.keys(byId).forEach(function(id){
      var el = document.getElementById(id);
      if (el) observer.observe(el);
    });
  }
})();
"""


def _render_topbar(report_id: Optional[str] = None, show_report_actions: bool = False) -> str:
    """Renderiza la barra superior común con identidad REI y controles."""
    ref_html = (
        f'<span class="brand-sep">/</span><span class="report-ref">#{_esc(report_id)}</span>'
        if report_id
        else ""
    )
    report_actions = ""
    if show_report_actions and report_id:
        report_actions = (
            f'<a class="tool-btn" href="/api/v1/report/{_esc(report_id)}" target="_blank" rel="noopener">'
            f'{svg_icon("file-code", 15)}<span class="btn-label-sm">JSON</span></a>'
            '<button type="button" id="print-btn" class="tool-btn">'
            f'{svg_icon("printer", 15)}<span class="btn-label-sm">Imprimir</span></button>'
        )

    theme_btn = (
        '<button type="button" id="theme-toggle" class="tool-btn" aria-label="Cambiar tema visual">'
        f'<span class="ico-sun" style="display:none">{svg_icon("sun", 15)}</span>'
        f'<span class="ico-moon">{svg_icon("moon", 15)}</span>'
        '<span class="theme-label">Oscuro</span>'
        "</button>"
    )

    return f"""
    <header class="topbar">
        <div class="topbar-inner">
            <a class="brand" href="/">
                <span class="brand-mark">{svg_icon("brand", 18)}</span>
                <span>REI Diagnóstico</span>
                {ref_html}
            </a>
            <div class="topbar-actions">
                {report_actions}
                {theme_btn}
            </div>
        </div>
    </header>
    """


def render_report_html(report: Any) -> str:
    """Renderiza el informe completo de diagnóstico REI en HTML autocontenido."""
    dt_str = _format_timestamp(getattr(report, "created_at", 0.0) or 0.0)
    status_tone, status_label, status_icon = _status_meta(getattr(report, "overall_status", "OK"))

    hw = _extract_section_dict(report, "hardware", "hardware")
    hw_audit = _extract_section_dict(report, "hardware_audit", "hardware_audit")
    malware_audit = _extract_section_dict(report, "malware_audit", "malware_audit")
    osi = _extract_section_dict(report, "osi_network", "osi_network", "osi")
    perf_audit = _extract_section_dict(report, "performance_audit", "performance_audit")
    stab_audit = _extract_section_dict(report, "stability_audit", "stability_audit")
    stor_audit = _extract_section_dict(report, "storage_audit", "storage_audit")
    periph_audit = _extract_section_dict(report, "peripherals_audit", "peripherals_audit")
    dom_audit = _extract_section_dict(report, "domain_audit", "domain_audit")
    switch_audit = _extract_section_dict(report, "switch_audit", "switch_audit")
    telemetry = getattr(report, "telemetry", {}) if isinstance(getattr(report, "telemetry", {}), dict) else {}
    ai_analysis = getattr(report, "ai_analysis", None)

    ai_html = _render_ai_section(ai_analysis, getattr(report, "overall_status", "OK"))
    switch_html = _render_switch_section(switch_audit)
    perf_html = _render_performance_section(perf_audit)
    stab_html = _render_stability_section(stab_audit)
    stor_html = _render_storage_section(stor_audit)
    periph_html = _render_peripherals_section(periph_audit)
    dom_html = _render_domain_section(dom_audit)
    osi_html = _render_osi_section(osi)
    hw_html = _render_hardware_section(hw, hw_audit, getattr(report, "os_type", "Desconocido"))
    sec_html = _render_security_section(malware_audit)

    has_structured = any(
        (ai_html, switch_html, perf_html, stab_html, stor_html, periph_html, dom_html, osi_html, hw_html, sec_html)
    )
    telemetry_html = _render_telemetry_section(telemetry, default_open=not has_structured)

    # Navegación rápida solo para las secciones presentes
    nav_items: List[Tuple[str, str, str]] = []
    if ai_html:
        nav_items.append(("sec-diagnostico", "Diagnóstico", "diagnosis"))
    if switch_html:
        nav_items.append(("sec-switch", "Switch", "layers"))
    if perf_html:
        nav_items.append(("sec-rendimiento", "Rendimiento", "gauge"))
    if stab_html:
        nav_items.append(("sec-estabilidad", "Estabilidad", "diagnosis"))
    if stor_html:
        nav_items.append(("sec-almacenamiento", "Almacenamiento", "drive"))
    if periph_html:
        nav_items.append(("sec-perifericos", "Periféricos", "printer"))
    if dom_html:
        nav_items.append(("sec-dominio", "Dominio", "users"))
    if osi_html:
        nav_items.append(("sec-red", "Red OSI", "layers"))
    if hw_html:
        nav_items.append(("sec-hardware", "Hardware", "cpu"))
    if sec_html:
        nav_items.append(("sec-seguridad", "Seguridad", "shield"))
    if telemetry_html:
        nav_items.append(("sec-telemetria", "Telemetría", "terminal"))

    nav_html = ""
    if len(nav_items) > 1:
        pills = "".join(
            f'<a class="nav-pill{" is-active" if idx == 0 else ""}" href="#{sec_id}">'
            f"{svg_icon(icon_name, 14)}<span>{_esc(label)}</span></a>"
            for idx, (sec_id, label, icon_name) in enumerate(nav_items)
        )
        nav_html = f'<nav class="section-nav" aria-label="Secciones del informe"><div class="section-nav-inner">{pills}</div></nav>'

    # Signos vitales
    vital_tiles = _build_vitals(
        hw_audit,
        osi,
        malware_audit,
        telemetry,
        switch_audit=switch_audit,
        performance_audit=perf_audit,
        stability_audit=stab_audit,
        storage_audit=stor_audit,
        peripherals_audit=periph_audit,
        domain_audit=dom_audit,
    )
    vitals_html = f'<div class="vitals-grid">{"".join(vital_tiles)}</div>' if vital_tiles else ""

    # Metadatos del encabezado
    sys_info = hw_audit.get("system", {}) if isinstance(hw_audit.get("system"), dict) else {}
    sw_ident = switch_audit.get("identity", {}) if isinstance(switch_audit.get("identity"), dict) else {}
    os_display = (
        sys_info.get("os_name")
        or hw.get("os_name")
        or (f"{switch_audit.get('vendor_name')} ({sw_ident.get('model')})" if switch_audit and sw_ident.get("model") else None)
        or _format_os(getattr(report, "os_type", ""))
    )
    cat_display = _format_category(getattr(report, "category", "GENERAL"))
    hostname = str(getattr(report, "hostname", "Host remoto"))
    report_id = str(getattr(report, "report_id", "latest"))

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>REI — {_esc(hostname)}</title>
    <script>{_THEME_INIT_JS}</script>
    <style>{_BASE_CSS}</style>
</head>
<body>
    {_render_topbar(report_id=report_id, show_report_actions=True)}
    <main class="page">
        <section class="hero" aria-label="Resumen del equipo">
            <div class="hero-top">
                <h1 class="hero-host">{_esc(hostname)}</h1>
                <div class="verdict-stamp verdict-{status_tone}">
                    {svg_icon(status_icon, 16)}
                    <span>{_esc(status_label)}</span>
                </div>
            </div>
            <div class="hero-facts">
                <div class="hero-fact"><span class="hero-fact-label">Sistema</span><strong>{_esc(os_display)}</strong></div>
                <div class="hero-fact"><span class="hero-fact-label">Alcance</span><strong>{_esc(cat_display)}</strong></div>
                <div class="hero-fact"><span class="hero-fact-label">Capturado</span><strong>{_esc(dt_str)}</strong></div>
                <div class="hero-fact"><span class="hero-fact-label">Informe</span>{_copy_code(report_id)}</div>
            </div>
            {vitals_html}
        </section>

        {nav_html}
        {ai_html}
        {switch_html}
        {perf_html}
        {stab_html}
        {stor_html}
        {periph_html}
        {dom_html}
        {osi_html}
        {hw_html}
        {sec_html}
        {telemetry_html}

        <footer class="footer">
            <span>REI — Estación portátil de diagnóstico de campo</span>
            <span>Informe en memoria local</span>
        </footer>
    </main>
    <div id="copy-toast" class="toast" role="status" aria-live="polite"></div>
    <script>{_INTERACTION_JS}</script>
</body>
</html>"""


def render_index_html(reports: List[Any]) -> str:
    """Renderiza el índice local de informes disponibles en memoria."""
    if reports:
        ordered = sorted(reports, key=lambda r: getattr(r, "created_at", 0.0), reverse=True)
        rows: List[str] = []
        for rep in ordered:
            rep_id = str(getattr(rep, "report_id", ""))
            host = str(getattr(rep, "hostname", "Host remoto"))
            os_lbl = _format_os(getattr(rep, "os_type", ""))
            cat_lbl = _format_category(getattr(rep, "category", "GENERAL"))
            dt_str = _format_timestamp(getattr(rep, "created_at", 0.0) or 0.0)
            tone, st_lbl, st_ico = _status_meta(getattr(rep, "overall_status", "OK"))
            rows.append(
                f'<a class="report-row" href="/r/{_esc(rep_id)}">'
                "<div>"
                f'<div class="report-row-title">{_esc(host)}</div>'
                '<div class="report-row-meta">'
                f"<span>{_esc(os_lbl)}</span>"
                f"<span>{_esc(cat_lbl)}</span>"
                f"<span>{_esc(dt_str)}</span>"
                f"<span><code>#{_esc(rep_id)}</code></span>"
                "</div>"
                "</div>"
                f"{_pill(st_lbl, tone, st_ico)}"
                "</a>"
            )
        body_html = f"""
        <section class="section">
            <div class="section-head">
                <div class="section-title-group">
                    <span class="section-icon">{svg_icon("inbox", 18)}</span>
                    <div>
                        <h2>Informes capturados en esta sesión</h2>
                        <p class="section-desc">{len(ordered)} informe(s) disponibles en la memoria local de REI</p>
                    </div>
                </div>
            </div>
            <div class="report-list">
                {"".join(rows)}
            </div>
        </section>
        """
    else:
        body_html = f"""
        <div class="empty-panel">
            <div class="empty-icon">{svg_icon("inbox", 22)}</div>
            <h1>Todavía no hay informes en memoria</h1>
            <p>
                REI conserva los resultados de diagnóstico en memoria durante la sesión activa.
                Ejecuta una auditoría de endpoint desde la pantalla OLED del dispositivo para generar el primer informe.
            </p>
            <div class="empty-actions">
                <a class="tool-btn tool-btn-primary" href="/health">Verificar estado del servidor</a>
            </div>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>REI — Portal de Diagnóstico</title>
    <script>{_THEME_INIT_JS}</script>
    <style>{_BASE_CSS}</style>
</head>
<body>
    {_render_topbar(report_id=None, show_report_actions=False)}
    <main class="page">
        {body_html}
        <footer class="footer">
            <span>REI — Estación portátil de diagnóstico de campo</span>
            <span>Servidor local de telemetría</span>
        </footer>
    </main>
    <script>{_INTERACTION_JS}</script>
</body>
</html>"""


def render_not_found_html(report_id: str, has_latest: bool = False) -> str:
    """Renderiza una página 404 clara con orientación para el técnico."""
    actions: List[str] = []
    if has_latest:
        actions.append(
            f'<a class="tool-btn tool-btn-primary" href="/r/latest">'
            f'{svg_icon("diagnosis", 15)}<span>Abrir último informe</span></a>'
        )
    actions.append(
        f'<a class="tool-btn" href="/">'
        f'{svg_icon("arrow-left", 15)}<span>Ver lista de informes</span></a>'
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>REI — Informe no disponible</title>
    <script>{_THEME_INIT_JS}</script>
    <style>{_BASE_CSS}</style>
</head>
<body>
    {_render_topbar(report_id=report_id, show_report_actions=False)}
    <main class="page">
        <div class="empty-panel">
            <div class="empty-icon">{svg_icon("search-x", 22)}</div>
            <h1>El informe solicitado ya no está en memoria</h1>
            <p>
                No se encontró el identificador <code>{_esc(report_id)}</code>.
                REI almacena los informes únicamente en memoria RAM y se limpian cuando el dispositivo se reinicia.
                Vuelve a ejecutar el diagnóstico desde REI o abre el informe más reciente disponible.
            </p>
            <div class="empty-actions">
                {"".join(actions)}
            </div>
        </div>
    </main>
    <script>{_INTERACTION_JS}</script>
</body>
</html>"""

