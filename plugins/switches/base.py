"""
REI - Contrato Base para Perfiles de Switches y Categorías de Problema (plugins/switches/base.py)

Define la abstracción ISwitchProfile (patrón Strategy + Template Method), las
categorías canónicas de diagnóstico, el registro de ejecución de comandos con
soporte de fallbacks/cotas de consola serial y la fábrica normalizada del
esquema `switch_audit` (versión 2, aditiva y retrocompatible).
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
import logging
import re
from typing import (
    Any,
    Callable,
    Dict,
    Final,
    List,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    Union,
    runtime_checkable,
)

logger = logging.getLogger("REI.Switches.Base")

SWITCH_AUDIT_SCHEMA_VERSION: Final[int] = 2

_SEVERITY_RANK: Final[Dict[str, int]] = {
    "OK": 0,
    "INFO": 0,
    "WARN": 1,
    "CRIT": 2,
}

_GENERIC_CLI_ERROR_TOKENS: Final[Tuple[str, ...]] = (
    "% invalid input detected",
    "% incomplete command",
    "% ambiguous command",
    "command authorization failed",
    "invalid input",
    "unknown command",
    "unrecognized command",
    "error: bad command",
    "invalid parameter",
    "[error ejecutando",
)


class SwitchCategory(str, Enum):
    """Categorías canónicas de resolución de problemas para switches gestionables."""

    GENERAL = "GENERAL"
    VLANS_TRUNKS = "VLANS_TRUNKS"
    MAC_TABLE = "MAC_TABLE"
    STP = "STP"
    INTERFACES = "INTERFACES"
    POE = "POE"
    DHCP_L3 = "DHCP_L3"


class CommandExecStatus(str, Enum):
    """Estado de ejecución de un comando de solo lectura sobre la consola CLI."""

    OK = "ok"
    PREFETCHED = "prefetched"
    UNSUPPORTED = "unsupported"
    SKIPPED_PRIVILEGED = "skipped_privileged"
    ERROR = "error"


@runtime_checkable
class SerialConnectionProtocol(Protocol):
    """Contrato estructural mínimo esperado de una conexión CLI (Netmiko o mock)."""

    def send_command(self, command_string: str, **kwargs: Any) -> str:
        """Envía un comando de solo lectura y retorna su salida de texto."""
        ...


# Categorías expuestas en el menú OLED TIPO PROBLEMA (7 categorías completas Fase 1 + Fase 2).
SWITCH_MENU_CATEGORIES: Tuple[Tuple[str, str, str], ...] = (
    (SwitchCategory.GENERAL.value, "PROBLEMAS GENERALES", "SWITCH"),
    (SwitchCategory.VLANS_TRUNKS.value, "VLANS Y TRUNKS", "NETWORK"),
    (SwitchCategory.MAC_TABLE.value, "TABLA MAC / SEG.", "LOCK"),
    (SwitchCategory.STP.value, "BUCLES Y STP", "UPDATE"),
    (SwitchCategory.INTERFACES.value, "PUERTOS Y ENLACES", "SERIAL"),
    (SwitchCategory.POE.value, "POE Y ENERGIA", "POWER"),
    (SwitchCategory.DHCP_L3.value, "DHCP, ARP Y L3", "IP"),
)

_CATEGORY_LABELS: Dict[str, str] = {
    SwitchCategory.GENERAL.value: "PROBLEMAS GENERALES",
    SwitchCategory.VLANS_TRUNKS.value: "VLANS Y TRUNKS",
    SwitchCategory.MAC_TABLE.value: "TABLA MAC / SEG.",
    SwitchCategory.STP.value: "BUCLES Y STP",
    SwitchCategory.INTERFACES.value: "PUERTOS Y ENLACES",
    SwitchCategory.POE.value: "POE Y ENERGIA",
    SwitchCategory.DHCP_L3.value: "DHCP, ARP Y L3",
}


def normalize_switch_category(category: Optional[Union[str, SwitchCategory]]) -> str:
    """
    Normaliza cualquier texto o enum de categoría de problema de switch a su
    clave canónica. Por defecto colapsa a 'GENERAL' (PROBLEMAS GENERALES).
    """
    if isinstance(category, SwitchCategory):
        return category.value

    token = (category or "").strip().upper()
    if not token:
        return SwitchCategory.GENERAL.value
    if "VLAN" in token or "TRUNK" in token or "VTP" in token:
        return SwitchCategory.VLANS_TRUNKS.value
    if (
        "MAC" in token
        or "CAM" in token
        or "PORT_SEC" in token
        or "PORT-SEC" in token
        or "PORTSEC" in token
    ):
        return SwitchCategory.MAC_TABLE.value
    if "STP" in token or "BUCLE" in token or "LOOP" in token or "SPANNING" in token:
        return SwitchCategory.STP.value
    if "POE" in token or "ENERGIA" in token or "POWER" in token:
        return SwitchCategory.POE.value
    if (
        "DHCP" in token
        or "ARP" in token
        or "SNOOP" in token
        or "L3" in token
        or "DAI" in token
    ):
        return SwitchCategory.DHCP_L3.value
    if (
        "PUERTO" in token
        or "INTERFA" in token
        or "CRC" in token
        or "LACP" in token
        or "SFP" in token
        or "ENLACE" in token
    ):
        return SwitchCategory.INTERFACES.value
    if "GENERAL" in token or "COMPLETO" in token:
        return SwitchCategory.GENERAL.value
    return SwitchCategory.GENERAL.value


def get_switch_category_label(category: Optional[Union[str, SwitchCategory]]) -> str:
    """Devuelve el nombre legible en español para una categoría canónica."""
    norm = normalize_switch_category(category)
    return _CATEGORY_LABELS.get(norm, "PROBLEMAS GENERALES")


def sanitize_credentials_from_text(text: str, secrets: Sequence[Optional[str]]) -> str:
    """
    Elimina cualquier ocurrencia accidental de contraseñas o secretos del texto
    capturado de consola antes de guardarlo en reportes o enviarlo a IA.
    """
    cleaned = text or ""
    for secret in secrets:
        if secret and len(secret) >= 2:
            cleaned = cleaned.replace(secret, "***")
    return cleaned


def truncate_command_output(
    text: str,
    max_lines: Optional[int] = None,
    max_bytes: int = 32768,
) -> Tuple[str, bool]:
    """
    Acota la salida cruda de consola por líneas y bytes UTF-8 para proteger la
    memoria de la Raspberry Pi Zero 2 W y los reportes en enlaces de 9600 bps.
    Devuelve (texto_acotado, fue_truncado).
    """
    cleaned = text or ""
    truncated = False

    if max_lines is not None and max_lines > 0:
        lines = cleaned.splitlines()
        if len(lines) > max_lines:
            cleaned = "\n".join(lines[:max_lines])
            truncated = True

    if max_bytes > 0:
        encoded = cleaned.encode("utf-8", errors="ignore")
        if len(encoded) > max_bytes:
            cleaned = encoded[:max_bytes].decode("utf-8", errors="ignore")
            truncated = True

    return cleaned, truncated


@dataclass(frozen=True)
class SwitchCommand:
    """Definición inmutable de un comando de solo lectura ejecutado sobre un switch."""

    key: str
    command: str
    label: str
    requires_privileged: bool = False
    timeout_seconds: float = 12.0
    optional: bool = False
    fallback_commands: Tuple[str, ...] = ()
    max_lines: Optional[int] = None
    max_output_bytes: int = 32768


@dataclass(frozen=True)
class CommandExecutionRecord:
    """Trazabilidad estructurada del resultado de ejecución de un SwitchCommand."""

    key: str
    command_requested: str
    command_used: str
    status: CommandExecStatus
    truncated: bool = False
    used_fallback: bool = False
    error_detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serializa el registro de ejecución para incluirlo en switch_audit."""
        return {
            "key": self.key,
            "command_requested": self.command_requested,
            "command_used": self.command_used,
            "status": self.status.value,
            "truncated": self.truncated,
            "used_fallback": self.used_fallback,
            "error_detail": self.error_detail,
        }


@dataclass(frozen=True)
class Finding:
    """Hallazgo estructurado normalizado entre todos los fabricantes de switches."""

    severity: str  # "INFO" | "WARN" | "CRIT"
    area: str
    message: str
    recommendation: str = ""

    def to_dict(self) -> Dict[str, str]:
        """Serializa el hallazgo preservando el formato esperado por reportes e IA."""
        payload: Dict[str, str] = {
            "severity": self.severity,
            "area": self.area,
            "message": self.message,
        }
        if self.recommendation:
            payload["recommendation"] = self.recommendation
        return payload


class FindingsCollector:
    """
    Acumulador reutilizable de hallazgos que calcula automáticamente la
    severidad global ('OK' | 'WARN' | 'CRIT') de forma uniforme entre perfiles.
    """

    def __init__(self) -> None:
        self._findings: List[Finding] = []
        self._overall_status: str = "OK"

    @staticmethod
    def _normalize_severity(severity: str) -> str:
        token = (severity or "INFO").strip().upper()
        if token in ("CRIT", "CRITICAL", "ERROR"):
            return "CRIT"
        if token in ("WARN", "WARNING"):
            return "WARN"
        return "INFO"

    def add(
        self,
        severity: str,
        area: str,
        message: str,
        recommendation: str = "",
    ) -> None:
        """Agrega un hallazgo y escala el estado global si corresponde."""
        norm_sev = self._normalize_severity(severity)
        finding = Finding(
            severity=norm_sev,
            area=area.strip() or "Switch",
            message=message.strip(),
            recommendation=recommendation.strip(),
        )
        self._findings.append(finding)
        if _SEVERITY_RANK.get(norm_sev, 0) > _SEVERITY_RANK.get(self._overall_status, 0):
            self._overall_status = norm_sev

    @property
    def overall_status(self) -> str:
        """Estado global resultante ('OK', 'WARN' o 'CRIT')."""
        return self._overall_status

    @property
    def findings(self) -> Tuple[Finding, ...]:
        """Tupla inmutable de hallazgos registrados."""
        return tuple(self._findings)

    def to_list(self) -> List[Dict[str, str]]:
        """Devuelve la lista de diccionarios serializables para switch_audit."""
        return [item.to_dict() for item in self._findings]

    def __len__(self) -> int:
        return len(self._findings)


def build_empty_switch_audit(
    *,
    vendor_id: str,
    vendor_name: str,
    category: str,
    hostname: str,
    context: Optional[Dict[str, Any]] = None,
    raw_commands: Optional[Dict[str, str]] = None,
    support_level: Optional[str] = None,
    support_notice: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Construye el diccionario base normalizado `switch_audit` (versión 2) garantizando
    las mismas claves estructurales en todos los perfiles y compatibilidad aditiva.
    """
    ctx = context or {}
    norm_cat = normalize_switch_category(category)
    resolved_support = str(support_level or ctx.get("support_level") or "full")
    resolved_notice = str(
        support_notice if support_notice is not None else ctx.get("support_notice", "")
    )
    port_dev = str(ctx.get("port_device", "/dev/ttyUSB0"))
    baudrate = int(ctx.get("baudrate", 9600))
    is_priv = bool(ctx.get("is_privileged", False))
    raw_cmd_meta = ctx.get("command_meta", {})
    command_meta = dict(raw_cmd_meta) if isinstance(raw_cmd_meta, dict) else {}

    return {
        "schema_version": SWITCH_AUDIT_SCHEMA_VERSION,
        "vendor_id": vendor_id,
        "vendor_name": vendor_name,
        "category": norm_cat,
        "category_label": get_switch_category_label(norm_cat),
        "support_level": resolved_support,
        "support_notice": resolved_notice,
        "connection": {
            "port": port_dev,
            "port_kind": str(ctx.get("port_kind", "USB_RJ45")),
            "baudrate": baudrate,
            "privileged": is_priv,
            "signals": dict(ctx.get("signals", {})) if isinstance(ctx.get("signals"), dict) else {},
        },
        "identity": {
            "hostname": hostname,
            "model": "",
            "serial_number": "",
            "os_version": "",
            "uptime": "",
            "reload_reason": "",
            "stack_count": 1,
            "management_ip": "N/D",
            "management_interfaces": [],
        },
        "health": {
            "cpu": {},
            "memory": {},
            "environment": {},
        },
        "poe": {
            "supported": False,
        },
        "interfaces": {
            "counts": {},
            "uplinks_10g": [],
            "half_duplex_ports": [],
            "speed_degraded_ports": [],
            "err_disabled": [],
            "error_counters": [],
            "lag": [],
            "transceivers": [],
        },
        "switching": {
            "vlans": {"count": 0, "vlans": []},
            "trunks": {},
            "mac_table": {},
            "stp": {},
            "l2_security": {},
            "neighbors": [],
        },
        "l3": {},
        "logging": {
            "recent_lines": [],
            "critical_events": [],
            "total_captured": 0,
        },
        "findings": [],
        "skipped_privileged": list(ctx.get("skipped_privileged", [])),
        "command_meta": command_meta,
        "raw_commands": dict(raw_commands or {}),
    }


@dataclass
class SwitchAuditOutcome:
    """Resultado normalizado devuelto por un perfil tras auditar un switch."""

    vendor_id: str
    vendor_name: str
    category: str
    hostname: str
    overall_status: str  # "OK" | "WARN" | "CRIT"
    summary: str
    details: List[str] = field(default_factory=list)
    detail_pages: List[Dict[str, Any]] = field(default_factory=list)
    switch_audit: Dict[str, Any] = field(default_factory=dict)
    raw_commands: Dict[str, str] = field(default_factory=dict)


class ISwitchProfile(ABC):
    """
    Interfaz base para perfiles de fabricante de switches gestionables.
    Cada fabricante implementa sus regex de identificación, baterías de comandos
    de solo lectura por categoría y parsers estructurados.
    """

    @property
    @abstractmethod
    def vendor_id(self) -> str:
        """Identificador interno del perfil (ej. 'cisco_ios', 'tplink_jetstream')."""
        pass

    @property
    @abstractmethod
    def display_name(self) -> str:
        """Nombre corto para UI OLED y reportes (ej. 'CISCO IOS / XE')."""
        pass

    @property
    @abstractmethod
    def netmiko_device_type(self) -> str:
        """Tipo de dispositivo Netmiko para conexión serial."""
        pass

    @property
    def preferred_baudrates(self) -> Tuple[int, ...]:
        """Orden preferido de baudrates para este fabricante."""
        return (9600, 115200, 38400)

    @property
    def probe_commands(self) -> Tuple[str, ...]:
        """Comandos inofensivos de solo lectura para identificación activa (Fase 3)."""
        return ("show version",)

    @property
    def supported_categories(self) -> Tuple[str, ...]:
        """Categorías con batería de comandos declarada por este perfil."""
        return (SwitchCategory.GENERAL.value,)

    def supports_category(self, category: Optional[Union[str, SwitchCategory]]) -> bool:
        """Indica si el perfil declara soporte (completo o parcial) para la categoría."""
        norm = normalize_switch_category(category)
        return norm in self.supported_categories

    def get_category_support_level(self, category: Optional[Union[str, SwitchCategory]]) -> str:
        """
        Nivel de soporte del perfil para la categoría solicitada:
        'full' (parsers dedicados), 'partial' (comandos CLI + análisis parcial/IA)
        o 'fallback' (degradación a batería genérica).
        """
        return "full" if self.supports_category(category) else "fallback"

    def is_cli_error(self, output: str) -> bool:
        """
        Determina si el texto devuelto por el switch corresponde a un rechazo de
        comando por sintaxis, autorización o falta de soporte en ese modelo.
        """
        low = (output or "").strip().lower()
        if not low:
            return False
        return any(token in low for token in _GENERIC_CLI_ERROR_TOKENS)

    @abstractmethod
    def match_passive(self, banner: str, prompt: str = "") -> float:
        """Puntuación [0.0..1.0] de coincidencia pasiva usando banner y prompt."""
        pass

    @abstractmethod
    def match_probe_output(self, output: str) -> float:
        """Puntuación [0.0..1.0] tras evaluar la salida de una sonda de solo lectura."""
        pass

    def get_identity_commands(self) -> List[SwitchCommand]:
        """Comandos mínimos de identidad reutilizados por cualquier categoría."""
        return []

    def get_category_commands(
        self,
        category: str = SwitchCategory.GENERAL.value,
        is_privileged: bool = True,
    ) -> List[SwitchCommand]:
        """Comandos específicos de la categoría solicitada."""
        return []

    def get_commands(
        self,
        category: str = SwitchCategory.GENERAL.value,
        is_privileged: bool = True,
    ) -> List[SwitchCommand]:
        """
        Devuelve la lista ordenada y deduplicada de comandos de solo lectura
        combinando identidad mínima y la batería específica de la categoría.
        """
        norm = normalize_switch_category(category)
        combined: List[SwitchCommand] = []
        seen_keys: set[str] = set()
        for cmd in (*self.get_identity_commands(), *self.get_category_commands(norm, is_privileged=is_privileged)):
            if cmd.key not in seen_keys:
                combined.append(cmd)
                seen_keys.add(cmd.key)
        return combined

    def get_mock_outputs(self, category: str = SwitchCategory.GENERAL.value) -> Dict[str, str]:
        """Devuelve salidas simuladas por categoría para REI_DRY_RUN=1 y pruebas."""
        return {}

    @abstractmethod
    def parse_outputs(
        self,
        command_outputs: Dict[str, str],
        context: Optional[Dict[str, Any]] = None,
    ) -> SwitchAuditOutcome:
        """Convierte las salidas crudas de los comandos en telemetría estructurada."""
        pass

    def prepare_session(self, connection: Any) -> None:
        """Desactiva paginación en la sesión CLI de forma segura si aplica."""
        if not isinstance(connection, SerialConnectionProtocol):
            return
        try:
            connection.send_command("terminal length 0", read_timeout=5)
        except (TimeoutError, OSError, RuntimeError, ValueError) as ex:
            logger.debug(f"[{self.vendor_id}] No se pudo desactivar paginacion CLI: {ex}")
        except Exception as ex:
            logger.debug(f"[{self.vendor_id}] Error del driver al preparar sesion CLI: {type(ex).__name__}: {ex}")

    def _execute_single_command(
        self,
        connection: Any,
        cmd: SwitchCommand,
        secrets_to_scrub: Sequence[Optional[str]],
        prefetched: Dict[str, str],
    ) -> Tuple[str, CommandExecutionRecord]:
        """
        Ejecuta un SwitchCommand respetando prefetched_outputs, fallbacks CLI,
        comandos opcionales, truncado seguro y sanitización de secretos.
        """
        candidates: Tuple[str, ...] = (cmd.command, *cmd.fallback_commands)

        # 1. Reutilizar salida ya capturada durante la sonda de identificación
        for idx, candidate in enumerate(candidates):
            cached = prefetched.get(candidate)
            if cached and cached.strip():
                scrubbed = sanitize_credentials_from_text(cached, secrets_to_scrub).strip()
                if not self.is_cli_error(scrubbed):
                    bounded, was_trunc = truncate_command_output(
                        scrubbed,
                        max_lines=cmd.max_lines,
                        max_bytes=cmd.max_output_bytes,
                    )
                    return bounded, CommandExecutionRecord(
                        key=cmd.key,
                        command_requested=cmd.command,
                        command_used=candidate,
                        status=CommandExecStatus.PREFETCHED,
                        truncated=was_trunc,
                        used_fallback=(idx > 0),
                    )

        if not isinstance(connection, SerialConnectionProtocol):
            return "", CommandExecutionRecord(
                key=cmd.key,
                command_requested=cmd.command,
                command_used=cmd.command,
                status=CommandExecStatus.ERROR,
                error_detail="Conexion CLI sin metodo send_command",
            )

        last_output = ""
        last_cmd_used = cmd.command
        last_err_detail = ""
        had_transport_error = False

        # 2. Intentar comando primario y sus fallbacks en orden
        for idx, candidate in enumerate(candidates):
            last_cmd_used = candidate
            try:
                raw_out = connection.send_command(
                    candidate,
                    read_timeout=cmd.timeout_seconds,
                )
            except TimeoutError as ex:
                had_transport_error = True
                last_err_detail = f"TimeoutError: {ex}"
                last_output = f"[ERROR ejecutando '{candidate}': TimeoutError]"
                logger.warning(f"[{self.vendor_id}] Timeout ejecutando '{candidate}' ({cmd.timeout_seconds}s)")
                continue
            except OSError as ex:
                had_transport_error = True
                last_err_detail = f"OSError: {ex}"
                last_output = f"[ERROR ejecutando '{candidate}': OSError]"
                logger.warning(f"[{self.vendor_id}] Error I/O ejecutando '{candidate}': {ex}")
                break
            except Exception as ex:
                had_transport_error = True
                err_name = type(ex).__name__
                last_err_detail = f"{err_name}: {ex}"
                last_output = f"[ERROR ejecutando '{candidate}': {err_name}]"
                logger.warning(f"[{self.vendor_id}] Fallo ejecutando '{candidate}' ({err_name}): {ex}")
                continue

            scrubbed = sanitize_credentials_from_text(str(raw_out or ""), secrets_to_scrub).strip()
            if not self.is_cli_error(scrubbed):
                bounded, was_trunc = truncate_command_output(
                    scrubbed,
                    max_lines=cmd.max_lines,
                    max_bytes=cmd.max_output_bytes,
                )
                return bounded, CommandExecutionRecord(
                    key=cmd.key,
                    command_requested=cmd.command,
                    command_used=candidate,
                    status=CommandExecStatus.OK,
                    truncated=was_trunc,
                    used_fallback=(idx > 0),
                )

            # Comando rechazado por sintaxis/soporte CLI -> probar fallback si existe
            last_output = scrubbed
            last_err_detail = scrubbed.splitlines()[0][:120] if scrubbed else "CLI rechazo el comando"
            logger.debug(
                f"[{self.vendor_id}] Comando '{candidate}' rechazado por CLI "
                f"(intento {idx + 1}/{len(candidates)}): {last_err_detail}"
            )

        # 3. Ningún candidato produjo salida válida
        if cmd.optional and not had_transport_error:
            return "", CommandExecutionRecord(
                key=cmd.key,
                command_requested=cmd.command,
                command_used=last_cmd_used,
                status=CommandExecStatus.UNSUPPORTED,
                used_fallback=(last_cmd_used != cmd.command),
                error_detail=last_err_detail,
            )

        bounded_err, was_trunc = truncate_command_output(
            last_output,
            max_lines=cmd.max_lines,
            max_bytes=cmd.max_output_bytes,
        )
        final_status = CommandExecStatus.ERROR if had_transport_error else CommandExecStatus.UNSUPPORTED
        return bounded_err, CommandExecutionRecord(
            key=cmd.key,
            command_requested=cmd.command,
            command_used=last_cmd_used,
            status=final_status,
            truncated=was_trunc,
            used_fallback=(last_cmd_used != cmd.command),
            error_detail=last_err_detail,
        )

    def collect_audit(
        self,
        connection: Any,
        category: str = SwitchCategory.GENERAL.value,
        is_privileged: bool = True,
        progress_cb: Optional[Callable[[str, float], None]] = None,
        context: Optional[Dict[str, Any]] = None,
        secrets_to_scrub: Sequence[Optional[str]] = (),
        prefetched_outputs: Optional[Dict[str, str]] = None,
    ) -> SwitchAuditOutcome:
        """
        Ejecuta secuencialmente los comandos de solo lectura del perfil sobre la
        conexión Netmiko/serial provista, aplicando progreso, fallbacks, cotas
        de salida y sanitización de credenciales.
        """
        norm_cat = normalize_switch_category(category)
        commands = self.get_commands(category=norm_cat, is_privileged=is_privileged)
        prefetched = prefetched_outputs or {}
        outputs: Dict[str, str] = {}
        skipped_privileged: List[str] = []
        command_meta: Dict[str, Dict[str, Any]] = {}

        self.prepare_session(connection)

        total = max(1, len(commands))
        for idx, cmd in enumerate(commands):
            if cmd.requires_privileged and not is_privileged:
                skipped_privileged.append(cmd.command)
                command_meta[cmd.key] = CommandExecutionRecord(
                    key=cmd.key,
                    command_requested=cmd.command,
                    command_used=cmd.command,
                    status=CommandExecStatus.SKIPPED_PRIVILEGED,
                    error_detail="Requiere modo privilegiado (#)",
                ).to_dict()
                continue

            if progress_cb:
                pct = 0.35 + (0.50 * (idx / float(total)))
                progress_cb(cmd.label, pct)

            cleaned_out, record = self._execute_single_command(
                connection=connection,
                cmd=cmd,
                secrets_to_scrub=secrets_to_scrub,
                prefetched=prefetched,
            )
            outputs[cmd.key] = cleaned_out
            command_meta[cmd.key] = record.to_dict()

        support_level = self.get_category_support_level(norm_cat)
        merged_ctx = dict(context or {})
        merged_ctx["category"] = norm_cat
        merged_ctx["is_privileged"] = is_privileged
        merged_ctx["skipped_privileged"] = skipped_privileged
        merged_ctx["command_meta"] = command_meta
        merged_ctx.setdefault("support_level", support_level)
        if not merged_ctx.get("support_notice"):
            if support_level == "partial":
                merged_ctx["support_notice"] = (
                    f"Perfil {self.display_name} con soporte parcial para {get_switch_category_label(norm_cat)}: "
                    "se capturo salida CLI para reporte movil y analisis IA."
                )
            elif support_level == "fallback":
                merged_ctx["support_notice"] = (
                    f"Perfil {self.display_name} sin bateria dedicada para {get_switch_category_label(norm_cat)}: "
                    "se aplico recoleccion basica segura."
                )

        if progress_cb:
            progress_cb("Procesando datos...", 0.90)

        return self.parse_outputs(outputs, context=merged_ctx)


def regex_first_group(pattern: str, text: str, flags: int = 0, default: str = "") -> str:
    """Utilidad auxiliar para extraer el primer grupo de una expresión regular."""
    match = re.search(pattern, text or "", flags)
    if match and match.groups():
        return (match.group(1) or "").strip()
    return default
