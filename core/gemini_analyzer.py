"""
REI - Gemini Diagnostic Analyzer (core/gemini_analyzer.py)
Integrates Google Gemini LLM API (Free Tier) to provide executive summaries,
root cause analysis, and actionable remediation steps for endpoint and network telemetry.
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional
import requests

logger = logging.getLogger("REI.Core.GeminiAnalyzer")


class GeminiDiagnosticAnalyzer:
    """
    AI diagnostic analyzer powered by Google Gemini API with robust offline fallbacks.
    """

    DEFAULT_MODEL = "gemini-3.5-flash"
    DEFAULT_TIMEOUT_SECONDS = 15

    _DEFAULT_CONFIG_SENTINEL = object()

    def __init__(
        self,
        api_key: Any = _DEFAULT_CONFIG_SENTINEL,
        model: Any = _DEFAULT_CONFIG_SENTINEL,
        timeout_seconds: Any = _DEFAULT_CONFIG_SENTINEL,
        config_path: str = "config/settings.json",
    ):
        self.config_path = self._resolve_config_path(config_path)
        loaded_cfg = self._load_configuration()

        if api_key is self._DEFAULT_CONFIG_SENTINEL:
            self.api_key = os.environ.get("GEMINI_API_KEY") or loaded_cfg.get("api_key")
        else:
            self.api_key = api_key

        if model is self._DEFAULT_CONFIG_SENTINEL:
            self.model = os.environ.get("GEMINI_MODEL") or loaded_cfg.get("model") or self.DEFAULT_MODEL
        else:
            self.model = model or self.DEFAULT_MODEL

        if timeout_seconds is self._DEFAULT_CONFIG_SENTINEL:
            self.timeout_seconds = loaded_cfg.get("timeout_seconds") or self.DEFAULT_TIMEOUT_SECONDS
        else:
            self.timeout_seconds = timeout_seconds or self.DEFAULT_TIMEOUT_SECONDS

    def _resolve_config_path(self, path: str) -> str:
        """Resolves configuration path considering relative and project root locations."""
        if os.path.isabs(path) and os.path.isfile(path):
            return path

        candidates = [
            path,
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", path),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "settings.json"),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "settings.json"),
            os.path.join(os.getcwd(), "config", "settings.json"),
            os.path.join(os.getcwd(), "settings.json"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                return os.path.abspath(candidate)
        return path

    def _load_configuration(self) -> Dict[str, Any]:
        """Loads configuration from .env, settings.local.json, or settings.json."""
        config_data: Dict[str, Any] = {}

        # 1. Check .env in project root or current directory
        base_dir = os.path.dirname(os.path.abspath(self.config_path))
        possible_envs = [
            os.path.join(base_dir, "..", ".env"),
            os.path.join(base_dir, ".env"),
            os.path.join(os.getcwd(), ".env"),
        ]
        for dotenv_path in possible_envs:
            if os.path.isfile(dotenv_path):
                try:
                    with open(dotenv_path, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if line.startswith("GEMINI_API_KEY="):
                                val = line.split("=", 1)[1].strip().strip('"\'')
                                if val:
                                    config_data["api_key"] = val
                            elif line.startswith("GEMINI_MODEL="):
                                val = line.split("=", 1)[1].strip().strip('"\'')
                                if val:
                                    config_data["model"] = val
                except Exception as ex:
                    logger.debug(f"Could not read .env from {dotenv_path}: {ex}")

        # 2. Check local settings override (settings.local.json)
        local_cfg = os.path.join(os.path.dirname(self.config_path), "settings.local.json")
        if os.path.isfile(local_cfg):
            try:
                with open(local_cfg, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    gem_cfg = cfg.get("gemini", {})
                    if gem_cfg.get("api_key"):
                        config_data["api_key"] = gem_cfg.get("api_key", "").strip()
                    if gem_cfg.get("model"):
                        config_data["model"] = gem_cfg.get("model", "").strip()
                    if gem_cfg.get("timeout_seconds"):
                        config_data["timeout_seconds"] = int(gem_cfg.get("timeout_seconds"))
            except Exception as ex:
                logger.debug(f"Could not read settings from {local_cfg}: {ex}")

        # 3. Check primary settings.json
        if os.path.isfile(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    gem_cfg = cfg.get("gemini", {})
                    if "api_key" not in config_data and gem_cfg.get("api_key"):
                        config_data["api_key"] = gem_cfg.get("api_key", "").strip()
                    if "model" not in config_data and gem_cfg.get("model"):
                        config_data["model"] = gem_cfg.get("model", "").strip()
                    if "timeout_seconds" not in config_data and gem_cfg.get("timeout_seconds"):
                        config_data["timeout_seconds"] = int(gem_cfg.get("timeout_seconds"))
            except Exception as ex:
                logger.warning(f"Could not read settings from {self.config_path}: {ex}")

        return config_data

    def analyze_diagnostic(self, diagnostic_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Submits telemetry payload to Gemini and parses structured response.
        Returns a dictionary with 'summary', 'root_causes', 'action_plan', and 'overall_status'.
        """
        if not self.api_key:
            logger.info("No Gemini API key found. Using local rule-based heuristic analysis.")
            return self._generate_local_fallback_analysis(diagnostic_data, reason="Sin API Key configurada.")

        prompt = self._build_analysis_prompt(diagnostic_data)

        # 1. Try google-genai official SDK if installed
        try:
            from google import genai
            client = genai.Client(api_key=self.api_key)
            response = client.models.generate_content(
                model=self.model,
                contents=prompt,
            )
            if response and response.text:
                parsed = self._parse_llm_json_response(response.text)
                if parsed:
                    return parsed
        except ImportError:
            logger.debug("google-genai SDK not installed, falling back to direct REST call.")
        except Exception as sdk_ex:
            logger.warning(f"google-genai SDK call failed ({sdk_ex}), attempting REST API fallback...")

        # 2. Direct HTTP REST API Call
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"
            headers = {"Content-Type": "application/json"}
            
            gen_config: Dict[str, Any] = {
                "temperature": 0.2,
                "maxOutputTokens": 2048,
                "responseMimeType": "application/json",
            }
            # For thinking models (Gemini 2.5/3.x), disable internal reasoning tokens to prevent token exhaustion and timeouts
            if any(token in self.model.lower() for token in ["3.", "2.5", "thinking"]):
                gen_config["thinkingConfig"] = {"thinkingBudget": 0}

            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": gen_config,
            }

            resp = requests.post(url, headers=headers, json=payload, timeout=self.timeout_seconds)

            # If the model does not support thinkingConfig and returns 400, retry once without it
            if resp.status_code == 400 and "thinkingConfig" in gen_config:
                logger.debug("Model rejected thinkingConfig, retrying standard payload...")
                gen_config.pop("thinkingConfig", None)
                payload["generationConfig"] = gen_config
                resp = requests.post(url, headers=headers, json=payload, timeout=self.timeout_seconds)

            if resp.status_code == 200:
                resp_json = resp.json()
                candidates = resp_json.get("candidates", [])
                if candidates:
                    finish_reason = candidates[0].get("finishReason", "")
                    raw_text = candidates[0].get("content", {}).get("parts", [{}])[0].get("text", "")
                    parsed = self._parse_llm_json_response(raw_text)
                    if parsed:
                        return parsed
                    if finish_reason == "MAX_TOKENS":
                        return self._generate_local_fallback_analysis(diagnostic_data, reason="Respuesta de Gemini truncada por límite de tokens.")
                return self._generate_local_fallback_analysis(diagnostic_data, reason="Respuesta de Gemini vacía o no estructurada.")
            elif resp.status_code == 400:
                logger.error(f"Gemini API returned HTTP 400: {resp.text[:120]}")
                return self._generate_local_fallback_analysis(diagnostic_data, reason="API Key de Gemini no válida (HTTP 400).")
            elif resp.status_code == 403:
                logger.error(f"Gemini API returned HTTP 403: {resp.text[:120]}")
                return self._generate_local_fallback_analysis(diagnostic_data, reason="Acceso denegado / API Key no autorizada (HTTP 403).")
            elif resp.status_code == 404:
                logger.error(f"Gemini API returned HTTP 404: {resp.text[:120]}")
                return self._generate_local_fallback_analysis(diagnostic_data, reason=f"Modelo Gemini no encontrado ({self.model}) (HTTP 404).")
            elif resp.status_code == 429:
                logger.warning("Gemini API quota exceeded (HTTP 429).")
                return self._generate_local_fallback_analysis(diagnostic_data, reason="Cuota de API Gemini agotada (HTTP 429).")
            elif resp.status_code >= 500:
                logger.error(f"Gemini API server error HTTP {resp.status_code}: {resp.text[:120]}")
                return self._generate_local_fallback_analysis(diagnostic_data, reason=f"Fallo en servidores de Google Gemini (HTTP {resp.status_code}).")
            else:
                logger.error(f"Gemini API returned HTTP {resp.status_code}: {resp.text[:120]}")
                return self._generate_local_fallback_analysis(diagnostic_data, reason=f"Error HTTP {resp.status_code} en Gemini API.")

        except requests.Timeout:
            logger.warning(f"Gemini API request timed out ({self.timeout_seconds}s limit).")
            return self._generate_local_fallback_analysis(diagnostic_data, reason=f"Timeout de conexión con Gemini ({self.timeout_seconds}s).")
        except requests.ConnectionError as conn_ex:
            logger.warning(f"Connection error calling Gemini API: {conn_ex}")
            return self._generate_local_fallback_analysis(diagnostic_data, reason="Sin conexión a Internet en Raspberry Pi / Error de red.")
        except Exception as ex:
            logger.exception(f"Unexpected error calling Gemini API: {ex}")
            return self._generate_local_fallback_analysis(diagnostic_data, reason=f"Error inesperado al conectar con Gemini: {type(ex).__name__}.")

    @staticmethod
    def _extract_switch_audit(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Devuelve el bloque switch_audit si el payload corresponde a un switch."""
        if not isinstance(data, dict):
            return None
        direct = data.get("switch_audit")
        if isinstance(direct, dict) and direct:
            return direct
        telemetry = data.get("telemetry")
        if isinstance(telemetry, dict):
            nested = telemetry.get("switch_audit")
            if isinstance(nested, dict) and nested:
                return nested
        if str(data.get("device_kind", "")).upper() == "SWITCH":
            return {}
        if str(data.get("os_type", "")).upper().startswith("SWITCH_"):
            return {}
        return None

    @staticmethod
    def _build_switch_raw_excerpt(switch_audit: Dict[str, Any], max_chars: int = 5000) -> Dict[str, str]:
        """
        Extrae un resumen acotado de `raw_commands` para perfiles con soporte
        parcial/genérico (TP-Link, HPE, Genérico), permitiendo que Gemini
        diagnostique directamente la salida CLI sin exceder el límite de tokens.
        """
        raw_cmds = switch_audit.get("raw_commands")
        if not isinstance(raw_cmds, dict) or not raw_cmds:
            return {}
        excerpt: Dict[str, str] = {}
        remaining = max_chars
        per_cmd_cap = max(400, max_chars // max(1, len(raw_cmds)))
        for key, val in raw_cmds.items():
            text = str(val or "").strip()
            if not text or remaining <= 0:
                continue
            chunk = text[: min(per_cmd_cap, remaining)]
            if len(text) > len(chunk):
                chunk = f"{chunk}\n...[truncado]"
            excerpt[str(key)] = chunk
            remaining -= len(chunk)
        return excerpt

    def _build_switch_analysis_prompt(self, data: Dict[str, Any], switch_audit: Dict[str, Any]) -> str:
        """Construye un prompt especializado en switches de red (L1/L2/L3, PoE, STP, MAC, VLANs)."""
        # Excluir raw_commands extensos para no saturar el contexto del LLM, salvo soporte parcial/fallback
        compact_audit = {
            k: v for k, v in switch_audit.items() if k != "raw_commands"
        }
        category_key = str(compact_audit.get("category") or "GENERAL").upper()
        category_label = str(
            compact_audit.get("category_label")
            or data.get("category")
            or "PROBLEMAS GENERALES"
        )
        vendor_name = str(compact_audit.get("vendor_name") or data.get("os_type") or "SWITCH")
        support_level = str(compact_audit.get("support_level") or "full").lower()

        if support_level in ("partial", "fallback"):
            excerpt = self._build_switch_raw_excerpt(switch_audit, max_chars=5000)
            if excerpt:
                compact_audit["raw_excerpt"] = excerpt

        focus_map: Dict[str, str] = {
            "VLANS_TRUNKS": (
                "ENFOQUE PRIORITARIO (VLANS Y TRUNKS):\n"
                "- Verifica discrepancias de VLAN nativa (Native VLAN mismatch) entre trunks y eventos en syslog.\n"
                "- Detecta VLANs locales activas que NO estén permitidas en los enlaces trunk, VLANs suspendidas, "
                "trunks en negociación DTP dinámica y puertos de usuario dejados en VLAN 1 default.\n"
                "- Evalúa el modo y revisión VTP si aplica."
            ),
            "MAC_TABLE": (
                "ENFOQUE PRIORITARIO (TABLA MAC Y PORT-SECURITY):\n"
                "- Detecta MAC flapping en syslog y direcciones MAC duplicadas en múltiples puertos de la misma VLAN (CRIT).\n"
                "- Identifica puertos de acceso (no trunk) con múltiples direcciones MAC (posible mini-switch/hub no autorizado).\n"
                "- Evalúa saturación de la tabla CAM y cualquier violación o bloqueo por Port-Security."
            ),
            "STP": (
                "ENFOQUE PRIORITARIO (SPANNING TREE Y BUCLES L2):\n"
                "- Evalúa puertos inconsistentes (PVID_Inc, Root_Inc, Loop_Inc) y bloqueos err-disabled por BPDU Guard / Loopback Detection (CRIT).\n"
                "- Analiza tormentas o cambios recientes de topología (TCN) indicando VLAN y puerto origen.\n"
                "- Verifica si este switch actúa como Root Bridge local y si es apropiado para su rol."
            ),
            "INTERFACES": (
                "ENFOQUE PRIORITARIO (PUERTOS, CAPA 1, LACP Y ÓPTICA SFP):\n"
                "- Evalúa grupos EtherChannel/LACP degradados o caídos y miembros suspendidos/down.\n"
                "- Analiza telemetría óptica DOM/DDM de transceptores SFP/SFP+ (potencia RX/TX y temperatura fuera de umbral).\n"
                "- Correlaciona errores CRC/FCS, half-duplex, enlaces Gigabit degradados a 10/100 Mbps y vecinos CDP/LLDP."
            ),
            "POE": (
                "ENFOQUE PRIORITARIO (POE Y ENERGÍA):\n"
                "- Evalúa el uso frente al presupuesto total (>85% WARN, >95% CRIT), fallas faulty/power-deny y sobreconsumos PoE police (overdrawn = CRIT).\n"
                "- Verifica estado de fuentes PSU, eventos ILPOWER en syslog y puertos con PoE deshabilitado manualmente."
            ),
            "DHCP_L3": (
                "ENFOQUE PRIORITARIO (DHCP SNOOPING, DAI, ARP Y GESTIÓN L3):\n"
                "- Si DHCP Snooping está activo sin ningún puerto trusted, clasifícalo inmediatamente como CRIT (bloquea DHCP legítimo).\n"
                "- Evalúa paquetes descartados por DHCP Snooping (posible Rogue DHCP) o por Dynamic ARP Inspection (DAI).\n"
                "- Verifica SVIs de gestión, presencia de default-gateway, entradas ARP incompletas y MACs con múltiples IPs."
            ),
        }
        focus_directives = focus_map.get(category_key, "")
        focus_block = f"\n{focus_directives}\n" if focus_directives else ""
        data_str = json.dumps(compact_audit, indent=2, ensure_ascii=False)

        return f"""Eres un Ingeniero Principal de Redes y Switching Empresarial (CCIE / infraestructura L1-L3). Analiza la siguiente telemetría recolectada por consola serial por el dispositivo de campo REI para el switch ({vendor_name}), enfocándote en la categoría de diagnóstico: {category_label}.

TELEMETRÍA DEL SWITCH:
{data_str}
{focus_block}
DIRECTIVAS CRÍTICAS DE ANÁLISIS:
1. Salud Física y Chasis:
   - Evalúa ventiladores, temperatura, fuentes de poder (PSU), carga de CPU y uso de memoria cuando estén presentes. Cualquier falla de ventilador/PSU o temperatura crítica es CRIT.
2. Puertos, Capa 1/2 y Errores:
   - Detecta puertos en estado err-disabled e indica el motivo exacto (bpduguard, psecure-violation, link-flap, etc.).
   - Analiza errores CRC/FCS/Align/Rcv en interfaces activas y enlaces en half-duplex (posible cable defectuoso, transceptor SFP o duplex mismatch).
   - Evalúa estado de uplinks (especialmente SFP+ 10G) y vecinos CDP/LLDP.
3. Energía PoE:
   - Si el switch soporta PoE, evalúa el consumo frente al presupuesto total (>85% es WARN) y reporta de inmediato cualquier puerto PoE en falla (faulty / power-deny) como CRIT.
4. Conmutación, VLANs, MAC y Estabilidad STP:
   - Revisa modo Spanning Tree, Root Bridge, cambios TCN, inconsistencias STP, Native VLAN mismatch, VLANs faltantes en trunks, MAC flapping, puertos access multi-MAC, violaciones Port-Security y eventos críticos en syslog.
   - Si existe `raw_excerpt` (perfil parcial o genérico), extrae también hallazgos directamente de la salida CLI capturada.
5. Plan de Acción:
   - Proporciona comandos CLI exactos de verificación y remediación acordes al fabricante detectado ({vendor_name}).

Responde ÚNICAMENTE con un objeto JSON válido con la siguiente estructura exacta:
{{
  "summary": "Resumen ejecutivo de 2 a 3 líneas del estado del switch, fallas críticas y severidad.",
  "overall_status": "OK" | "WARN" | "CRIT",
  "root_causes": [
    "Causa raíz 1 identificada (indicando subsistema: Chasis, PoE, Capa 1/2, VLANs, Tabla MAC, STP o Seguridad)",
    "Causa raíz 2 identificada"
  ],
  "action_plan": [
    "Comando CLI o acción técnica 1 de verificación/remediación",
    "Comando CLI o acción técnica 2 recomendada"
  ]
}}"""

    def _build_analysis_prompt(self, data: Dict[str, Any]) -> str:
        """Construye un prompt especializado por categoría para endpoints Windows/Linux o switches."""
        switch_audit = self._extract_switch_audit(data)
        if switch_audit is not None:
            return self._build_switch_analysis_prompt(data, switch_audit)

        from plugins.endpoints.base import normalize_endpoint_category

        cat_enum = normalize_endpoint_category(data.get("category") or data.get("category_label") or "GENERAL")
        category_key = cat_enum.value
        os_label = str(data.get("os_type") or "ENDPOINT").upper()

        focus_map: Dict[str, str] = {
            "RENDIMIENTO": (
                "ENFOQUE PRIORITARIO (RENDIMIENTO Y CUELLOS DE BOTELLA):\n"
                "- Identifica los procesos concretos que saturan CPU o RAM (top_cpu_procs / top_ram_procs).\n"
                "- Evalúa uptime excesivo (>14 días / Fast Startup), uso de Swap/PageFile (>50% WARN, >85% CRIT), "
                "plan de energía restrictivo, procesos bloqueados en I/O (D), OOM-kills y exceso de elementos en inicio automático.\n"
                "- Sugiere comandos de diagnóstico/mitigación seguros para liberar recursos y optimizar el arranque."
            ),
            "ESTABILIDAD": (
                "ENFOQUE PRIORITARIO (ESTABILIDAD, CRASHES Y FALLOS):\n"
                "- Prioriza como CRIT cualquier BSOD/minidump reciente, apagado inesperado (Kernel-Power 41 / 6008), "
                "kernel panic o montaje de sistema de archivos en solo lectura (ro).\n"
                "- Correlaciona fallos de aplicaciones (Event 1000/1002 o coredumps/segfaults), controladores con error PnP "
                "(ConfigManagerErrorCode), servicios fallidos y reinicios pendientes por actualizaciones."
            ),
            "ALMACENAMIENTO": (
                "ENFOQUE PRIORITARIO (ALMACENAMIENTO Y OCUPACIÓN LÓGICA):\n"
                "- Analiza particiones con poco espacio libre (<15% WARN, <5% CRIT) y saturación de inodos (>85% WARN, >95% CRIT).\n"
                "- Señala qué carpetas específicas (heavy_folders, caché, temporales, papelera o archivos eliminados abiertos lsof +L1) "
                "explican el consumo y sugiere acciones seguras de limpieza sin borrar datos de usuario sin respaldo.\n"
                "- Destaca como CRIT cualquier error de disco/NTFS/ext4 o partición remontada en solo lectura."
            ),
            "PERIFERICOS": (
                "ENFOQUE PRIORITARIO (PERIFÉRICOS, IMPRESIÓN Y MULTIMEDIA):\n"
                "- Si el servicio de impresión (Spooler / cups) está detenido habiendo impresoras configuradas, clasifícalo como CRIT.\n"
                "- Detecta impresoras Offline/Error, trabajos atascados en cola (print_jobs), dispositivos con error PnP "
                "(ConfigManagerErrorCode) o errores USB en kernel, y ausencia de dispositivos de audio/cámara/pantalla."
            ),
            "DOMINIO": (
                "ENFOQUE PRIORITARIO (DOMINIO, IDENTIDAD Y ACCESOS CORPORATIVOS):\n"
                "- Clasifica inmediatamente como CRIT un perfil temporal (TEMP), reloj sin sincronizar o con desfase >300s "
                "en equipo unido a dominio (rompe Kerberos/SSO/TLS), o servicio sssd/winbind caído estando unido a dominio.\n"
                "- Evalúa estado de unión AD/Entra ID (SSO/PRT), unidades de red inaccesibles, proxy corporativo, túneles VPN "
                "y certificados personales vencidos o por caducar en <30 días."
            ),
            "GENERAL": (
                "ENFOQUE PRIORITARIO (ANÁLISIS GENERAL / TRIAJE RÁPIDO):\n"
                "- Evalúa de forma equilibrada CPU, RAM, espacio en disco raíz/C:, conectividad L7-L2, antivirus, uptime "
                "y señales tempranas de servicios fallidos o eventos críticos en las últimas 24 horas."
            ),
        }
        focus_directives = focus_map.get(category_key, "")
        focus_block = f"\n{focus_directives}\n" if focus_directives else ""

        data_str = json.dumps(data, indent=2, ensure_ascii=False)
        return f"""Eres un Ingeniero Principal de Redes, Infraestructura TI, Diagnóstico de Hardware y Ciberseguridad. Analiza la siguiente telemetría de un host ({os_label}) recolectada por el dispositivo de campo REI para la categoría: {category_key}.

TELEMETRÍA RECOLECTADA:
{data_str}
{focus_block}
DIRECTIVAS CRÍTICAS DE ANÁLISIS:
1. Conecta los puntos en Red (Modelo OSI Top-Down):
   - Si la Capa 7 falla (resolución DNS o tráfico HTTP), determina si la causa raíz es de Capa 3 (pérdida de paquetes, ruta por defecto, ping Gateway/Internet), Capa 2 (falla de DHCP, dirección APIPA 169.254, baja señal Wi-Fi < 40%, conflicto ARP) o Capa 1 (cable desconectado, carrier down, negociación a 100M).
   - Identifica con precisión el dominio de la falla: ¿Es problema del ENDPOINT (driver, adaptador, IP estática errónea, portal cautivo no autenticado) o de la INFRAESTRUCTURA (DHCP agotado, switch caído, DNS caído, corte del ISP)?
2. Audita los Subsistemas de Hardware, Rendimiento, Estabilidad, Almacenamiento, Periféricos y Dominio cuando estén presentes:
   - Almacenamiento y Salud SMART: Si alguna unidad física predice fallos SMART (PredictFailure / smart_fail), catalógala inmediatamente como CRÍTICO y prioriza respaldo.
   - Espacio en Disco e Inodos: Si alguna partición tiene < 10% libre (>90% uso) o inodos >85%, alerta; si tiene < 5% libre (>95% uso), inodos >95% o montaje solo lectura (ro), marca CRÍTICO.
   - Procesador, Térmica y Rendimiento: Correlaciona CPU, temperatura (>80°C throttling), RAM (>90%), Swap/PageFile (>85%), procesos top y uptime elevado.
   - Estabilidad, Periféricos y Dominio: Destaca BSOD/apagados inesperados, servicios caídos, colas de impresión atascadas, errores PnP, perfiles temporales, desfase horario NTP o certificados próximos a vencer.
   - Si el campo `limited_checks` indica sondas sin privilegios de administrador/root, NO lo trates como falla crítica del equipo; menciónalo solo como nota informativa si es relevante.
3. Audita la Seguridad, Amenazas y Posible Malware (DFIR Triage) cuando exista `malware_audit`:
   - Defensas del Endpoint, procesos sospechosos, persistencia, sockets C2, archivo hosts y artefactos temporales recientes.
4. Proporciona comandos técnicos de remediación accionables y específicos para el sistema operativo detectado (PowerShell / WMI / w32tm / dsregcmd para Windows; bash / ip / systemctl / journalctl / du / lpstat / timedatectl para Linux).

Responde ÚNICAMENTE con un objeto JSON válido con la siguiente estructura exacta:
{{
  "summary": "Resumen ejecutivo de 2 a 3 líneas del estado del equipo en el alcance diagnosticado, indicando causas principales y severidad.",
  "overall_status": "OK" | "WARN" | "CRIT",
  "root_causes": [
    "Causa raíz 1 identificada (indicando subsistema afectado)",
    "Causa raíz 2 identificada"
  ],
  "action_plan": [
    "Comando de terminal o acción técnica 1 para solucionar la falla",
    "Comando de terminal o acción técnica 2 recomendada"
  ]
}}"""

    def _parse_llm_json_response(self, text: str) -> Optional[Dict[str, Any]]:
        """Extracts and parses JSON object from LLM response text."""
        try:
            # Look for JSON object enclosed in {...}
            match = re.search(r"\{.*\}", text, re.DOTALL)
            if match:
                clean_json_str = match.group(0).strip()
                data = json.loads(clean_json_str)
                if "summary" in data and "action_plan" in data:
                    return {
                        "summary": str(data.get("summary", "")).strip(),
                        "overall_status": str(data.get("overall_status", "OK")).upper(),
                        "root_causes": list(data.get("root_causes", [])),
                        "action_plan": list(data.get("action_plan", [])),
                    }
        except Exception as ex:
            logger.warning(f"Failed to parse LLM JSON: {ex} (Raw text: {text[:100]}...)")
        return None

    def _generate_switch_local_fallback_analysis(
        self,
        data: Dict[str, Any],
        switch_audit: Dict[str, Any],
        reason: str = "",
    ) -> Dict[str, Any]:
        """Análisis heurístico local para switches cuando Gemini no está disponible."""
        identity = switch_audit.get("identity", {}) if isinstance(switch_audit.get("identity"), dict) else {}
        health = switch_audit.get("health", {}) if isinstance(switch_audit.get("health"), dict) else {}
        env = health.get("environment", {}) if isinstance(health.get("environment"), dict) else {}
        cpu = health.get("cpu", {}) if isinstance(health.get("cpu"), dict) else {}
        mem = health.get("memory", {}) if isinstance(health.get("memory"), dict) else {}
        poe = switch_audit.get("poe", {}) if isinstance(switch_audit.get("poe"), dict) else {}
        ifaces = switch_audit.get("interfaces", {}) if isinstance(switch_audit.get("interfaces"), dict) else {}
        logs = switch_audit.get("logging", {}) if isinstance(switch_audit.get("logging"), dict) else {}

        hostname = str(identity.get("hostname") or data.get("hostname") or "Switch")
        vendor = str(switch_audit.get("vendor_name") or data.get("os_type") or "SWITCH")
        category = str(switch_audit.get("category_label") or data.get("category") or "PROBLEMAS GENERALES")

        root_causes: List[str] = []
        action_plan: List[str] = []
        status = "OK"

        # 1. Salud ambiental (ventiladores, temperatura, PSU)
        for issue in env.get("issues", []) if isinstance(env.get("issues"), list) else []:
            issue_str = str(issue)
            root_causes.append(f"[Chasis] {issue_str}")
            action_plan.append("Verificar ventilacion del rack, fuentes de poder y ejecutar: show env all")
            if any(k in issue_str.upper() for k in ("FAIL", "FAULT", "CRIT", "RED")):
                status = "CRIT"
            elif status != "CRIT":
                status = "WARN"

        # 2. Puertos err-disabled
        err_dis = ifaces.get("err_disabled", []) if isinstance(ifaces.get("err_disabled"), list) else []
        for entry in err_dis[:5]:
            if isinstance(entry, dict):
                p = entry.get("port", "puerto")
                rsn = entry.get("reason", "err-disabled")
                root_causes.append(f"[Interfaces] Puerto {p} bloqueado en err-disabled (motivo: {rsn})")
                action_plan.append(
                    f"Corregir causa ({rsn}) en {p} y reactivar: interface {p} -> shutdown / no shutdown"
                )
                status = "CRIT"

        # 3. PoE (fallas o saturación de presupuesto)
        faulty_poe = poe.get("faulty_ports", []) if isinstance(poe.get("faulty_ports"), list) else []
        for fp in faulty_poe[:4]:
            if isinstance(fp, dict):
                p = fp.get("port", "puerto")
                op = fp.get("oper", "faulty")
                root_causes.append(f"[PoE] Falla de alimentacion PoE en {p} (estado: {op})")
                action_plan.append(f"Revisar cableado/equipo conectado en {p} y verificar: show power inline {p} detail")
                status = "CRIT"

        poe_pct = poe.get("usage_pct")
        if isinstance(poe_pct, (int, float)) and poe_pct >= 85.0:
            root_causes.append(f"[PoE] Consumo cercano al limite del presupuesto ({poe_pct}%)")
            action_plan.append("Revisar consumo por puerto con 'show power inline' y redistribuir cargas PoE")
            if status != "CRIT":
                status = "WARN"

        # 4. CPU y Memoria
        cpu_5m = cpu.get("cpu_5m")
        if isinstance(cpu_5m, (int, float)) and cpu_5m >= 85:
            root_causes.append(f"[CPU] Carga critica de CPU ({cpu_5m}% en 5 min)")
            action_plan.append("Identificar procesos activos con: show processes cpu sorted")
            status = "CRIT"
        elif isinstance(cpu_5m, (int, float)) and cpu_5m >= 70:
            root_causes.append(f"[CPU] Carga elevada de CPU ({cpu_5m}% en 5 min)")
            action_plan.append("Monitorear carga de control plane con: show processes cpu history")
            if status != "CRIT":
                status = "WARN"

        mem_pct = mem.get("usage_pct")
        if isinstance(mem_pct, (int, float)) and mem_pct >= 90.0:
            root_causes.append(f"[Memoria] Uso elevado de memoria del switch ({mem_pct}%)")
            action_plan.append("Revisar asignacion de memoria con: show processes memory sorted")
            if status != "CRIT":
                status = "WARN"

        # 5. Errores CRC/FCS y Half-Duplex
        err_counters = ifaces.get("error_counters", []) if isinstance(ifaces.get("error_counters"), list) else []
        for ec in err_counters[:3]:
            if isinstance(ec, dict) and int(ec.get("total", 0)) >= 10:
                p = ec.get("port", "puerto")
                tot = ec.get("total", 0)
                fcs = ec.get("fcs", 0)
                root_causes.append(f"[Capa 1/2] Puerto {p} acumula {tot} errores de trama (FCS/CRC: {fcs})")
                action_plan.append(f"Revisar patch cord/transceptor en {p} y validar: show interface {p}")
                if status != "CRIT":
                    status = "WARN"

        hd_ports = ifaces.get("half_duplex_ports", []) if isinstance(ifaces.get("half_duplex_ports"), list) else []
        if hd_ports:
            p_list = ", ".join(str(p.get("port", "")) for p in hd_ports[:4] if isinstance(p, dict))
            root_causes.append(f"[Duplex] Puertos negociados en half-duplex: {p_list}")
            action_plan.append("Alinear autonegociacion speed/duplex en ambos extremos del enlace")
            if status != "CRIT":
                status = "WARN"

        # 5b. VLANs y Trunks (Native VLAN mismatch, VLANs suspendidas o faltantes en trunks)
        switching = switch_audit.get("switching", {}) if isinstance(switch_audit.get("switching"), dict) else {}
        vlans = switching.get("vlans", {}) if isinstance(switching.get("vlans"), dict) else {}
        trunks = switching.get("trunks", {}) if isinstance(switching.get("trunks"), dict) else {}
        mac_tbl = switching.get("mac_table", {}) if isinstance(switching.get("mac_table"), dict) else {}
        l2_sec = switching.get("l2_security", {}) if isinstance(switching.get("l2_security"), dict) else {}
        psec = l2_sec.get("port_security", {}) if isinstance(l2_sec.get("port_security"), dict) else {}
        stp = switching.get("stp", {}) if isinstance(switching.get("stp"), dict) else {}

        nm_events = trunks.get("native_mismatch_events", []) if isinstance(trunks.get("native_mismatch_events"), list) else []
        if nm_events:
            root_causes.append(f"[VLANs/Trunks] Native VLAN mismatch detectado ({len(nm_events)} evento(s) en syslog)")
            action_plan.append("Alinear la VLAN nativa en ambos extremos del trunk y verificar con: show interfaces trunk")
            status = "CRIT"
        elif isinstance(trunks.get("native_vlans"), list) and len(trunks["native_vlans"]) > 1:
            natives = ", ".join(str(n) for n in trunks["native_vlans"])
            root_causes.append(f"[VLANs/Trunks] VLAN nativa inconsistente entre trunks ({natives})")
            action_plan.append("Homologar 'switchport trunk native vlan' entre los enlaces trunk del switch")
            if status != "CRIT":
                status = "WARN"

        susp_vlans = vlans.get("suspended_vlans", []) if isinstance(vlans.get("suspended_vlans"), list) else []
        if susp_vlans:
            sv = ", ".join(str(v.get("id", "")) for v in susp_vlans[:4] if isinstance(v, dict))
            root_causes.append(f"[VLANs] VLAN(s) suspendida(s) o no soportadas: {sv}")
            action_plan.append("Reactivar las VLANs requeridas y confirmar propagacion en trunks")
            if status != "CRIT":
                status = "WARN"

        miss_trunks = trunks.get("missing_on_trunks", []) if isinstance(trunks.get("missing_on_trunks"), list) else []
        if miss_trunks:
            sample_m = ", ".join(f"VLAN {m.get('vlan_id')}" for m in miss_trunks[:4] if isinstance(m, dict))
            root_causes.append(f"[Trunks] VLAN(s) locales no permitidas en enlaces trunk: {sample_m}")
            action_plan.append("Incluir las VLANs faltantes con: switchport trunk allowed vlan add <id>")
            if status != "CRIT":
                status = "WARN"

        # 5c. Tabla MAC y Port-Security
        flaps = mac_tbl.get("macflap_events", []) if isinstance(mac_tbl.get("macflap_events"), list) else []
        if flaps:
            root_causes.append(f"[Tabla MAC] MAC flapping activo ({len(flaps)} evento(s) en syslog)")
            action_plan.append("Revisar bucle L2 o bridge duplicado entre los puertos reportados en MACFLAP")
            status = "CRIT"

        dup_macs = mac_tbl.get("duplicate_macs", []) if isinstance(mac_tbl.get("duplicate_macs"), list) else []
        if dup_macs:
            root_causes.append(f"[Tabla MAC] {len(dup_macs)} direccion(es) MAC duplicada(s) en multiples puertos")
            action_plan.append("Rastrear origen de la MAC duplicada con: show mac address-table address <mac>")
            status = "CRIT"

        viol_ports = psec.get("violation_ports", []) if isinstance(psec.get("violation_ports"), list) else []
        if viol_ports:
            vp_txt = ", ".join(str(p.get("port", "")) for p in viol_ports[:4] if isinstance(p, dict))
            root_causes.append(f"[Port-Security] Violaciones de seguridad detectadas en: {vp_txt}")
            action_plan.append("Auditar equipos conectados y ejecutar: show port-security interface <puerto>")
            status = "CRIT"

        multi_mac = mac_tbl.get("multi_mac_access_ports", []) if isinstance(mac_tbl.get("multi_mac_access_ports"), list) else []
        if multi_mac:
            mm_txt = ", ".join(
                f"{p.get('port')} ({p.get('count')} MACs)" for p in multi_mac[:3] if isinstance(p, dict)
            )
            root_causes.append(f"[Tabla MAC] Puerto(s) access con multiples MACs (posible mini-switch): {mm_txt}")
            action_plan.append("Verificar si existe un switch no gestionado o AP en modo puente conectado al puerto")
            if status != "CRIT":
                status = "WARN"

        # 5d. Spanning Tree avanzado (puertos inconsistentes y tormentas TCN)
        inc_ports = stp.get("inconsistent_ports", []) if isinstance(stp.get("inconsistent_ports"), list) else []
        if inc_ports:
            ip_txt = ", ".join(
                f"{p.get('port')} ({p.get('reason')})" for p in inc_ports[:3] if isinstance(p, dict)
            )
            root_causes.append(f"[STP] {len(inc_ports)} puerto(s) STP inconsistente(s): {ip_txt}")
            action_plan.append("Resolver inconsistencia PVID/Root/Loop Guard y validar: show spanning-tree inconsistentports")
            status = "CRIT"

        tcn = stp.get("tcn", {}) if isinstance(stp.get("tcn"), dict) else {}
        unstable_tcn = tcn.get("unstable_vlans", []) if isinstance(tcn.get("unstable_vlans"), list) else []
        if unstable_tcn:
            top_u = unstable_tcn[0] if isinstance(unstable_tcn[0], dict) else {}
            root_causes.append(
                f"[STP] Inestabilidad de topologia (TCN) reciente en {len(unstable_tcn)} VLAN(s) "
                f"(ej. {top_u.get('vlan', 'VLAN')}: {top_u.get('topology_changes', 0)} cambios)"
            )
            action_plan.append("Habilitar PortFast/Edge en puertos de usuario y estabilizar enlaces fluctuantes")
            if status != "CRIT":
                status = "WARN"

        # 5d-bis. EtherChannel/LACP, Óptica SFP (DOM), PoE Police y DHCP/L3 (Fase 2)
        lag_list = ifaces.get("lag", []) if isinstance(ifaces.get("lag"), list) else []
        deg_lag = [ch for ch in lag_list if isinstance(ch, dict) and ch.get("degraded")]
        if deg_lag:
            l_txt = ", ".join(f"{ch.get('port_channel')} ({ch.get('flags')})" for ch in deg_lag[:3])
            root_causes.append(f"[EtherChannel/LACP] {len(deg_lag)} grupo(s) LAG degradado(s): {l_txt}")
            action_plan.append("Revisar miembros del Port-Channel con: show etherchannel summary y show lacp neighbor")
            if any(ch.get("status") != "up" for ch in deg_lag):
                status = "CRIT"
            elif status != "CRIT":
                status = "WARN"

        sfps = ifaces.get("transceivers", []) if isinstance(ifaces.get("transceivers"), list) else []
        for tr in sfps[:4]:
            if not isinstance(tr, dict):
                continue
            tr_st = str(tr.get("status") or "OK").upper()
            if tr_st in ("WARN", "CRIT"):
                al = "; ".join(str(a) for a in (tr.get("alerts") or [])[:2])
                root_causes.append(f"[Optica SFP] {tr.get('port', 'SFP')}: {al}")
                action_plan.append(f"Revisar fibra y transceptor en {tr.get('port')} con: show interfaces {tr.get('port')} transceiver detail")
                if tr_st == "CRIT":
                    status = "CRIT"
                elif status != "CRIT":
                    status = "WARN"

        poe_police = poe.get("police", {}) if isinstance(poe.get("police"), dict) else {}
        overdrawn = poe_police.get("overdrawn_ports", []) if isinstance(poe_police.get("overdrawn_ports"), list) else []
        if overdrawn:
            ov_txt = ", ".join(str(p.get("port", "")) for p in overdrawn[:4] if isinstance(p, dict))
            root_causes.append(f"[PoE Police] Sobreconsumo PoE (overdrawn) detectado en: {ov_txt}")
            action_plan.append("Revisar clase PoE del equipo y politica 'show power inline police'")
            status = "CRIT"

        snoop = l2_sec.get("dhcp_snooping", {}) if isinstance(l2_sec.get("dhcp_snooping"), dict) else {}
        dai = l2_sec.get("dai", {}) if isinstance(l2_sec.get("dai"), dict) else {}
        l3_data = switch_audit.get("l3", {}) if isinstance(switch_audit.get("l3"), dict) else {}
        snoop_on = bool(snoop.get("enabled"))
        trust_ports = snoop.get("trusted_ports", []) if isinstance(snoop.get("trusted_ports"), list) else []
        if snoop_on and bool(snoop.get("operational_vlans") or snoop.get("configured_vlans")) and not trust_ports:
            root_causes.append("[DHCP Snooping] Activo sin ningun puerto trusted (bloquea asignacion DHCP)")
            action_plan.append("Configurar 'ip dhcp snooping trust' en el puerto uplink hacia el servidor DHCP")
            status = "CRIT"

        snoop_drops = int((snoop.get("stats", {}) if isinstance(snoop.get("stats"), dict) else {}).get("dropped", 0) or 0)
        if snoop_drops > 0:
            root_causes.append(f"[DHCP Snooping] {snoop_drops} paquete(s) DHCP descartado(s) en puertos untrusted")
            action_plan.append("Auditar posible Rogue DHCP con: show ip dhcp snooping statistics")
            if status != "CRIT":
                status = "WARN"

        dai_drops = int(dai.get("total_dropped", 0) or 0)
        if dai_drops > 0:
            root_causes.append(f"[ARP Inspection] DAI descarto {dai_drops} trama(s) ARP")
            action_plan.append("Verificar bindings y estadisticas DAI con: show ip arp inspection statistics")
            if status != "CRIT":
                status = "WARN"

        if l3_data and l3_data.get("management_interfaces") and not l3_data.get("default_gateway"):
            root_causes.append("[Gestion L3] Switch con SVI de gestion sin default-gateway configurado")
            action_plan.append("Configurar puerta de enlace con: ip default-gateway <IP_GATEWAY>")
            if status != "CRIT":
                status = "WARN"

        # 5e. Incorporar hallazgos normalizados emitidos por cualquier perfil multi-vendor si no hay causas aún
        raw_findings = switch_audit.get("findings", []) if isinstance(switch_audit.get("findings"), list) else []
        if raw_findings and not root_causes:
            for item in raw_findings[:5]:
                if not isinstance(item, dict):
                    continue
                sev = str(item.get("severity", "INFO")).upper()
                area = str(item.get("area", "Switch"))
                msg = str(item.get("message", "")).strip()
                rec = str(item.get("recommendation", "")).strip()
                if msg:
                    root_causes.append(f"[{area}] {msg}")
                if rec and rec not in action_plan:
                    action_plan.append(rec)
                if sev == "CRIT":
                    status = "CRIT"
                elif sev == "WARN" and status != "CRIT":
                    status = "WARN"

        # 6. Eventos críticos en syslog si aún no hay hallazgos
        crit_logs = logs.get("critical_events", []) if isinstance(logs.get("critical_events"), list) else []
        if crit_logs and not root_causes:
            root_causes.append(f"[Logs] Se registraron {len(crit_logs)} evento(s) relevante(s) en syslog reciente")
            action_plan.append("Inspeccionar eventos recientes en detalle con: show logging")
            if status != "CRIT":
                status = "WARN"

        if not root_causes:
            root_causes.append(
                f"Switch {hostname} en estado nominal. Sin puertos err-disabled, fallas PoE ni alertas de hardware."
            )
            action_plan.append("Mantener respaldo de configuracion y monitoreo preventivo de interfaces.")

        summary_suffix = f" [{reason}]" if reason else ""
        summary = f"Diagnóstico Switch {hostname} ({vendor} - {category}): Estado {status}.{summary_suffix}"
        return {
            "summary": summary,
            "overall_status": status,
            "root_causes": root_causes,
            "action_plan": action_plan,
        }

    def _generate_local_fallback_analysis(self, data: Dict[str, Any], reason: str = "") -> Dict[str, Any]:
        """
        Rule-based heuristic fallback analysis when Gemini API is unreachable.
        Evaluates the network stack layer by layer (OSI Top-Down) and all hardware subsystems.
        """
        switch_audit = self._extract_switch_audit(data)
        if switch_audit is not None:
            return self._generate_switch_local_fallback_analysis(data, switch_audit, reason=reason)
        telemetry = data.get("telemetry", {}) if isinstance(data.get("telemetry"), dict) else {}
        osi = data.get("osi_network") or telemetry.get("osi_network") or telemetry.get("osi", {})
        osi = osi if isinstance(osi, dict) else {}
        hw = data.get("hardware") or telemetry.get("hardware", {})
        hw = hw if isinstance(hw, dict) else {}
        hw_audit = data.get("hardware_audit") or telemetry.get("hardware_audit", {})
        hw_audit = hw_audit if isinstance(hw_audit, dict) else {}
        malware_audit = data.get("malware_audit") or telemetry.get("malware_audit", {})
        malware_audit = malware_audit if isinstance(malware_audit, dict) else {}
        perf_audit = data.get("performance_audit") or telemetry.get("performance_audit", {})
        perf_audit = perf_audit if isinstance(perf_audit, dict) else {}
        stab_audit = data.get("stability_audit") or telemetry.get("stability_audit", {})
        stab_audit = stab_audit if isinstance(stab_audit, dict) else {}
        stor_audit = data.get("storage_audit") or telemetry.get("storage_audit", {})
        stor_audit = stor_audit if isinstance(stor_audit, dict) else {}
        periph_audit = data.get("peripherals_audit") or telemetry.get("peripherals_audit", {})
        periph_audit = periph_audit if isinstance(periph_audit, dict) else {}
        dom_audit = data.get("domain_audit") or telemetry.get("domain_audit", {})
        dom_audit = dom_audit if isinstance(dom_audit, dict) else {}
        os_type = str(data.get("os_type", "")).upper()
        category = str(data.get("category", "")).upper()

        root_causes: List[str] = []
        action_plan: List[str] = []
        status = "OK"

        # 1. Check Hardware (CPU & RAM)
        cpu_usage = telemetry.get("cpu_percent") or telemetry.get("cpu_usage")
        if cpu_usage is None and hw_audit.get("cpu"):
            cpu_usage = hw_audit["cpu"].get("load_pct")
        if cpu_usage and isinstance(cpu_usage, (int, float)) and cpu_usage > 90:
            root_causes.append(f"[Hardware] Uso crítico de CPU al {cpu_usage}%")
            cmd = "Get-Process | Sort-Object CPU -Descending | Select-Object -First 5" if os_type == "WINDOWS" else "top -b -n 1 | head -n 15"
            action_plan.append(f"Identificar procesos saturando la CPU: {cmd}")
            status = "WARN"

        mem_usage = telemetry.get("ram_percent") or telemetry.get("ram_usage")
        if mem_usage is None and hw_audit.get("memory"):
            mem_usage = hw_audit["memory"].get("usage_pct")
        if mem_usage and isinstance(mem_usage, (int, float)) and mem_usage > 90:
            root_causes.append(f"[Hardware] Saturación de memoria RAM ({mem_usage}%)")
            action_plan.append("Reiniciar servicios o expandir memoria RAM del host")
            status = "WARN"

        # 1.1 CPU Thermals & Throttling
        cpu_info = hw_audit.get("cpu", {}) if isinstance(hw_audit.get("cpu"), dict) else {}
        cpu_temp = cpu_info.get("temp_c") or telemetry.get("cpu_temp_c")
        if cpu_temp is not None:
            try:
                temp_val = float(cpu_temp)
                if temp_val > 85:
                    root_causes.append(f"[Térmica] Temperatura crítica de CPU ({temp_val}°C): Riesgo de estrangulamiento térmico y apagado")
                    action_plan.append("Limpiar ventiladores/disipador y reemplazar pasta térmica")
                    status = "CRIT"
                elif temp_val > 75:
                    root_causes.append(f"[Térmica] Temperatura elevada en procesador ({temp_val}°C)")
                    action_plan.append("Verificar flujo de aire del chasis y carga térmica")
                    if status != "CRIT":
                        status = "WARN"
            except (ValueError, TypeError):
                pass

        # 1.2 Storage & SMART Health
        storage_info = hw_audit.get("storage", {}) if isinstance(hw_audit.get("storage"), dict) else {}
        p_drives = storage_info.get("physical_drives", []) if isinstance(storage_info.get("physical_drives"), list) else []
        for pd in p_drives:
            if isinstance(pd, dict) and pd.get("smart_fail") is True:
                d_name = pd.get("model") or pd.get("name") or "Unidad de almacenamiento"
                root_causes.append(f"[Almacenamiento] Falla predictiva SMART en disco {d_name}. Daño inminente.")
                action_plan.append(f"Respaldar datos de inmediato y sustituir la unidad de disco {d_name}.")
                status = "CRIT"

        vols = storage_info.get("volumes", []) if isinstance(storage_info.get("volumes"), list) else []
        for v in vols:
            if isinstance(v, dict):
                d_id = v.get("drive") or v.get("mount") or "Volumen"
                free_pct = v.get("free_pct")
                use_pct = v.get("use_pct")
                try:
                    if free_pct is not None:
                        f_pct = float(free_pct)
                        if f_pct < 5:
                            root_causes.append(f"[Almacenamiento] Espacio crítico en volumen {d_id} (< 5% libre)")
                            action_plan.append(f"Liberar espacio urgentemente en unidad {d_id}")
                            status = "CRIT"
                        elif f_pct < 10:
                            root_causes.append(f"[Almacenamiento] Poco espacio libre en volumen {d_id} (< 10% libre)")
                            action_plan.append(f"Limpiar archivos temporales y depurar volumen {d_id}")
                            if status != "CRIT":
                                status = "WARN"
                    elif use_pct is not None:
                        u_pct = float(str(use_pct).replace("%", ""))
                        if u_pct > 95:
                            root_causes.append(f"[Almacenamiento] Espacio crítico en montaje {d_id} ({u_pct}% en uso)")
                            action_plan.append(f"Liberar espacio en partición {d_id}")
                            status = "CRIT"
                        elif u_pct > 90:
                            root_causes.append(f"[Almacenamiento] Partición casi llena en {d_id} ({u_pct}% en uso)")
                            action_plan.append(f"Limpiar registros y archivos en {d_id}")
                            if status != "CRIT":
                                status = "WARN"
                except (ValueError, TypeError):
                    pass

        # 1.3 Battery Status
        bat_info = hw_audit.get("battery") if isinstance(hw_audit.get("battery"), dict) else None
        if bat_info and bat_info.get("present"):
            b_ch = bat_info.get("charge_pct")
            b_st = str(bat_info.get("status", "")).lower()
            try:
                if b_ch is not None and float(b_ch) < 10 and ("discharg" in b_st or "descarg" in b_st):
                    root_causes.append(f"[Energía] Batería crítica ({b_ch}%) sin conexión AC")
                    action_plan.append("Conectar el adaptador de corriente inmediatamente")
                    if status != "CRIT":
                        status = "WARN"
            except (ValueError, TypeError):
                pass

        # 2. Check OSI Layer 1 & 2 (Physical & Data Link)
        l1 = osi.get("l1_physical", {}) if isinstance(osi.get("l1_physical"), dict) else {}
        l2 = osi.get("l2_datalink", {}) if isinstance(osi.get("l2_datalink"), dict) else {}
        carrier = l1.get("carrier") or l1.get("link_carrier")
        oper_st = str(l1.get("status") or l1.get("operstate") or "").upper()
        if str(carrier) in ("0", "False", "false") or oper_st == "DOWN":
            root_causes.append("[L1 Física] Interfaz de red desconectada o cable desconectado")
            action_plan.append("Verificar conexión física del cable RJ45 o encender el adaptador de red")
            status = "CRIT"

        wifi = l2.get("wifi", {}) if isinstance(l2.get("wifi"), dict) else {}
        wifi_sig = wifi.get("signal_pct") or wifi.get("signal")
        if wifi_sig is not None:
            try:
                sig_val = int(wifi_sig)
                if sig_val < 35:
                    root_causes.append(f"[L2 Enlace] Señal Wi-Fi deficiente ({sig_val}%), alta probabilidad de pérdida de paquetes")
                    action_plan.append("Reubicar el equipo más cerca del Access Point o cambiar a banda 5 GHz")
                    if status != "CRIT":
                        status = "WARN"
            except (ValueError, TypeError):
                pass

        # 3. Check OSI Layer 3 (Network, IP, Gateway, Ping)
        l3 = osi.get("l3_network", {}) if isinstance(osi.get("l3_network"), dict) else {}
        ip_addr = str(l3.get("ip") or telemetry.get("ip") or "")
        if "169.254." in ip_addr:
            root_causes.append("[L3 Red] Dirección APIPA (169.254.x.x): Falla de negociación DHCP")
            dhcp_cmd = "ipconfig /renew" if os_type == "WINDOWS" else "sudo dhclient -r && sudo dhclient"
            action_plan.append(f"Renovar concesión DHCP: {dhcp_cmd} o revisar servidor DHCP")
            status = "CRIT"

        ping_gw = l3.get("ping_gateway") if "ping_gateway" in l3 else telemetry.get("ping_gateway")
        if ping_gw is False:
            root_causes.append("[L3 Red] Puerta de enlace (Default Gateway) no responde a ping ICMP")
            gw_cmd = "Test-Connection (Get-NetRoute -DestinationPrefix '0.0.0.0/0').NextHop" if os_type == "WINDOWS" else "ip route show default"
            action_plan.append(f"Verificar ruta y enlace hacia Gateway: {gw_cmd}")
            status = "CRIT"

        ping_ext = l3.get("ping_internet") if "ping_internet" in l3 else telemetry.get("ping_internet")
        if ping_gw is True and ping_ext is False:
            root_causes.append("[L3 Red] Gateway responde pero no hay salida a Internet (8.8.8.8)")
            action_plan.append("Revisar conexión WAN del router o estado del enlace del ISP")
            status = "CRIT"

        # 4. Check OSI Layer 7 (Application: DNS & Captive Portal)
        l7 = osi.get("l7_application", {}) if isinstance(osi.get("l7_application"), dict) else {}
        captive = l7.get("captive_portal") or l7.get("captive_portal_detected")
        if captive:
            root_causes.append("[L7 Aplicación] Portal cautivo detectado bloqueando tráfico web hacia Internet")
            action_plan.append("Abrir navegador web en el host para autenticarse en el portal de red")
            if status != "CRIT":
                status = "WARN"

        dns_ok = l7.get("dns_ok") if "dns_ok" in l7 else l7.get("dns_resolution_ok")
        if dns_ok is False:
            if ping_ext is True:
                root_causes.append("[L7 Aplicación] Falla de resolución DNS mientras la conectividad IP externa funciona")
                dns_cmd = "Set-DnsClientServerAddress -InterfaceAlias '*' -ServerAddresses 8.8.8.8,1.1.1.1" if os_type == "WINDOWS" else "echo 'nameserver 8.8.8.8' | sudo tee /etc/resolv.conf"
                action_plan.append(f"Cambiar servidores DNS a públicos (8.8.8.8 / 1.1.1.1): {dns_cmd}")
            else:
                root_causes.append("[L7 Aplicación] Falla de resolución DNS por falta de salida a red")
                action_plan.append("Resolver primero la conectividad de Capa 3 antes del servicio de nombres")
            status = "CRIT"

        # 5. Check Malware / Threat Analysis
        is_malware_scan = bool("MALWARE" in category or "VIRUS" in category or malware_audit)
        defs = malware_audit.get("defenses", {}) if isinstance(malware_audit.get("defenses"), dict) else {}
        av_name = defs.get("antivirus_name") or telemetry.get("antivirus_enabled")
        av_act = defs.get("antivirus_active") if "antivirus_active" in defs else telemetry.get("antivirus_active")

        if is_malware_scan:
            if av_act is False or (av_name is not None and str(av_name).strip() in ("Ninguno", "None", "")):
                root_causes.append("[Seguridad] Protección antivirus desactivada o ausente en el endpoint")
                av_cmd = "Set-MpPreference -DisableRealtimeMonitoring $false" if os_type == "WINDOWS" else "sudo systemctl start clamav-daemon"
                action_plan.append(f"Activar de inmediato la protección en tiempo real: {av_cmd}")
                status = "CRIT"
        else:
            if av_act is False or telemetry.get("antivirus_enabled") is False:
                root_causes.append("[Seguridad] Protección antivirus desactivada en el host")
                action_plan.append("Habilitar Windows Defender o software antivirus corporativo")
                status = "CRIT"

        fw_enabled = defs.get("firewall_enabled")
        if fw_enabled is False:
            root_causes.append("[Seguridad] Cortafuegos (Firewall) deshabilitado en el endpoint")
            fw_cmd = "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True" if os_type == "WINDOWS" else "sudo ufw enable"
            action_plan.append(f"Habilitar cortafuegos local: {fw_cmd}")
            if status != "CRIT":
                status = "WARN"

        susp_procs = malware_audit.get("suspicious_processes", []) if isinstance(malware_audit.get("suspicious_processes"), list) else []
        for sp in susp_procs:
            if isinstance(sp, dict):
                p_name = sp.get("name") or "proceso"
                p_pid = sp.get("pid") or "?"
                p_rsn = sp.get("reason") or "Ubicación anómala"
                root_causes.append(f"[Malware/Procesos] Proceso sospechoso en ejecución: {p_name} (PID {p_pid}) - {p_rsn}")
                kill_cmd = f"Stop-Process -Id {p_pid} -Force" if os_type == "WINDOWS" else f"kill -9 {p_pid}"
                action_plan.append(f"Aislar y terminar proceso anómalo {p_name} (PID {p_pid}): {kill_cmd}")
                status = "CRIT"

        net_c2 = malware_audit.get("network_c2", {}) if isinstance(malware_audit.get("network_c2"), dict) else {}
        susp_conns = [c for c in net_c2.get("established_connections", []) if isinstance(c, dict) and c.get("suspicious")]
        for sc in susp_conns:
            rip = sc.get("remote_ip")
            rport = sc.get("remote_port")
            p_own = sc.get("process") or "desconocido"
            root_causes.append(f"[Malware/C2] Conexión establecida a socket C2 sospechoso: {rip}:{rport} (Proceso: {p_own})")
            action_plan.append(f"Bloquear tráfico hacia {rip}:{rport} en el firewall perimetral y desconectar equipo de la red")
            status = "CRIT"

        if net_c2.get("hosts_file_hijack") is True:
            root_causes.append("[Malware/Hosts] Archivo hosts alterado: Redirección maliciosa de dominios de antivirus o repositorios")
            h_cmd = "notepad C:\\Windows\\System32\\drivers\\etc\\hosts" if os_type == "WINDOWS" else "sudo nano /etc/hosts"
            action_plan.append(f"Restaurar archivo hosts original y depurar entradas ilegítimas: {h_cmd}")
            status = "CRIT"

        recent_arts = malware_audit.get("recent_artifacts", []) if isinstance(malware_audit.get("recent_artifacts"), list) else []
        if recent_arts:
            root_causes.append(f"[Malware/Staging] Detectados {len(recent_arts)} ejecutables/scripts recientes creados en carpetas temporales (<7 días)")
            action_plan.append("Inspeccionar y eliminar binarios staging sospechosos en directorios temporales")
            if status != "CRIT":
                status = "WARN"

        # 6. Check Performance Audit (RENDIMIENTO)
        if perf_audit:
            try:
                p_swap = float(perf_audit.get("swap_percent") or 0)
                if p_swap > 85:
                    root_causes.append(f"[Rendimiento] Uso crítico de Swap/PageFile ({p_swap:.1f}%) indicando presión severa de memoria")
                    action_plan.append("Cerrar procesos con mayor consumo de RAM o ampliar la memoria física")
                    status = "CRIT"
                elif p_swap > 50:
                    root_causes.append(f"[Rendimiento] Uso elevado de Swap/PageFile ({p_swap:.1f}%)")
                    action_plan.append("Revisar procesos en memoria y reducir carga de aplicaciones simultáneas")
                    if status != "CRIT":
                        status = "WARN"
            except (ValueError, TypeError):
                pass

            try:
                p_up = float(perf_audit.get("uptime_hours") or 0)
                if p_up > 336:
                    root_causes.append(f"[Rendimiento] Equipo con {p_up:.0f} horas sin reinicio real (>14 días)")
                    action_plan.append("Programar un reinicio completo del equipo para liberar memoria y aplicar parches pendientes")
                    if status != "CRIT":
                        status = "WARN"
            except (ValueError, TypeError):
                pass

            try:
                p_load = perf_audit.get("load_1m")
                p_cores = max(1, int(perf_audit.get("cpu_cores") or 1))
                if p_load is not None:
                    ratio = float(p_load) / float(p_cores)
                    if ratio > 3.0:
                        root_causes.append(f"[Rendimiento] Sobrecarga crítica de CPU (load 1m {p_load} en {p_cores} núcleos)")
                        action_plan.append("Auditar procesos activos con: ps -eo pid,comm,%cpu --sort=-%cpu | head -n 10")
                        status = "CRIT"
                    elif ratio > 1.5:
                        root_causes.append(f"[Rendimiento] Carga elevada de CPU (load 1m {p_load} en {p_cores} núcleos)")
                        action_plan.append("Identificar procesos con mayor uso de CPU y revisar tareas en segundo plano")
                        if status != "CRIT":
                            status = "WARN"
            except (ValueError, TypeError):
                pass

            if int(perf_audit.get("oom_kills_recent") or 0) > 0:
                root_causes.append("[Rendimiento] Eventos recientes de OOM-Killer detectados (el kernel terminó procesos por falta de RAM)")
                action_plan.append("Revisar procesos terminados con: journalctl -b -k | grep -i oom")
                status = "CRIT"

            if int(perf_audit.get("io_wait_procs") or 0) >= 3:
                root_causes.append(f"[Rendimiento] {perf_audit.get('io_wait_procs')} procesos bloqueados en espera de I/O (estado D)")
                action_plan.append("Verificar latencia de disco o montajes de red colgados")
                if status != "CRIT":
                    status = "WARN"

            if int(perf_audit.get("startup_count") or 0) > 12:
                root_causes.append(f"[Rendimiento] Exceso de elementos en inicio automático ({perf_audit.get('startup_count')})")
                cmd_st = "Abrir Administrador de Tareas > Aplicaciones de arranque y deshabilitar innecesarias" if os_type == "WINDOWS" else "Revisar ~/.config/autostart y systemctl --user list-unit-files --state=enabled"
                action_plan.append(cmd_st)
                if status != "CRIT":
                    status = "WARN"

            pwr_plan = str(perf_audit.get("power_plan") or "").lower()
            if any(tok in pwr_plan for tok in ("ahorro", "power saver", "power-saver", "powersave")):
                root_causes.append(f"[Rendimiento] Plan de energía restrictivo activo ({perf_audit.get('power_plan')})")
                pwr_cmd = "powercfg /setactive SCHEME_BALANCED" if os_type == "WINDOWS" else "powerprofilesctl set balanced"
                action_plan.append(f"Cambiar a plan equilibrado si el equipo está conectado a corriente: {pwr_cmd}")
                if status != "CRIT":
                    status = "WARN"

        # 7. Check Stability Audit (ESTABILIDAD)
        if stab_audit:
            bsod_cnt = int(stab_audit.get("bsod_count") or 0)
            unexp_cnt = int(stab_audit.get("unexpected_shutdowns") or 0)
            if bsod_cnt > 0 or unexp_cnt > 0:
                root_causes.append(f"[Estabilidad] Detectados {bsod_cnt} BSOD y {unexp_cnt} apagado(s) inesperado(s) recientes")
                st_cmd = "Analizar minidumps en C:\\Windows\\Minidump y eventos Kernel-Power 41 / BugCheck 1001" if os_type == "WINDOWS" else "Revisar logs de kernel con: journalctl -b -1 -p err..emerg"
                action_plan.append(st_cmd)
                status = "CRIT"

            ro_m = stab_audit.get("readonly_mounts") if isinstance(stab_audit.get("readonly_mounts"), list) else []
            if ro_m:
                root_causes.append(f"[Estabilidad] Sistema de archivos remontado en solo lectura: {', '.join(str(x) for x in ro_m)}")
                action_plan.append("Respaldar datos de inmediato y programar verificación de integridad (fsck) en modo rescate")
                status = "CRIT"

            f_svcs = stab_audit.get("failed_services") if isinstance(stab_audit.get("failed_services"), list) else []
            if f_svcs:
                root_causes.append(f"[Estabilidad] {len(f_svcs)} servicio(s) del sistema detenidos o fallidos: {', '.join(str(s) for s in f_svcs[:5])}")
                svc_cmd = f"Get-Service {', '.join(str(s) for s in f_svcs[:3])} | Restart-Service" if os_type == "WINDOWS" else f"sudo systemctl status {f_svcs[0]}"
                action_plan.append(f"Inspeccionar y recuperar servicios fallidos: {svc_cmd}")
                if status != "CRIT":
                    status = "WARN"

            d_errs = stab_audit.get("driver_errors") if isinstance(stab_audit.get("driver_errors"), list) else []
            if d_errs:
                root_causes.append(f"[Estabilidad] {len(d_errs)} dispositivo(s) con error de controlador en el sistema")
                action_plan.append("Actualizar o reinstalar controladores con código de error en el Administrador de Dispositivos")
                if status != "CRIT":
                    status = "WARN"

            crashes = (stab_audit.get("app_crashes") or []) if isinstance(stab_audit.get("app_crashes"), list) else []
            cdumps = (stab_audit.get("coredumps") or []) if isinstance(stab_audit.get("coredumps"), list) else []
            if len(crashes) + len(cdumps) > 0:
                root_causes.append(f"[Estabilidad] Se registraron {len(crashes) + len(cdumps)} cierre(s) inesperado(s) de aplicaciones")
                action_plan.append("Revisar actualizaciones y registros de las aplicaciones afectadas")
                if status != "CRIT":
                    status = "WARN"

            if stab_audit.get("reboot_pending") is True:
                root_causes.append("[Estabilidad] Reinicio del sistema operativo pendiente por actualizaciones")
                action_plan.append("Reiniciar el equipo para completar la instalación de parches del sistema")
                if status != "CRIT":
                    status = "WARN"

        # 8. Check Storage Audit (ALMACENAMIENTO)
        if stor_audit:
            s_vols = stor_audit.get("volumes") if isinstance(stor_audit.get("volumes"), list) else []
            for v in s_vols:
                if not isinstance(v, dict):
                    continue
                lbl = v.get("mount") or v.get("drive") or "Volumen"
                try:
                    u_pct = float(v["use_pct"]) if v.get("use_pct") is not None else (100.0 - float(v.get("free_pct", 100.0)))
                    if u_pct >= 95:
                        root_causes.append(f"[Almacenamiento] Espacio crítico en {lbl} ({u_pct:.1f}% utilizado)")
                        action_plan.append(f"Liberar espacio urgentemente en {lbl} revisando las carpetas más pesadas detectadas")
                        status = "CRIT"
                    elif u_pct >= 85:
                        root_causes.append(f"[Almacenamiento] Ocupación alta en {lbl} ({u_pct:.1f}% utilizado)")
                        action_plan.append(f"Depurar archivos temporales, descargas y cachés en {lbl}")
                        if status != "CRIT":
                            status = "WARN"
                except (ValueError, TypeError):
                    pass

            s_inos = stor_audit.get("inodes") if isinstance(stor_audit.get("inodes"), list) else []
            for ino in s_inos:
                if not isinstance(ino, dict):
                    continue
                try:
                    ipct = float(ino.get("iuse_pct") or 0)
                    if ipct >= 95:
                        root_causes.append(f"[Almacenamiento] Agotamiento crítico de inodos en {ino.get('mount', '/')} ({ipct:.0f}%)")
                        action_plan.append("Localizar directorios con millones de archivos pequeños en /var/spool, /tmp o cachés")
                        status = "CRIT"
                    elif ipct >= 85:
                        root_causes.append(f"[Almacenamiento] Uso elevado de inodos en {ino.get('mount', '/')} ({ipct:.0f}%)")
                        action_plan.append("Revisar y depurar directorios con alta densidad de archivos temporales")
                        if status != "CRIT":
                            status = "WARN"
                except (ValueError, TypeError):
                    pass

            s_derrs = stor_audit.get("disk_errors") if isinstance(stor_audit.get("disk_errors"), list) else []
            s_ro = stor_audit.get("readonly_mounts") if isinstance(stor_audit.get("readonly_mounts"), list) else []
            if s_derrs or s_ro:
                root_causes.append(f"[Almacenamiento] Se detectaron {len(s_derrs)} error(es) de disco/FS y {len(s_ro)} montaje(s) en solo lectura")
                fs_cmd = "chkdsk C: /scan" if os_type == "WINDOWS" else "sudo smartctl -a /dev/nvme0n1 || dmesg | grep -iE 'ext4|i/o error'"
                action_plan.append(f"Respaldar datos prioritarios y verificar integridad del disco: {fs_cmd}")
                status = "CRIT"

            del_o = stor_audit.get("deleted_open_files") if isinstance(stor_audit.get("deleted_open_files"), list) else []
            if del_o:
                root_causes.append(f"[Almacenamiento] {len(del_o)} archivo(s) borrado(s) siguen abiertos por procesos reteniendo espacio")
                action_plan.append("Reiniciar los servicios/procesos que mantienen descriptores eliminados abiertos (lsof +L1)")
                if status != "CRIT":
                    status = "WARN"

        # 9. Check Peripherals Audit (PERIFERICOS)
        if periph_audit:
            p_printers = periph_audit.get("printers") if isinstance(periph_audit.get("printers"), list) else []
            if periph_audit.get("spooler_running") is False and p_printers:
                root_causes.append(f"[Periféricos] Servicio de impresión ({periph_audit.get('spooler_service', 'Spooler')}) detenido con impresoras configuradas")
                sp_cmd = "Restart-Service Spooler" if os_type == "WINDOWS" else "sudo systemctl restart cups"
                action_plan.append(f"Iniciar servicio de impresión: {sp_cmd}")
                status = "CRIT"

            p_jobs = periph_audit.get("print_jobs") if isinstance(periph_audit.get("print_jobs"), list) else []
            if p_jobs:
                root_causes.append(f"[Periféricos] {len(p_jobs)} trabajo(s) pendiente(s) o atascado(s) en la cola de impresión")
                cl_cmd = "Get-Printer | Get-PrintJob | Remove-PrintJob" if os_type == "WINDOWS" else "cancel -a"
                action_plan.append(f"Revisar y purgar trabajos bloqueados en cola: {cl_cmd}")
                if status != "CRIT":
                    status = "WARN"

            bad_pr = [
                p.get("name", "Impresora") for p in p_printers
                if isinstance(p, dict) and any(k in str(p.get("status", "")).lower() for k in ("error", "offline", "jam", "stopped"))
            ]
            if bad_pr:
                root_causes.append(f"[Periféricos] Impresora(s) en estado Offline/Error: {', '.join(bad_pr[:3])}")
                action_plan.append("Verificar conectividad de red/USB, papel y estado físico de la impresora")
                if status != "CRIT":
                    status = "WARN"

            p_pnp = periph_audit.get("pnp_errors") if isinstance(periph_audit.get("pnp_errors"), list) else []
            p_usbe = periph_audit.get("usb_kernel_errors") if isinstance(periph_audit.get("usb_kernel_errors"), list) else []
            if p_pnp or p_usbe:
                root_causes.append(f"[Periféricos] Detectados {len(p_pnp)} error(es) PnP y {len(p_usbe)} error(es) de bus USB")
                action_plan.append("Reconectar periféricos afectados en otro puerto USB y reinstalar controladores")
                if status != "CRIT":
                    status = "WARN"

        # 10. Check Domain & Session Audit (DOMINIO)
        if dom_audit:
            d_ident = dom_audit.get("identity") if isinstance(dom_audit.get("identity"), dict) else {}
            d_dir = dom_audit.get("directory") if isinstance(dom_audit.get("directory"), dict) else {}
            d_time = dom_audit.get("time_sync") if isinstance(dom_audit.get("time_sync"), dict) else {}
            d_drives = dom_audit.get("mapped_drives") if isinstance(dom_audit.get("mapped_drives"), list) else []
            d_certs = dom_audit.get("expiring_certs") if isinstance(dom_audit.get("expiring_certs"), list) else []

            if d_ident.get("temp_profile") is True:
                root_causes.append("[Dominio/Sesión] El usuario inició con un PERFIL TEMPORAL (TEMP): riesgo de pérdida de archivos locales al cerrar sesión")
                action_plan.append("Respaldar archivos del escritorio/descargas y reparar la clave ProfileList (.bak) en el registro")
                status = "CRIT"

            dom_joined = bool(d_dir.get("domain_joined", False))
            if dom_joined and d_dir.get("directory_service_ok") is False:
                root_causes.append(f"[Dominio/Sesión] Servicio de integración de dominio ({d_dir.get('directory_service')}) caído")
                action_plan.append(f"Reiniciar servicio de dominio: sudo systemctl restart {d_dir.get('directory_service', 'sssd')}")
                status = "CRIT"

            try:
                off_s = abs(float(d_time.get("offset_seconds") or 0))
            except (ValueError, TypeError):
                off_s = 0.0
            if d_time.get("synchronized") is False or off_s > 300:
                root_causes.append(f"[Dominio/Sesión] Reloj NTP del sistema sin sincronizar o desfasado ({off_s:.0f}s): puede romper Kerberos, SSO y TLS")
                ntp_cmd = "w32tm /resync /force" if os_type == "WINDOWS" else "sudo timedatectl set-ntp true"
                action_plan.append(f"Forzar resincronización horaria NTP: {ntp_cmd}")
                status = "CRIT" if dom_joined else ("CRIT" if status == "CRIT" else "WARN")

            bad_drv = [d.get("name", "Unidad") for d in d_drives if isinstance(d, dict) and d.get("accessible") is False]
            if bad_drv:
                root_causes.append(f"[Dominio/Sesión] Unidad(es) de red inaccesible(s): {', '.join(bad_drv[:4])}")
                action_plan.append("Validar conectividad VPN/SMB hacia el servidor de archivos y renovar credenciales")
                if status != "CRIT":
                    status = "WARN"

            if d_certs:
                root_causes.append(f"[Dominio/Sesión] {len(d_certs)} certificado(s) personal(es) vencido(s) o por expirar en <30 días")
                action_plan.append("Renovar certificados próximos a caducar antes de que afecten VPN, Wi-Fi 802.1X o correo")
                if status != "CRIT":
                    status = "WARN"

        # 11. Quick triage checks in GENERAL
        try:
            r_disk = telemetry.get("root_disk_use_pct")
            if r_disk is not None and not stor_audit:
                rd_val = float(r_disk)
                if rd_val >= 95:
                    root_causes.append(f"[General/Disco] Unidad principal casi llena ({rd_val:.0f}% en uso)")
                    action_plan.append("Ejecutar análisis de ALMACENAMIENTO para localizar carpetas pesadas y liberar espacio")
                    status = "CRIT"
                elif rd_val >= 85:
                    root_causes.append(f"[General/Disco] Espacio reducido en unidad principal ({rd_val:.0f}% en uso)")
                    action_plan.append("Ejecutar análisis de ALMACENAMIENTO para revisar carpetas y cachés")
                    if status != "CRIT":
                        status = "WARN"
        except (ValueError, TypeError):
            pass

        if int(telemetry.get("failed_services_count") or 0) > 0 and not stab_audit:
            root_causes.append(f"[General/Servicios] {telemetry.get('failed_services_count')} servicio(s) fallidos en el sistema")
            action_plan.append("Ejecutar análisis ESTAB. / FALLOS o revisar con: systemctl --failed")
            if status != "CRIT":
                status = "WARN"

        if not root_causes:
            if "MALWARE" in category or "VIRUS" in category or malware_audit:
                root_causes.append("Auditoría de seguridad nominal. No se detectaron indicios de malware, procesos anómalos ni sockets C2.")
                action_plan.append("Mantener definiciones antivirus actualizadas y realizar análisis periódicos.")
            elif "RENDIMIENTO" in category or perf_audit:
                root_causes.append("Rendimiento nominal: CPU, RAM, paginación y arranque dentro de parámetros saludables.")
                action_plan.append("Mantener reinicios periódicos y controlar aplicaciones en el inicio automático.")
            elif "ESTAB" in category or stab_audit:
                root_causes.append("Estabilidad nominal: sin BSOD, apagados inesperados, errores de controladores ni servicios caídos.")
                action_plan.append("Mantener actualizaciones de controladores y sistema operativo al día.")
            elif "ALMACENAMIENTO" in category or stor_audit:
                root_causes.append("Almacenamiento nominal: volúmenes con espacio disponible saludable y sin errores de sistema de archivos.")
                action_plan.append("Mantener depuración periódica de temporales y respaldos actualizados.")
            elif "PERIFERICO" in category or periph_audit:
                root_causes.append("Periféricos nominales: subsistema de impresión, bus USB y dispositivos multimedia operativos.")
                action_plan.append("Sin acciones correctivas requeridas en este momento.")
            elif "DOMINIO" in category or dom_audit:
                root_causes.append("Sesión y dominio nominales: identidad, sincronización horaria y recursos corporativos en orden.")
                action_plan.append("Mantener monitoreo de expiración de certificados y sincronización NTP.")
            elif "HARDWARE" in category or hw_audit:
                root_causes.append("Subsistemas de hardware nominales (CPU, RAM, Discos y Firmware).")
                action_plan.append("Mantener monitoreo preventivo y ventilación adecuada.")
            else:
                root_causes.append("Diagnóstico general nominal: conectividad, recursos base y estado operativo sin anomalías.")
                action_plan.append("Mantener monitoreo preventivo y parches de seguridad al día.")

        summary_suffix = f" [{reason}]" if reason else ""
        summary = f"Diagnóstico {category} ({os_type}): Estado general {status}.{summary_suffix}"

        return {
            "summary": summary,
            "overall_status": status,
            "root_causes": root_causes,
            "action_plan": action_plan,
        }
