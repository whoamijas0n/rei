<div align="center">

<img src="img/logo.png" alt="logo" width="500" height="auto" />

<h1>REI System</h1>

**Portable Multi-Interface Diagnostic Hub** — Diagnóstico de Switches, Endpoints HID & Telemetría con IA

<br/>

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![Raspberry Pi](https://img.shields.io/badge/Raspberry%20Pi-A22846?style=for-the-badge&logo=Raspberry%20Pi&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Google Gemini](https://img.shields.io/badge/Gemini%20AI-8E75B2?style=for-the-badge&logo=googlegemini&logoColor=white)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue?style=for-the-badge)](LICENSE)

<br/>

<h4>
  <a href="#alcance-del-soporte">[-]  Alcance de Soporte</a>
  &nbsp;|&nbsp;
  <a href="#instalación">[-]  Instalación</a>
  &nbsp;|&nbsp;
  <a href="https://github.com/whoamijas0n/rei/issues/new">[-]  Report Bug</a>
  &nbsp;|&nbsp;
  <a href="https://github.com/whoamijas0n/rei/issues/new">[-]  Request Feature</a>
</h4>

</div>

<br/>

REI es un hub de diagnóstico autónomo de bolsillo diseñado para operaciones de soporte de campo, auditoría de infraestructura de red y triage de endpoints sobre **Raspberry Pi Zero 2 W**. Proporciona una interfaz unificada en pantalla OLED monocromática de 1.3" (`128x64 px`, 1 bit) operada mediante joystick de 5 vías, 3 botones físicos y teclado USB externo, integrando diagnóstico por consola serial de switches gestionables, recolección de telemetría de endpoints Windows/Linux vía USB HID + red USB (RNDIS/ECM), portal web móvil mediante código QR y análisis asistido por Google Gemini con respaldo heurístico local offline.

La arquitectura del sistema sigue un modelo 100% orientado a objetos con separación estricta Productor/Consumidor: el bucle de renderizado OLED corre a **30 FPS fijos** completamente desacoplado de un pool asíncrono de workers (`ThreadPoolExecutor`), contratos explícitos de plugins (`IDiagnosticPlugin` e `ISwitchProfile`), degradación segura cuando el hardware no está presente (framebuffer virtual, servidor HTTP estándar y modo `REI_DRY_RUN=1`) y reportes HTML móviles totalmente autónomos sin dependencias externas.

---

<div align="center">

## Edición Raspberry Pi (`main.py` y `splash.py`)

</div>

### Descripción Técnica

La aplicación principal (`main.py::REIApp`) está optimizada para hardware embebido con 512 MB de RAM (424 MB utilizables) y una pantalla OLED SH1106 de 128x64 píxeles en blanco y negro. Sus pilares técnicos son:

- **Bucle UI fijo a 30 FPS con renderizado diferencial**: `ScreenManager` dibuja sobre un búfer en memoria de 1 bit (`Pillow`) y solo transfiere el frame al bus SPI cuando detecta cambios reales de píxeles, reduciendo la carga de CPU y tráfico SPI.
- **Ejecución asíncrona no bloqueante**: `DiagnosticManager(max_workers=2)` ejecuta cada plugin en hilos trabajadores (`REIWorker`) y encola los resultados en `queue.Queue`. Las transiciones de vista iniciadas desde hilos secundarios se sincronizan de forma segura mediante `REIApp._schedule_ui()`.
- **Sistema visual unificado (`ui/theme.py` y `ui/icons.py`)**: marco perimetral `(1,1)-(126,62)`, ajuste de texto medido en píxeles reales, librería de **87 iconos/alias pixel-art 20x20** cacheados (`IconRenderer`), sanitización a ASCII de 7 bits (`core/parser.py`) y traducción estructurada de errores del sistema a avisos claros en español (`core/errors.py`).
- **Pantalla de arranque temprano (`splash.py`)**: servicio independiente `rei-splash.service` que espera hasta 5 s por `/dev/spidev0.0`, dibuja el logotipo estático `REI` en la GDDRAM del panel con `device.persist = True` y `_managed = False` (evitando resetear los pines `DC`/`RST` al salir) para mantener el logo encendido hasta que `rei.service` toma el control.

---

### Hardware y Sistema Operativo

El entorno de ejecución objetivo verificado en el proyecto es el siguiente:

| Componente | Especificación | Función / Restricción |
|---|---|---|
| Placa SBC | Raspberry Pi Zero 2 W | Quad-core BCM2710A1 @ 1 GHz, **512 MB RAM** (424 MB utilizables), arquitectura `armv7l` |
| Pantalla y Controles | Waveshare 1.3" OLED HAT (SH1106) | `128x64 px` 1-bit, SPI0 a 8 MHz (`DC=GPIO24`, `RST=GPIO25`, `rotate=2`), fallback I2C `0x3C`, joystick 5 vías y 3 botones |
| Alimentación / UPS | PiSugar 3 | Li-Po 1200 mAh, bus I2C-1 en `0x57`, RTC y botón de apagado seguro |
| Expansión I/O (opcional) | Waveshare ETH/USB HUB HAT | Ethernet RTL8152B 10/100 + hub USB 2.0 de 3 puertos sobre el puerto OTG (solo en modo USB Host) |
| Consola Serial (Switches) | Cable USB→RJ45 o USB directo CDC-ACM | Chips FTDI FT232R, CP2102, PL2303, CH340 (`/dev/ttyUSB*`) o consola USB Mini-B/Micro-B/USB-C (`/dev/ttyACM*`, p. ej. Cisco `05a6:0009`) |
| Teclado de Campo | Teclado USB físico o dongle 2.4 GHz | Captura vía Linux `evdev` con hot-plug automático y distribuciones `LATAM`, `ES` y `US` (solo en modo USB Host) |
| Almacenamiento | microSD industrial 32 GB | Pensado para `/` en OverlayFS (solo lectura), `/data` persistente en ext4 y `/tmp` + `/run` en tmpfs |
| Sistema Operativo | Raspberry Pi OS 32-bits Lite (`armv7l`) | Sin entorno gráfico; arranque automático gestionado por `systemd` |

> **Notas críticas de arquitectura de hardware:**
> - **Parámetros de arranque (`config.txt`)**: SPI0 (`/dev/spidev0.0`), I2C-1 (`/dev/i2c-1`) y USB OTG (`dtoverlay=dwc2`) son periféricos de tiempo de arranque. Deben escribirse en la **región sin filtro** de `/boot/firmware/config.txt` (antes del primer encabezado `[sección]`) y requieren **reinicio** para materializarse.
> - **Mantener SPI1 deshabilitado**: los pines `GPIO19`, `GPIO20`, `GPIO21` y `GPIO26` están asignados al joystick y botones del HAT OLED.
> - **Puerto OTG único**: la Raspberry Pi Zero 2 W posee un solo controlador USB OTG, por lo que el **Modo USB Normal (Host)** —necesario para cable consola serial, teclado USB físico y adaptadores USB— y los **Modos HID Gadget** (`/dev/hidg0` + `usb0`) son mutuamente excluyentes y requieren cambio desde `UTILIDADES → MODO USB` (el equipo se apaga de forma segura para aplicar el nuevo perfil en el próximo encendido).

---

### Jerarquía de Navegación y Controles

La estructura del menú OLED se define de forma centralizada en `main.py::_build_menu_hierarchy()`:

```text
MAIN (Nivel 0)
├── UTILIDADES
│   ├── CONEXION DE RED
│   │   ├── VER DIRECCION IP          → IPv4 principal y estado de interfaces (wlan0, eth0, usb0)
│   │   ├── ESCANEAR WI-FI            → Escaneo 2.4/5 GHz + ingreso de clave vía teclado USB
│   │   └── REDES GUARDADAS           → Conectar, cambiar clave, desconectar u olvidar perfiles
│   ├── ESTADO BATERIA                → Telemetría PiSugar 3 (nivel, voltaje, corriente, potencia)
│   ├── ESTADO SISTEMA                → Barras TEMP/RAM/CPU + página de RAM, Uptime y Kernel
│   ├── MODO USB
│   │   ├── MODO USB NORMAL           → dwc2 dr_mode=host (consola serial, teclado USB, periféricos)
│   │   ├── TECLADO HID LINUX         → Gadget compuesto ECM (usb0) + Teclado HID (/dev/hidg0)
│   │   └── TECLADO HID WIN           → Gadget compuesto RNDIS + MS OS 1.0 (usb0) + HID (/dev/hidg0)
│   ├── ACTUALIZACIONES
│   │   ├── ACTUALIZAR SISTEMA        → dpkg + apt-get update/dist-upgrade/autoremove no interactivo
│   │   └── ACTUALIZAR REI            → git fetch + git pull --ff-only desde origin/<rama>
│   └── ALIMENTACION
│       ├── APAGAR                    → Confirmación segura (foco en NO) + os.sync() + poweroff
│       └── REINICIAR                 → Confirmación segura (foco en NO) + os.sync() + reboot
├── SWITCHES
│   ├── CONSOLA SERIAL
│   │   ├── AUTO-DETECTAR             → Detección pasiva/activa de fabricante → 7 categorías de problema
│   │   └── PERFIL MANUAL             → 6 perfiles (Cisco, TP-Link, Aruba-CX, Aruba-OS, Comware, Genérico) → 7 categorías
│   ├── CISCO SSH                     → [Stub reservado] Diagnóstico SSH a switches
│   └── ESCANER SNMP                  → [Stub reservado] Escaneo SNMP v2c/v3 en subred local
├── ENDPOINTS PC
│   ├── WINDOWS HOST
│   │   ├── TECLADO ESPAÑOL (es)      → 9 categorías (General, Red, Rendimiento, Estabilidad, Hardware, Almacenamiento, Periféricos, Dominio, Malware)
│   │   └── TECLADO INGLES (us)       → 9 categorías (General, Red, Rendimiento, Estabilidad, Hardware, Almacenamiento, Periféricos, Dominio, Malware)
│   └── LINUX HOST
│       ├── TECLADO ESPAÑOL (es)      → 9 categorías (General, Red, Rendimiento, Estabilidad, Hardware, Almacenamiento, Periféricos, Dominio, Malware)
│       └── TECLADO INGLES (us)       → 9 categorías (General, Red, Rendimiento, Estabilidad, Hardware, Almacenamiento, Periféricos, Dominio, Malware)
└── BOVEDA / VAULT                    → [Stub reservado] Bóveda de credenciales y llaves SSH
```

Tras completar un diagnóstico de **Consola Serial** o de **Endpoints PC**, REI despliega automáticamente el mazo `POST-DIAGNOSTICO` con dos opciones: **ANALISIS CON IA** (consulta a Gemini o heurística local) e **INFORME SIN IA**, desembocando ambos en la vista `QRCodeView` para abrir el informe en el teléfono móvil.

#### Mapa de Controles Físicos y Teclado

| Control / Tecla | Navegación (Hero / Menú) | Vistas de Detalle / Avisos | Vista QR (`QRCodeView`) | Entrada de Claves (Wi-Fi / Consola) |
|---|---|---|---|---|
| `JOY_LEFT` / `JOY_RIGHT` (Flechas `←` `→`) | Desplaza tarjetas del carrusel circular | Cambia de página en `DetailCardView` / `SystemTelemetryView` o botón en `ConfirmDialogView` | — | — |
| `JOY_UP` / `JOY_DOWN` (Flechas `↑` `↓`) | — | Scroll vertical en listas, avisos y reportes largos | — | — |
| `JOY_PRESS` / `KEY1` / `Enter` / `F1` | Selecciona tarjeta / ejecuta acción | Acepta acción principal o cierra detalle | Sale de la vista QR | Valida y envía contraseña / credencial (`Enter` vacío omite `enable`) |
| `KEY2` / `Tab` / `F2` | — | Refresca telemetría (`on_refresh`) en `DetailCardView` | Alterna URL del QR entre **WIFI/NET** y **USB** (`10.0.0.1`) | Alterna visibilidad de contraseña (Oculta / Visible) |
| `KEY3` / `Esc` / `F3` | Retrocede a la vista anterior (`POP_VIEW`) | Retrocede a la vista anterior | Sale de la vista QR | Cancela y regresa al menú anterior |
| `Backspace` / `Delete` | — | — | — | Borra el último carácter ingresado |
| `F4` o `Ctrl + Space` | Cicla distribución de teclado físico (`LATAM → ES → US`) | Cicla distribución (`LATAM → ES → US`) | Cicla distribución | Cicla distribución en tiempo real (`LA` / `ES` / `US`) |

> **Bloqueo estricto de tareas críticas:** `UpdateProgressView` ignora toda entrada física o de teclado mientras `is_running = True` (actualizaciones APT/Git, inyección HID, sondeo/recolección serial y cambios de modo USB), evitando interrupciones a mitad de operación. En entornos de desarrollo sin hardware GPIO, `USBKeyboardListener` lee `stdin` en modo `cbreak` cuando se ejecuta desde una terminal TTY interactiva.

---

### Desglose de Herramientas

#### 1. Switches — Consola Serial (`CiscoSerialPlugin` + `core/serial_console.py` + `plugins/switches/`)

Módulo completo de diagnóstico **estrictamente de solo lectura** para switches gestionables conectados mediante cable consola serial. Requiere que la Pi se encuentre en **MODO USB NORMAL (Host)**; si detecta que el gadget HID está activo, bloquea la operación con el aviso `MODO HID ACTIVO`.

El flujo opera en **tres fases desacopladas**:

1. **Fase 1 — Descubrimiento pasivo y auto-baudrate (`core/serial_console.py`)**:
   - Escanea `/dev/ttyUSB*` (cables USB→RJ45 con prioridad por chipset FTDI, CP210x, Cisco, Prolific, CH340) y `/dev/ttyACM*` (consolas USB directas Mini-B/Micro-B/USB-C), activando señales `DTR`/`RTS` explícitamente para despertar puentes UART CDC-ACM.
   - Prueba las velocidades configuradas (`9600 → 115200 → 38400` bps en formato `8-N-1`, o el orden preferido del perfil manual) enviando únicamente `\r` (y `Ctrl+Shift+6` + `\r` si detecta una consola congelada en `Translating "..."`), sin inyectar comandos ni credenciales.
   - Valida texto ASCII legible (`is_legible_ascii`), drena banners largos (MOTD), gestiona automáticamente `Press RETURN to get started` y rechaza con `no` el asistente inicial de fábrica (`Initial Configuration Dialog [yes/no]`).
   - Clasifica el estado exacto del prompt (`PRIV_EXEC`, `USER_EXEC`, `LOGIN_USERNAME`, `LOGIN_PASSWORD`, `PRESS_RETURN`, `INITIAL_CONFIG_DIALOG`, `UNKNOWN_PROMPT`) y realiza huella pasiva del fabricante a partir del banner, prompt y descriptor USB.
2. **Fase 2 — Autenticación interactiva bajo demanda (`ui/console_auth_view.py`)**:
   - Si el switch solicita usuario, contraseña o clave `enable`, el worker retorna sin bloquear el bucle de 30 FPS y abre `ConsoleCredentialView` para escribir mediante teclado físico USB.
   - En modo `USER_EXEC` (`>`), la elevación a `#` prueba primero `enable` (timeout < 4 s); si exige secreto, permite ingresarlo o pulsar **`Enter` vacío** para continuar en modo de solo lectura (`>`), omitiendo automáticamente comandos que requieran privilegios (`requires_privileged=True`).
   - Toda credencial ingresada se limpia de las salidas capturadas (`sanitize_credentials_from_text`) antes de almacenar reportes o consultar IA.
3. **Fase 3 — Identificación activa segura y recolección Netmiko (`plugins/switches/`)**:
   - Si la marca no se identificó pasivamente, ejecuta sondas inofensivas (`show version`, `show system-info`, `show system`, `display version`) y reutiliza su salida cacheada (`PREFETCHED`) para no repetir comandos.
   - Ejecuta la batería de solo lectura del perfil y categoría elegidos usando `netmiko` sobre transporte serial, con soporte de comandos de respaldo (`fallback_commands`), comandos opcionales y límites de líneas/bytes para proteger la RAM de la Zero 2 W en enlaces de 9600 bps.
   - Genera un informe estructurado bajo el esquema **`switch_audit` v2**, lo almacena en `REIWebServer` y presenta `POST-DIAGNOSTICO` (IA o sin IA → QR móvil).

**Categorías de diagnóstico disponibles (`SWITCH_MENU_CATEGORIES`):**

| Categoría (Menú OLED) | Clave | Alcance de Diagnóstico |
|---|---|---|
| `PROBLEMAS GENERALES` | `GENERAL` | Identidad, modelo, firmware, uptime, chasis (ventiladores/temperatura/PSU), CPU/RAM, PoE, estado de puertos, uplinks 10G, errores CRC/FCS, `err-disabled`, VLANs, STP, vecinos CDP/LLDP y syslog |
| `VLANS Y TRUNKS` | `VLANS_TRUNKS` | VLANs activas/suspendidas, enlaces trunk 802.1Q, Native VLAN mismatch, VLANs locales ausentes en trunks, negociación DTP dinámica, modo/revisión VTP y logs VLAN |
| `TABLA MAC / SEG.` | `MAC_TABLE` | Conteo y saturación de tabla CAM/MAC, MAC flapping en syslog, MACs duplicadas en múltiples puertos, puertos access con múltiples MACs (posible mini-switch/hub) y violaciones Port-Security |
| `BUCLES Y STP` | `STP` | Modo Spanning Tree (PVST/RPVST/RSTP/MSTP), Root Bridge, cambios de topología (TCN) recientes, puertos inconsistentes (`PVID_Inc`/`Root_Inc`/`Loop_Inc`), bloqueos BPDU Guard y Loop-Protect / Loopback Detection |
| `PUERTOS Y ENLACES` | `INTERFACES` | Errores de trama CRC/FCS/Align/Rcv, enlaces en half-duplex, degradación de puertos Gigabit a 10/100M, `err-disabled`, agregación EtherChannel/LACP/BAGG, óptica SFP/SFP+ (DOM/DDM) y vecinos CDP/LLDP |
| `POE Y ENERGIA` | `POE` | Presupuesto total/consumido/disponible (`WARN` ≥85%, `CRIT` ≥95%), puertos PoE activos, fallas `faulty`/`power-deny`/`overload`, sobreconsumo PoE police (`overdrawn`), fuentes PSU y eventos `ILPOWER` |
| `DHCP, ARP Y L3` | `DHCP_L3` | Interfaces de gestión L3/SVI, `default-gateway`/rutas, DHCP Snooping (activo sin puertos `trusted` = `CRIT`), descartes de DHCP Snooping y Dynamic ARP Inspection (DAI) y tabla ARP |

> **Nota sobre `CISCO SSH` y `ESCANER SNMP`:** ambos elementos aparecen en el menú `SWITCHES` (`CiscoSSHPlugin` y `SNMPScanPlugin` en `core/plugins.py`), pero en la versión actual son **stubs** que devuelven datos de demostración locales sin abrir sockets de red. Sus librerías objetivo (`scrapli` y `pysnmp-lextudio`) ya se encuentran declaradas en `requirements.txt`.

---

#### 2. Endpoints PC — Diagnóstico HID (`WindowsHIDPlugin` y `LinuxHIDPlugin`)

Sistema de auditoría no destructiva para estaciones de trabajo Windows y Linux mediante el gadget USB compuesto de REI (teclado HID `/dev/hidg0` + interfaz de red USB `usb0`).

**Flujo técnico (arquitectura Micro-Stager):**

1. **Verificación previa y guarda anti-carrera**: `DuckyInjector.check_ready()` valida la existencia de `/dev/hidg0` y el estado del UDC en `/sys/class/udc/*/state` (rechazando si está `not attached`). Antes de teclear, se captura `web_server.get_report_watermark()` para garantizar que ningún reporte previo o concurrente sea confundido con la corrida actual.
2. **Inyección de micro-stager compacto**:
   - **Windows (`Win + R`)**: inyecta `powershell -w h -NoProfile -NonInteractive -ep bypass -EncodedCommand <Base64 UTF-16LE>` con la instrucción `irm -useb http://10.0.0.1:8000/w/{CAT}|iex` (< 200 caracteres, compatible con el límite del cuadro Ejecutar).
   - **Linux (`Ctrl + Alt + T`)**: inyecta con espacio inicial (para no ensuciar el historial) `(curl -s -m 5 http://10.0.0.1:8000/l/{CAT}||wget -qO- http://10.0.0.1:8000/l/{CAT})|sh >/dev/null 2>&1 & disown` y cierra la terminal limpiamente.
3. **Recolección y exfiltración local**: el script completo descargado del servidor local de REI ejecuta consultas de solo lectura y envía un JSON estructurado mediante `POST /api/v1/endpoint/report` sobre la subred aislada `usb0` (`timeout = 25 s`, ampliado automáticamente a `30 s` en `ESTAB. / FALLOS` y `ALMACENAMIENTO`).
4. **Post-diagnóstico y reporte móvil**: al recibir la telemetría, REI ofrece `ANALISIS CON IA` o `INFORME SIN IA` y genera el código QR en pantalla.

**Categorías de diagnóstico para Endpoints PC (`ENDPOINT_MENU_CATEGORIES`):**

| Opción del Menú | Token | Telemetría en Windows (PowerShell 5.1/7 / CIM / WMI) | Telemetría en Linux (POSIX `sh` / `/sys` / `/proc`) |
|---|---|---|---|
| `ANALISIS GENERAL` | `GENERAL` *(alias `COMPLETO`)* | Triaje rápido consolidado: identidad de hardware, carga CPU/RAM, uptime, ocupación de `C:`, conteo de eventos críticos 24h, pila OSI L7/L3/L2 y producto antivirus | Triaje rápido consolidado: identidad de hardware, carga CPU/RAM, uptime, uso de disco `/`, conteo de servicios fallidos y pila OSI L3/L2 |
| `RED / CONEXION` | `RED` | Identidad hardware + pila OSI completa L7–L1: DNS y latencia, HTTP `msftconnecttest` (portal cautivo), dominio AD, conexiones TCP, sockets TCP `gw:53` y `1.1.1.1:443`, IP/máscara/gateway/MTU, ping gateway e Internet (`8.8.8.8`), `tracert` (4 saltos), ARP gateway, `netsh wlan` (SSID/BSSID/señal/canal), velocidad y estado de enlace | Identidad hardware + pila OSI completa L7–L1: `/etc/resolv.conf`, `getent ahosts`, HTTP `generate_204` (portal cautivo), `ss` TCP establecidas, IP/gateway/MTU/RTT, ping gateway e Internet, `traceroute` (4 saltos), `ip neigh`, Wi-Fi (`iwgetid`/`nmcli`), velocidad, `carrier` y `operstate` |
| `RENDIMIENTO` | `RENDIMIENTO` | Uptime real (`LastBootUpTime`), carga CPU/núcleos, RAM y uso de `PageFile`, plan de energía activo (`powercfg`), Top 5 procesos por CPU y RAM, y elementos de inicio automático (`Win32_StartupCommand`) | Uptime, `load average` (1/5/15 min), CPU/RAM/Swap (`free -m`), perfil de energía/governor, Top 5 procesos por CPU y RAM, procesos zombi (`Z`) / espera I/O (`D`), OOM-killer, autostart y `systemd-analyze` |
| `ESTAB. / FALLOS` | `ESTABILIDAD` | *Minidumps* (`C:\Windows\Minidump`), eventos `System` 7d (`Kernel-Power 41`, `BugCheck 1001`, apagado `6008`), crashes de apps (`1000`/`1002`), dispositivos con error de driver (`ConfigManagerErrorCode`), servicios automáticos detenidos y reinicio pendiente (`timeout 30 s`) | Servicios `systemd` fallidos (sistema/usuario), errores críticos del arranque (`journalctl`/`dmesg`), *segfaults*/*coredumps* (`coredumpctl`), montajes en solo lectura (`ro`) y `/var/run/reboot-required` (`timeout 30 s`) |
| `ANALISIS HARDWARE` | `HARDWARE` | Sistema, placa base, BIOS, CPU (núcleos/hilos/frecuencia/carga), RAM y módulos DIMM por slot, discos físicos y predicción de fallo **SMART** (`MSStorageDriver_FailurePredictStatus`), volúmenes lógicos y % libre, GPU (driver/VRAM/resolución) y batería | DMI (fabricante/modelo/placa/BIOS), CPU (núcleos/MHz/carga/temperatura `thermal_zone0`), RAM (`free`), discos físicos (`lsblk` tipo/bus/rotacional), particiones (`df -h`), GPU (`lspci`) y batería (`BAT0`/`BAT1`) |
| `ALMACENAMIENTO` | `ALMACENAMIENTO` | Volúmenes lógicos (% usado/libre), carpetas más pesadas del perfil y temporales (con tope de tiempo para HDD), Papelera de reciclaje, errores recientes de disco/NTFS (`Get-WinEvent`) y estado BitLocker si corre elevado (`timeout 30 s`) | Uso de particiones (`df -TP`) e **inodos** (`df -iP`), carpetas pesadas en `$HOME`, `/var/log`, `/tmp` y `/var/cache`, archivos eliminados aún abiertos (`lsof +L1`), montajes `ro` y errores FS/I/O en kernel (`timeout 30 s`) |
| `PERIFERICOS` | `PERIFERICOS` | Estado del servicio `Spooler`, impresoras configuradas (puerto/IP, `Offline`/`Error`), trabajos en cola (`Win32_PrintJob`), dispositivos USB y errores PnP, audio, cámaras y monitores | Estado de `cups`/`cupsd`, impresoras y colas (`lpstat -p -d -v -o`), dispositivos USB (`lsusb`) y errores USB en kernel, audio (`pactl`/ALSA), cámaras (`/sys/class/video4linux`) y pantallas activas (`/sys/class/drm`) |
| `DOMINIO Y SESION` | `DOMINIO` | Usuario/perfil (detección de perfil temporal `TEMP`), unión AD y Entra ID (`dsregcmd /status`, SSO/PRT), reloj NTP (`w32tm`), unidades de red mapeadas (UNC), proxy sanitizado, perfiles VPN y certificados personales vencidos o < 30 días | Usuario/grupos, integración `realm`/`sssd`/`winbind`, estado Kerberos (`klist`), reloj NTP (`timedatectl`/`chronyc`), montajes SMB/NFS/SSHFS, variables proxy sanitizadas y conexiones VPN (`nmcli`/`tun*`/`wg*`) |
| `ANALISIS MALWARE` | `MALWARE` | Triage DFIR: estado de Antivirus (`SecurityCenter2`), Firewall (`HNetCfg.FwPolicy2`), procesos desde `AppData\Local\Temp` o `Users\Public`, suplantación (`svchost`/`lsass`/`explorer`/`services` fuera de `System32`), persistencia (`HKCU`/`HKLM` `Run` y `Startup`), conexiones salientes hacia puertos C2 (`4444, 1337, 6667, 8888, 9001, 31337`), puertos en escucha, secuestro de `hosts`, ejecutables/scripts recientes (< 7 días) en `%TEMP%` y `threat_score` (`BAJO`/`MEDIO`/`CRITICO`) | Triage DFIR: ClamAV/`rkhunter`, Firewall (`ufw`/`iptables`), módulo MAC (`AppArmor`/`SELinux`), procesos en `/tmp`, `/dev/shm`, `/var/tmp` o binarios eliminados en memoria (`(deleted)`), persistencia (`crontab` y `systemctl --user`), sockets TCP hacia puertos C2 (`4444, 1337, 6667, 8888, 9001, 31337`), puertos en escucha (`ss -tulpn`), alteración de `/etc/hosts`, ejecutables recientes (< 7 días) en `/tmp` y `/dev/shm`, y `threat_score` |

---

#### 3. Utilidades de Sistema, Red y Energía (`core/plugins.py`, `core/wifi.py`, `core/pisugar.py`)

Conjunto de herramientas operativas autónomas accesibles desde `UTILIDADES`:

- **Conexión de Red (`CONEXION DE RED`)**:
  - **Ver Dirección IP (`IPAddressPlugin`)**: detecta la IPv4 principal de salida sin transmitir tráfico real, enumera interfaces desde `ip -4 -o addr` y `/sys/class/net` priorizando `wlan0`, `eth0` y `usb0`, y presenta páginas estructuradas en `DetailCardView`.
  - **Escanear Wi-Fi (`WiFiScanPlugin` + `core/wifi.py`)**: escanea redes 2.4/5 GHz usando `nmcli` (con `LC_ALL=C` para salida determinista) y fallback a `iwlist`, deduplica SSIDs, marca estado con badges (`*` activa, `[G]` guardada, `[L]` protegida, `[O]` abierta), identifica redes `802.1X / Enterprise` (mostrando aviso de no soportado desde OLED) y abre `WiFiPasswordView` para ingreso de clave mediante teclado físico USB con validación previa (WPA/WPA2/WPA3 PSK 8–63 caracteres o 64 hex; WEP 5/13 ASCII o 10/26 hex). Las contraseñas nunca se muestran en errores de OLED ni en logs de error sanitizados (`WiFiErrorCode`), aunque al invocarse como argumento de `nmcli` son visibles en la tabla de procesos durante la conexión.
  - **Redes Guardadas (`WiFiSavedListPlugin`)**: lista los perfiles guardados en `NetworkManager` o `wpa_cli` cruzados con las redes al alcance, permitiendo conectar con perfil guardado, cambiar clave, desconectar (`WiFiDisconnectPlugin`) u olvidar red (`WiFiForgetPlugin`).
  - **Teclado Virtual reutilizable (`ui/keyboard_view.py`)**: el repositorio conserva además `VirtualKeyboardInputView` (alias `KeyboardInputView`), una matriz 4x10 con capas `abc`, `ABC`, `123` y `SYM` operada 100% por joystick, disponible como componente UI aunque el flujo Wi-Fi activo utiliza `WiFiPasswordView` con teclado físico USB.
- **Estado de Batería (`BatteryStatusPlugin` + `core/pisugar.py` + `BatteryTelemetryView`)**:
  - Consulta telemetría de PiSugar 3 mediante cascada de 4 niveles: (1) demonio `pisugar-server` vía UNIX socket (`/tmp/pisugar-server.sock`, `/run/pisugar-server.sock`, `/var/run/pisugar-server.sock`) o TCP `127.0.0.1:8421`, (2) lectura directa de registros I2C en bus 1 dirección `0x57` con `smbus2`/`smbus`, (3) `/sys/class/power_supply/`, (4) simulación calibrada.
  - Muestra barra gráfica de carga, porcentaje destacado, estado (`CARGA`, `LLENA`, `EXT`, `BAT`, `BAJA`), voltaje y corriente/potencia; activa advertencia cuando la carga cae a ≤15% en descarga.
- **Estado del Sistema (`SystemStatusPlugin` + `SystemTelemetryView`)**:
  - Vista de 2 páginas (`LEFT`/`RIGHT`): Página 0 con 3 barras medidoras (`TEMP`, `RAM`, `CPU`) y Página 1 con valores clave (`RAM` usada/total desde `/proc/meminfo`, `Uptime` desde `/proc/uptime` y versión de `Kernel`). Emite advertencia si la temperatura CPU ≥ 75 °C o la RAM ≥ 90%.
- **Actualizaciones (`ACTUALIZACIONES`)**:
  - **Actualizar Sistema (`SystemUpdatePlugin`)**: valida conectividad y ejecuta de forma no interactiva (`DEBIAN_FRONTEND=noninteractive`) saneamiento `dpkg --configure -a`, `apt-get --fix-broken install`, `apt-get update`, `apt-get dist-upgrade --no-install-recommends` y `apt-get autoremove` dentro de una vista `UpdateProgressView` bloqueante.
  - **Actualizar REI (`AppUpdatePlugin`)**: configura `git safe.directory`, ejecuta `git fetch --all --prune`, compara `HEAD` contra `origin/<rama_actual>` y aplica `git pull --ff-only` indicando el nuevo hash de commit.
- **Alimentación (`ALIMENTACION`)**:
  - **Apagar (`PoweroffPlugin`)** y **Reiniciar (`RebootPlugin`)**: protegidos por `ConfirmDialogView` (con foco inicial seguro en `NO`), sincronizan discos con `os.sync()` e invocan `systemctl poweroff/reboot` (con fallbacks a `poweroff`/`reboot`/`shutdown`).

---

#### 4. Bóveda / Vault y Plugins Reservados

Para mantener total transparencia sobre el alcance real de la versión actual, los siguientes plugins están registrados en `main.py` pero operan como **stubs** (simulan una pausa breve y devuelven métricas estáticas de ejemplo sin interactuar con hardware ni red):

| Plugin (`core/plugins.py`) | ID | Presencia en Menú OLED | Estado Actual |
|---|---|---|---|
| `CiscoSSHPlugin` | `diag_cisco_ssh` | `SWITCHES → CISCO SSH` | Stub (librería `scrapli` reservada en `requirements.txt`) |
| `SNMPScanPlugin` | `diag_snmp_scan` | `SWITCHES → ESCANER SNMP` | Stub (librería `pysnmp-lextudio` reservada en `requirements.txt`) |
| `VaultPlugin` | `diag_vault` | `BOVEDA / VAULT` | Stub (muestra resumen estático AES-GCM-256 / ATECC608) |
| `WindowsRNDISPlugin` | `diag_win_rndis` | Registrado, no enlazado al menú | Stub (reemplazado en flujo operativo por `WindowsHIDPlugin`) |
| `LinuxSSHPlugin` | `diag_linux_ssh` | Registrado, no enlazado al menú | Stub (reemplazado en flujo operativo por `LinuxHIDPlugin`) |

---

<div align="center">

## Alcance del Soporte

</div>

### Matriz de Soporte de Módulos

| Subsistemas / Capacidad | Estado | Implementación Real | Notas de Alcance |
|---|---|---|---|
| Interfaz OLED SH1106 (30 FPS, 87 iconos, tema unificado) | **Producción** | `ui/display.py`, `ui/theme.py`, `ui/icons.py`, `splash.py` | SPI0 primario (`DC=24`, `RST=25`, `rotate=2`), fallback I2C `0x3C` y framebuffer virtual |
| Controles GPIO + Teclado USB (`evdev`) + `stdin` | **Producción** | `ui/input_handler.py`, `ui/keyboard_layouts.py` | Hot-plug automático; distribuciones físicas `LATAM`, `ES` y `US` con AltGr y teclas muertas |
| Diagnóstico de Switches por Consola Serial | **Producción** | `core/serial_console.py`, `core/plugins.py`, `plugins/switches/` | Solo lectura vía `pyserial` + `netmiko`; 6 perfiles y 7 categorías; requiere Modo USB Normal |
| Diagnóstico de Endpoints PC vía USB HID | **Producción** | `core/ducky.py`, `plugins/endpoints/` (`base.py`, `hid_windows.py`, `hid_linux.py`, `*_probes.py`) | Windows PowerShell 5.1/7 y Linux POSIX `sh`; 9 categorías; teclados inyectados `ES` y `US`; requiere Modo HID |
| Cambio de Perfiles USB OTG y Aislamiento `usb0` | **Producción** | `core/usb_modes.py` | `MODO_NORMAL`, `MODO_TECLADO_HID_LINUX` (ECM+HID), `MODO_TECLADO_HID_WIN` (RNDIS+HID); apaga el equipo tras configurar |
| Gestión Wi-Fi e IP local | **Producción** | `core/wifi.py`, `ui/wifi_password_view.py` | `nmcli` / `iwlist` / `wpa_cli`; soporta Open, WEP y WPA/WPA2/WPA3-PSK; **802.1X Enterprise no soportado** |
| Telemetría de Batería (PiSugar 3) y Sistema | **Producción** | `core/pisugar.py`, `core/plugins.py` | Cascada socket/TCP `8421` → I2C `0x57` → `sysfs` → simulación |
| Portal Web Móvil, API REST y Códigos QR | **Producción** | `core/web_server.py`, `core/report_renderer.py` | FastAPI + Uvicorn (fallback `http.server` monohilo); reportes almacenados **solo en RAM** |
| Análisis con IA (Google Gemini + Heurística Local) | **Producción** | `core/gemini_analyzer.py` | Modelo por defecto `gemini-3.5-flash` (SDK `google-genai` + REST `v1beta`) + motor heurístico offline |
| Actualizaciones APT / Git y Control de Energía | **Producción** | `core/plugins.py` | No interactivas con bloqueo de UI y confirmaciones seguras |
| Cisco SSH / Escáner SNMP / Bóveda Vault | **Stub** | `core/plugins.py` | Interfaces y vistas activas en menú; lógica de red/HSM pendiente de implementación |

---

### Matriz de Soporte de Switches por Consola Serial

Todos los perfiles registrados en `DEFAULT_SWITCH_REGISTRY` soportan las **7 categorías canónicas** (`GENERAL`, `VLANS_TRUNKS`, `MAC_TABLE`, `STP`, `INTERFACES`, `POE`, `DHCP_L3`), diferenciándose por su nivel de parseo estructurado (`support_level`):

| Perfil (Menú OLED) | `vendor_id` | Driver Netmiko | Baudrates Preferidos | Paginación CLI | Nivel de Soporte | Familias / Modelos Cubiertos |
|---|---|---|---|---|---|---|
| `CISCO IOS / XE` | `cisco_ios` | `cisco_ios_serial` | `9600`, `115200`, `38400` | `terminal length 0`, `terminal width 0` | **`full`** (parsers dedicados en `cisco_parsers.py` para las 7 categorías) | Cisco Catalyst IOS 12.2 / 15.x e IOS-XE (validado para Catalyst 2960-S PoE 10G) |
| `TP-LINK` | `tplink_jetstream` | `tplink_jetstream_serial` | `38400`, `115200`, `9600` | `no clipaging` | **`partial`** (parsers propios + extracto CLI completo para HTML e IA) | TP-Link JetStream / Omada (`TL-SG*`, `TL-SX*`) |
| `HPE ARUBA-CX` | `aruba_cx` | `aruba_aoscx_serial` | `115200`, `9600`, `38400` | `no page` | **`partial`** (parsers propios + extracto CLI completo para HTML e IA) | HPE ArubaOS-CX (series 6000, 6100, 6200, 6300, 6400, 8320, 8360) |
| `HPE ARUBA-OS` | `hp_procurve` | `hp_procurve_serial` | `9600`, `115200`, `38400` | `no page` | **`partial`** (parsers propios + extracto CLI completo para HTML e IA) | HPE ArubaOS-Switch / HP ProCurve (series 2530, 2540, 2920, 2930F/M, 3810M, 5400R) |
| `HPE COMWARE` | `hpe_comware` | `hp_comware_serial` | `9600`, `115200`, `38400` | `screen-length disable` / `screen-length 0 temporary` | **`partial`** (parsers propios + extracto CLI completo para HTML e IA) | HPE FlexNetwork / Comware v5 y v7 / H3C (series 1950, 5130, 5510, 5700, 5900) |
| `GENERICO` | `generic` | `generic_termserver_serial` | `9600`, `115200`, `38400` | `terminal length 0` | **`fallback`** (comandos seguros multi-sintaxis + captura CLI para HTML e IA) | Cualquier switch CLI no reconocido (incluye detección pasiva de banners MikroTik, Huawei, Samsung y Juniper en `serial_console.py`) |

> **¿Qué significan los niveles de soporte?**
> - **`full`**: cuenta con parsers profundos dedicados para todas las sub-secciones de las 7 categorías (incluyendo Native VLAN mismatch, tabla CAM/MAC flapping, TCN de STP, EtherChannel/LACP, óptica SFP DOM/DDM, PoE police, DHCP Snooping y DAI).
> - **`partial`**: ejecuta comandos nativos del fabricante, extrae métricas estructuradas y hallazgos automáticos, y además adjunta hasta 5000 caracteres de `raw_commands` al prompt de Gemini y al reporte HTML.
> - **`fallback`**: intenta cadenas de comandos equivalentes (`show ...` / `display ...`) de solo lectura y entrega la salida capturada al visor web móvil y al analizador IA.

---

### Limitaciones Conocidas y Requisitos Operativos

1. **Exclusividad del puerto USB OTG**: en Raspberry Pi Zero 2 W no es posible usar simultáneamente teclado USB / cable consola serial (Host) e inyección HID / red `usb0` (Gadget). Es obligatorio cambiar el perfil en `UTILIDADES → MODO USB` (REI guarda el nuevo `dr_mode` y se apaga de forma segura para arrancar en frío con el perfil seleccionado).
2. **Persistencia de reportes web**: `REIWebServer` mantiene los reportes **exclusivamente en memoria RAM** (`self._reports`); al reiniciar `rei.service` los informes de sesiones anteriores se limpian.
3. **Configuración de la API Key de Gemini**: `main.py` lee `config/settings.json` y pasa `gemini.api_key` explícitamente a `GeminiDiagnosticAnalyzer`. Por ello, definir únicamente la variable de entorno `GEMINI_API_KEY` **no** autentica cuando se ejecuta `main.py`; la clave debe colocarse en `config/settings.json`.
4. **Redes Wi-Fi corporativas 802.1X**: el gestor detecta redes `802.1X / EAP / Enterprise` y bloquea el intento de conexión PSK simple mostrando el aviso `RED 802.1X`.
5. **Requisitos de ejecución en Endpoints PC**: la sesión de usuario en Windows/Linux debe estar desbloqueada en el escritorio para recibir la combinación inicial (`Win+R` o `Ctrl+Alt+T`) y el endpoint debe aceptar la interfaz de red USB (`RNDIS` en Windows o `CDC ECM` en Linux) para descargar el script y devolver el POST JSON a `http://10.0.0.1:8000`.

---

### Cambio de Interfaz USB: Gadget Compuesto (Host, HID + RNDIS y HID + ECM)

La Raspberry Pi Zero 2 W dispone de un único puerto USB OTG gestionado por `core/usb_modes.py` mediante `dwc2`, `libcomposite` y `configfs`. Cada cambio actualiza `/boot/firmware/config.txt` (en la región sin filtro), regenera `/usr/local/bin/usb_gadget.sh`, gestiona `usb_gadget.service`, sincroniza el disco (`os.sync()`) y dispara un apagado automático seguro (`execute_system_poweroff()`) para que el nuevo `dr_mode` y los descriptores USB inicien limpios al volver a encender.

Perfiles disponibles desde `UTILIDADES → MODO USB`:

| Perfil (`USBMode`) | Opción Menú | `dr_mode` | Funciones ConfigFS | Uso Principal |
|---|---|---|---|---|
| `MODO_NORMAL` | `MODO USB NORMAL` | `host` | Ninguna (`usb_gadget.service` deshabilitado y ConfigFS limpio) | Conectar cables consola serial (`/dev/ttyUSB*`, `/dev/ttyACM*`), teclados USB físicos o hubs USB |
| `MODO_TECLADO_HID_LINUX` | `TECLADO HID LINUX` | `peripheral` | `functions/ecm.usb0` (Ethernet CDC ECM, `02:11:22:33:44:55/56`) + `functions/hid.usb0` (`/dev/hidg0`) | Diagnóstico HID en endpoints Linux / macOS |
| `MODO_TECLADO_HID_WIN` | `TECLADO HID WIN` | `peripheral` | `functions/rndis.usb0` (enlazada primero en Interfaces 0–1 con descriptores **MS OS 1.0 `MSFT100`** / `RNDIS` / `5162001`) + `functions/hid.usb0` (Interfaz 2) | Diagnóstico HID en endpoints Windows con asociación automática del driver `usbccgp` (`IAD 0xEF/0x02/0x01`) |

#### Aislamiento de Red del Gadget (`usb0` y `dnsmasq`)

Para evitar que conectar REI a un PC interrumpa el acceso a Internet del equipo auditado o altere la ruta por defecto de `wlan0` en la Raspberry Pi, `USBModeManager.setup_network_isolation()` e `install.sh` aplican tres reglas:

1. **NetworkManager (`/etc/NetworkManager/conf.d/99-rei-usb.conf`)**: declara `unmanaged-devices=interface-name:usb*;interface-name:rndis*;interface-name:ecm*`.
2. **dhcpcd (`/etc/dhcpcd.conf`)**: añade `denyinterfaces usb* rndis* ecm*`.
3. **dnsmasq (`/etc/dnsmasq.d/rei-usb.conf`)**: sirve DHCP únicamente en `usb0` (`10.0.0.2–10.0.0.10/24`, excluyendo `wlan0` y `eth0`, con `port=0` para desactivar DNS) y envía **`dhcp-option=3`** y **`dhcp-option=6` vacíos** para que el endpoint nunca adopte a la Raspberry Pi como puerta de enlace ni como servidor DNS.
4. **Prevención automática de colisión de subred**: si `wlan0` pertenece a `10.0.0.0/24`, el script conmuta automáticamente la subred del gadget a **`172.20.0.1/24`** (`172.20.0.2–172.20.0.10`).

---

### Motor USB HID (`core/ducky.py`) — Mapas, Teclas Muertas y DuckyScript

El motor `DuckyInjector` escribe reportes USB HID de **8 bytes** (`[modificador, 0, keycode, 0, 0, 0, 0, 0]` seguidos de liberación `\x00 * 8`) directamente sobre `/dev/hidg0` en modo no bloqueante (`O_NONBLOCK` + `select.select` con timeout de `1.5 s` para evitar bloqueos del kernel) y un retardo atómico de **`15 ms`** (`polling_delay_s = 0.015`).

- **Distribuciones de inyección soportadas**: `es` (español ISO con Shift, `AltGr 0x40`, tecla ISO 102 `0x64` para `<`/`>` y resolución automática de **teclas muertas** `` ` ``, `´`, `^`, `¨`, `~` enviando `space` tras la tecla) y `us` (ANSI estándar).
- **Intérprete `execute_script()`**: soporta archivos DuckyScript estándar con la siguiente sintaxis:

| Comando | Argumento | Descripción |
|---|---|---|
| `STRING` | texto | Escribe la cadena carácter por carácter aplicando el layout seleccionado (`es` o `us`) |
| `DELAY` | milisegundos | Pausa la ejecución durante el tiempo indicado |
| `REM` | comentario | Línea ignorada |
| `GUI` / `WIN` / `SUPER` + tecla | tecla | Combinación con tecla Super/Windows (ej. `GUI r`) |
| `CTRL` / `ALT` / `SHIFT` + tecla | tecla | Combinación con uno o varios modificadores (ej. `CTRL ALT t`) |
| `ENTER` / `ESC` / `TAB` / `SPACE` | — | Teclas de control individuales |
| `UP` / `DOWN` / `LEFT` / `RIGHT` | — | Teclas de dirección |
| `BACKSPACE` / `DELETE` / `HOME` / `END` / `PGUP` / `PGDN` / `F1`–`F12` | — | Teclas de edición y función |

---

### Servidor de Telemetría, Portal Móvil HTML y Análisis con IA

#### 1. Servidor HTTP / FastAPI (`core/web_server.py`)

Arranca en un hilo demonio al iniciar `main.py` sobre `0.0.0.0:8000` usando **FastAPI + Uvicorn** (con fallback automático al módulo `http.server` de la biblioteca estándar de Python si FastAPI no está instalado; el fallback comparte las mismas rutas pero atiende peticiones de forma secuencial).

| Método | Ruta | Función |
|---|---|---|
| `GET` | `/health` | Comprobación de estado del servicio (`JSON`) |
| `GET` | `/w/{category}` (y `/w`, `/api/v1/payload/windows/...`, `/api/v1/script/windows/...`) | Sirve el script PowerShell de diagnóstico para Windows según categoría |
| `GET` | `/l/{category}` (y `/l`, `/api/v1/payload/linux/...`, `/api/v1/script/linux/...`) | Sirve el script Bash de diagnóstico para Linux según categoría |
| `POST` | `/api/v1/endpoint/report` | Recibe telemetría JSON del endpoint, genera `report_id` (8 hex) y desbloquea `wait_for_report()` |
| `GET` | `/api/v1/report/{report_id}` | Devuelve el reporte estructurado completo en formato `JSON` (acepta `latest`) |
| `GET` | `/` y `/reports` | Índice HTML móvil de todos los informes almacenados en la sesión actual |
| `GET` | `/r/{report_id}` y `/report/{report_id}` | Informe técnico HTML móvil completo con iconografía SVG, tema claro/oscuro y vista de impresión |

#### 2. Portal Móvil y Entrega por Código QR (`core/report_renderer.py` y `QRCodeView`)

- **100% autónomo (sin CDN ni recursos externos)**: todo el CSS, JavaScript e iconografía SVG está embebido en `core/report_renderer.py`, funcionando en redes corporativas aisladas o enlaces directos USB.
- **Resolución inteligente de URL en QR**: `get_qr_url()` detecta la IPv4 activa de `wlan0` (o `eth0` como respaldo) para que el técnico escanee desde su teléfono conectado a la misma red; si no hay red externa, cae a `http://10.0.0.1:8000/r/<id>` (`USB`). Cuando ambas interfaces existen, `KEY2` permite alternar el QR entre `WIFI`/`NET` y `USB` en vivo.

#### 3. Analizador con Inteligencia Artificial (`core/gemini_analyzer.py`)

- **Modelo por defecto**: `gemini-3.5-flash` (configurable en `config/settings.json`).
- **Estrategia de invocación**: intenta primero el SDK oficial `google-genai` y, si falla o no está instalado, realiza una llamada REST directa al endpoint `generativelanguage.googleapis.com/v1beta` forzando `responseMimeType: "application/json"` y `thinkingConfig: {"thinkingBudget": 0}` para modelos Gemini 2.5/3.x (evitando agotamiento de tokens y timeouts).
- **Prompts especializados**: utiliza prompts distintos y estrictos para **Endpoints PC** (análisis Top-Down del Modelo OSI L7→L1, auditoría de hardware/SMART/térmica y triage DFIR de malware) y para **Switches de Red** (chasis, PoE, Capa 1/2, VLANs/trunks, tabla MAC, STP, LACP, óptica SFP DOM, DHCP Snooping/DAI y comandos CLI acordes al fabricante detectado).
- **Respaldo heurístico local automático**: si no hay `api_key`, no hay Internet, vence el timeout o se recibe un error HTTP (`400`/`403`/`404`/`429`/`5xx`), genera localmente un dictamen estructurado con las mismas claves (`summary`, `overall_status`, `root_causes`, `action_plan`) evaluando reglas de red, hardware, seguridad y switching.

---

<div align="center">

## Instalación

</div>

### Clonar el repositorio

```bash
git clone https://github.com/whoamijas0n/rei.git
cd rei
```

---

<div align="center">

## Instalación — `install.sh`
### Despliegue Autónomo en Raspberry Pi OS Lite (Systemd)

</div>

### Descripción General

El script `install.sh` automatiza el despliegue completo de REI sobre **Raspberry Pi OS 32-bits Lite**. Detecta dinámicamente la ruta raíz del proyecto, instala dependencias del sistema y de Python en un entorno virtual aislado (`.venv`), configura los buses de hardware en `config.txt`, establece el aislamiento de red para el gadget USB y registra tres unidades `systemd` (`usb_gadget.service`, `rei-splash.service` y `rei.service`).

Debe ejecutarse con privilegios de superusuario (`root`):

```bash
# Menú interactivo centrado
sudo ./install.sh

# Instalación directa no interactiva
sudo ./install.sh --install

# Desinstalación y rollback completo de cambios del sistema
sudo ./install.sh --uninstall

# Ayuda CLI
./install.sh --help
```

---

### Opciones de `install.sh`

| Opción / Flag | Descripción |
|---|---|
| **`[1]` / `--install` / `-i`** | Ejecuta las 5 fases completas de instalación, crea `.venv` y habilita los servicios de autoinicio |
| **`[2]` / `--uninstall` / `--revert` / `-u` / `-r`** | Detiene y elimina servicios, scripts de gadget, reglas de red, líneas de `config.txt` y `.venv` |
| **`[3]`** | Sale del menú interactivo sin realizar cambios |
| **`--help` / `-h`** | Muestra el resumen de opciones por línea de comandos |

---

### Flujo de Instalación (5 Fases)

#### Paso 1/5 — Validación de entorno y almacenamiento persistente

Verifica la existencia de `main.py` en el directorio del repositorio y crea `/data` (permisos `755`) como directorio persistente preparado para configuraciones con sistema raíz en solo lectura (OverlayFS).

---

#### Paso 2/5 — Dependencias del sistema operativo (APT)

Actualiza índices e instala los paquetes base necesarios para compilación de extensiones en ARMv7, gráficos 1-bit, GPIO/SPI/I2C, teclados USB, DHCP aislado y gestión inalámbrica:

```text
python3  python3-pip  python3-dev  python3-venv  python3-setuptools  python3-wheel
build-essential  libjpeg-dev  zlib1g-dev  libfreetype6-dev  liblcms2-dev
libopenjp2-7  libtiff-tools
i2c-tools  python3-smbus  python3-gpiozero  python3-rpi.gpio  python3-spidev
git  curl  python3-evdev  dnsmasq  smartmontools
wireless-tools  iw  wpasupplicant
```

---

#### Paso 3/5 — Hardware (SPI / I2C / USB OTG), Aislamiento de Red y Arranque Silencioso

1. **Módulos del kernel (`/etc/modules`)**: carga y persiste `i2c-dev`, `spi-bcm2835`, `spidev`, `dwc2` y `libcomposite`.
2. **Firmware (`/boot/firmware/config.txt` o `/boot/config.txt`)**: mediante `config_txt_edit` elimina duplicados en cualquier sección e inserta en la **región sin filtro** (antes del primer encabezado `[sección]`):
   ```ini
   dtparam=spi=on
   dtparam=i2c_arm=on
   dtoverlay=dwc2,dr_mode=peripheral
   ```
3. **Aislamiento de red USB**: crea `/etc/NetworkManager/conf.d/99-rei-usb.conf`, añade `denyinterfaces usb* rndis* ecm*` a `/etc/dhcpcd.conf` (si existe) y genera `/etc/dnsmasq.d/rei-usb.conf` habilitando `dnsmasq` solo para `usb0`.
4. **Gadget compuesto inicial**: instala `/usr/local/bin/usb_gadget.sh` (`chmod 755`, descriptor HID de teclado de 63 bytes + función RNDIS con `os_desc` MS OS 1.0) y habilita `/etc/systemd/system/usb_gadget.service` (`Type=oneshot`, `WantedBy=sysinit.target`).
5. **Arranque silencioso (`cmdline.txt`)**: añade `quiet logo.nologo console=tty3 loglevel=3 vt.global_cursor_default=0` para eliminar ruido de consola durante el inicio.

---

#### Paso 4/5 — Entorno Virtual Python (`.venv`) y `requirements.txt`

Crea `.venv` en la raíz del repositorio con `--system-site-packages` (con fallback a `venv` estándar o instalación global si `venv` no está disponible) e instala `requirements.txt`:

| Librería (`requirements.txt`) | Rol en REI | Estado de Uso |
|---|---|---|
| `luma.oled>=3.13.0`, `Pillow>=10.2.0` | Controlador SH1106 (SPI/I2C) y motor gráfico 1-bit | Activo |
| `gpiozero>=2.0.1`, `evdev>=1.7.0` | Interrupciones GPIO del HAT y lectura de teclados físicos USB | Activo |
| `pyserial>=3.5`, `netmiko>=4.3.0` | Descubrimiento/sondeo serial y recolección CLI de switches | Activo |
| `fastapi>=0.110.0`, `uvicorn>=0.28.0`, `pydantic>=2.6.4` | Servidor web local de telemetría y portal móvil | Activo (con fallback `http.server`) |
| `qrcode[pil]>=7.4.2` | Generación de códigos QR de 1 bit en pantalla OLED | Activo |
| `google-genai>=0.1.1`, `requests>=2.31.0` | Análisis con Google Gemini (SDK y REST fallback) | Activo |
| `smbus2>=0.4.3` | Lectura directa de registros I2C del PiSugar 3 (`0x57`) | Activo |
| `scrapli>=2024.1.30`, `pysnmp-lextudio>=6.1.2`, `pypsrp>=0.8.1`, `cryptography>=42.0.5` | Reservadas para implementación futura de SSH, SNMP, Windows remoting y bóveda cifrada | Reservado (sin uso en runtime actual) |

> **Importante:** tanto `rei.service` como `rei-splash.service` ejecutan el intérprete Python de **`.venv`**, no el del sistema. Tras cualquier cambio en `requirements.txt` es necesario reinstalar paquetes dentro de `.venv`.

---

#### Paso 5/5 — Servicios Systemd (`rei-splash.service` y `rei.service`)

| Unidad / Binario | Ruta | Propósito |
|---|---|---|
| `rei-splash.service` | `/etc/systemd/system/rei-splash.service` | `Type=oneshot` temprano (`Before=basic.target rei.service`), dibuja el logo `REI` persistente en el OLED |
| `rei-splash` | `/usr/local/bin/rei-splash` | Wrapper ejecutable hacia `.venv/bin/python3 splash.py` |
| `rei.service` | `/etc/systemd/system/rei.service` | `Type=simple`, `User=root`, `Restart=always` (`RestartSec=3`), ejecuta `.venv/bin/python3 main.py` |

---

### Desinstalación / Rollback (`--uninstall`)

La desinstalación revierte de forma simétrica todo lo creado por `install.sh`, preservando el código fuente y los paquetes APT del sistema:

| Componente | Acción en `do_uninstall()` |
|---|---|
| `rei.service`, `rei-splash.service`, `usb_gadget.service` | Detenidos, deshabilitados y eliminados de `/etc/systemd/system/` |
| `/usr/local/bin/rei-splash` y `/usr/local/bin/usb_gadget.sh` | Eliminados |
| `/etc/NetworkManager/conf.d/99-rei-usb.conf` | Eliminado + recarga de NetworkManager |
| `/etc/dnsmasq.d/rei-usb.conf` | Eliminado + reinicio de `dnsmasq` |
| `/etc/dhcpcd.conf` | Eliminada línea `denyinterfaces usb* rndis* ecm*` |
| `/boot/firmware/config.txt` (o `/boot/config.txt`) | Eliminadas líneas `dtparam=spi=on`, `dtparam=i2c_arm=on`, `dtoverlay=dwc2,dr_mode=peripheral` |
| `.venv/` | Eliminado con `rm -rf` |
| Paquetes APT y código fuente | **Preservados** (por diseño) |

---

### Primer Arranque tras la Instalación

> **Reinicio obligatorio:** el firmware de la Raspberry Pi solo lee `config.txt` al encender. Sin reiniciar no existirán `/dev/spidev0.0` (OLED y splash), `/dev/i2c-1` (PiSugar 3) ni `/dev/hidg0` (gadget HID).

```bash
sudo reboot
```

Secuencia de arranque automatizada tras el reinicio:

```text
Encendido → Firmware aplica config.txt (SPI0 / I2C1 / dwc2)
→ usb_gadget.service (inicializa ConfigFS / usb0 / hidg0 si está en modo HID)
→ rei-splash.service (muestra logo estático "REI" en SH1106 con persist=True)
→ rei.service (inicia main.py a 30 FPS + servidor FastAPI en :8000)
```

Comandos útiles de operación en la Pi:

```bash
sudo systemctl status rei.service
sudo systemctl restart rei.service
sudo journalctl -u rei.service -f
```

---

### Configuración (`config/settings.json`)

El archivo `config/settings.json` no está versionado (`.gitignore`). Antes de operar con clave de Gemini o parámetros personalizados, copia la plantilla incluida:

```bash
cp config/settings.example.json config/settings.json
```

Estructura y valores por defecto en `config/settings.example.json`:

| Sección | Clave | Valor por Defecto | Descripción |
|---|---|---|---|
| `gemini` | `api_key` | `""` | Clave de Google Gemini API. **Debe colocarse aquí** al ejecutar `main.py` (vacía activa el respaldo heurístico local) |
| `gemini` | `model` | `"gemini-3.5-flash"` | Modelo LLM utilizado por `GeminiDiagnosticAnalyzer` |
| `gemini` | `timeout_seconds` | `10` | Límite de espera HTTP para la consulta a Gemini |
| `server` | `host` / `port` | `"0.0.0.0"` / `8000` | Dirección y puerto de escucha de `REIWebServer` |
| `server` | `report_base_url` | `"http://10.0.0.1:8000"` | URL base que los scripts HID usan para descargar payloads y enviar reportes sobre `usb0` |
| `server` | `qr_preferred_interface` | `"wlan0"` | Interfaz prioritaria para generar el enlace QR móvil (fallback `eth0` → `usb0`) |
| `hid` | `device` / `default_layout` / `polling_delay_s` / `timeout_seconds` | `"/dev/hidg0"` / `"es"` / `0.015` / `30` | Referencia de parámetros del subsistema HID en `settings.example.json` |
| `display` | `width` / `height` / `rotate` / `target_fps` | `128` / `64` / `2` / `30` | Geometría y orientación del panel SH1106 |
| `usb` | `gadget_script` / `gadget_service` / `default_mode` | `"/usr/local/bin/usb_gadget.sh"` / `"usb_gadget.service"` / `"MODO_NORMAL"` | Referencia del gestor de modos USB |
| `input` | `keyboard_layout` | `"auto"` | Distribución del teclado USB físico: `"auto"`, `"latam"`, `"es"` o `"us"` (prioridad: `settings.json` → `REI_KEYBOARD_LAYOUT` → `/etc/default/keyboard` → `/etc/vconsole.conf` → `us`) |

---

### Desarrollo Local, Modo Simulación (Dry-Run), Pruebas y Despliegue

#### 1. Ejecución Segura en Simulación (Dry-Run)

> **Advertencia:** en un equipo que no sea la Raspberry Pi dedicada, ejecuta **siempre** con `REI_DRY_RUN=1`; de lo contrario los plugins de actualización y alimentación invocarán `apt-get`, `git pull`, `reboot` o `poweroff` reales sobre el host.

```bash
REI_DRY_RUN=1 python3 main.py
```

Variables de simulación soportadas:

| Variable de Entorno | Efecto |
|---|---|
| `REI_DRY_RUN=1` | Interruptor maestro: simula inyección HID, modos USB, alimentación, actualizaciones APT/Git, consola serial y Wi-Fi |
| `REI_MOCK_POWER=1` | Simula `poweroff` y `reboot` sin apagar el equipo |
| `REI_MOCK_WIFI=1` | Simula escaneo, perfiles guardados, conexiones Wi-Fi e IPs de interfaz |
| `REI_MOCK_UPDATES=1` | Simula actualizaciones APT y Git con progreso animado |
| `REI_MOCK_SERIAL=1` | Simula detección de puerto serial, sondeo y parsers de switches |
| `REI_MOCK_SERIAL_SCENARIO=<escenario>` | Selecciona el escenario simulado de consola serial: `cisco_priv` (defecto), `cisco_user`, `cisco_login`, `cisco_password_only`, `cisco_minib`, `tplink_login`, `hpe_aruba`, `hpe_cx`, `hpe_comware`, `no_port`, `no_response` |
| `REI_KEYBOARD_LAYOUT=<layout>` | Fuerza la distribución del teclado físico (`latam`, `es`, `us`) si `settings.json` usa `"auto"` |

#### 2. Suite de Pruebas Unitarias

El repositorio cuenta con **80 pruebas unitarias** distribuidas en 6 módulos bajo `tests/`:

```bash
# Ejecutar toda la suite desde la raíz del repositorio
python3 -m unittest discover -s tests -v

# En la Raspberry Pi usando el entorno virtual del servicio
cd ~/rei && .venv/bin/python -m unittest discover -s tests -v
```

| Archivo de Prueba | Cobertura |
|---|---|
| `tests/test_endpoints_hid.py` | Contrato de 9 categorías de endpoints (`EndpointCategory`), timeouts 25s/30s, menú OLED, iconos 20x20, generadores PowerShell/POSIX `sh`, `StoredReport`, reporte HTML móvil, heurística IA y ejecución real de los 9 scripts Linux |
| `tests/test_serial_console.py` | Limpieza ANSI, validación ASCII anti-ruido de baudrate, clasificación de prompts, auto-baud, recuperación de `Translating "..."`, banners largos y escenarios mock |
| `tests/test_switch_cisco.py` | Contrato base `ISwitchProfile`, `FindingsCollector`, esquema `switch_audit` v2, truncado/fallbacks, sanitización de credenciales y parsers Cisco IOS para las 7 categorías |
| `tests/test_switch_hpe_tplink.py` | Perfiles TP-Link JetStream, HPE ArubaOS-CX, HPE ArubaOS-Switch y HPE Comware (comandos, paginación, parsers y hallazgos) |
| `tests/test_switch_flow.py` | Flujo completo extremo a extremo de consola serial, `ConsoleCredentialView`, elevación `enable` opcional, análisis Gemini/heurístico y renderizado HTML |
| `tests/test_ui_system.py` | Sistema visual `ui/theme.py`, vistas unificadas OLED, `ScreenManager` diferencial, `QRCodeView`, `ConfirmDialogView`, `UpdateProgressView`, teclado Wi-Fi y métricas de sistema/batería |

> `tests/test_ui_system.py` requiere `Pillow` instalado; la generación gráfica del bitmap QR en `QRCodeView` requiere además `qrcode[pil]`.

#### 3. Despliegue Remoto desde Estación de Trabajo (`tools/deploy_pi.sh`)

Permite sincronizar el árbol de trabajo local hacia la Raspberry Pi mediante `tar` sobre SSH (sin requerir `rsync`), preservando intactos `config/settings.json`, `config/settings.local.json`, `.env`, `.venv` y `data/reports`:

```bash
# Sincronizar código y reiniciar rei.service (host por defecto: alias SSH 'rei-pi')
./tools/deploy_pi.sh

# Opciones disponibles
./tools/deploy_pi.sh --deps          # Instala/actualiza requirements.txt en el .venv de la Pi
./tools/deploy_pi.sh --tests         # Ejecuta la suite unittest en la Pi antes de reiniciar (con 1 reintento)
./tools/deploy_pi.sh --no-restart    # Solo sincroniza archivos sin reiniciar el servicio
./tools/deploy_pi.sh --clean         # Limpia archivos no versionados en la Pi preservando .venv y settings.json
./tools/deploy_pi.sh --force         # Reinicia rei.service aunque fallen los tests
```

Variables configurables: `REI_PI_HOST` (defecto `rei-pi`), `REI_PI_DIR` (defecto `/home/raspi/rei`) y `REI_PI_SERVICE` (defecto `rei.service`).

---

<div align="center">

## Hardware y Pinout Físico

</div>

### Pinout GPIO — Waveshare 1.3" OLED HAT (SH1106)

Numeración **BCM** definida en `ui/input_handler.py::DEFAULT_PINS`, `ui/display.py::ScreenManager` y `splash.py`:

#### Controles Físicos (`gpiozero`, `pull_up=True`, debounce `80 ms`)

| Control del HAT | Pin BCM | Evento `InputEvent` | Acción Principal en UI |
|---|---|---|---|
| `JOY_UP` | GPIO 6 | `UP` | Desplazamiento hacia arriba / página anterior |
| `JOY_DOWN` | GPIO 19 | `DOWN` | Desplazamiento hacia abajo / página siguiente |
| `JOY_LEFT` | GPIO 5 | `LEFT` | Tarjeta o página anterior / botón izquierdo |
| `JOY_RIGHT` | GPIO 26 | `RIGHT` | Tarjeta o página siguiente / botón derecho |
| `JOY_PRESS` | GPIO 13 | `PRESS` | Selección / confirmación |
| `KEY1` | GPIO 21 | `KEY1` | Confirmar / seleccionar / enviar contraseña |
| `KEY2` | GPIO 20 | `KEY2` | Acción secundaria (refrescar detalle, alternar QR Wi-Fi/USB, mostrar/ocultar clave) |
| `KEY3` | GPIO 16 | `KEY3` | Retroceder / cancelar (`POP_VIEW`) |

#### Display OLED SH1106 (`128x64 px`, 1-bit, `rotate=2`)

| Señal OLED | Pin BCM / Bus | Configuración en Software |
|---|---|---|
| SPI0 Bus (`SCLK`, `MOSI`, `CE0`) | `/dev/spidev0.0` (Port 0, Device 0) | `bus_speed_hz = 8000000` (8 MHz) |
| `DC` (Data / Command) | GPIO 24 | `gpio_DC = 24` |
| `RST` (Reset) | GPIO 25 | `gpio_RST = 25` (no reseteado al salir de `splash.py`) |
| Fallback I2C | Bus I2C-1 (`/dev/i2c-1`) | Dirección `0x3C` (`SDA=GPIO2`, `SCL=GPIO3`) |

---

### Bus I2C-1 — PiSugar 3 UPS (`core/pisugar.py`)

| Parámetro / Registro | Valor / Dirección | Descripción |
|---|---|---|
| Bus I2C / Dirección | Bus 1 (`/dev/i2c-1`) / `0x57` | Controlador de potencia PiSugar 3 |
| Demonio alternativo | UNIX socket o TCP `127.0.0.1:8421` | Consultado antes que I2C directo si `pisugar-server` está activo |
| `REG_CHG_STATUS` | `0x02` | Estado de alimentación externa (bit 7) y carga activa (bit 6) |
| `REG_TEMP` | `0x05` | Temperatura interna de la placa UPS |
| `REG_VOLTAGE_HIGH` / `LOW` | `0x22` / `0x23` | Voltaje de batería de 16 bits (mV) |
| `REG_CURRENT_HIGH` / `LOW` | `0x24` / `0x25` | Corriente de batería con signo de 16 bits (mA, complemento a 2) |
| `REG_BAT_LEVEL` | `0x2A` | Nivel porcentual de batería (`0–100%`) |

---

### Parámetros de Arranque del Firmware (`config.txt`)

| Parámetro en `config.txt` | Nodo de Dispositivo | Consumidor |
|---|---|---|
| `dtparam=spi=on` | `/dev/spidev0.0` | Panel SH1106 OLED (`main.py` y `splash.py`) |
| `dtparam=i2c_arm=on` | `/dev/i2c-1` | PiSugar 3 UPS (`0x57`) y fallback I2C del OLED (`0x3C`) |
| `dtoverlay=dwc2,dr_mode=peripheral` | `/dev/hidg0` y `usb0` | Gadget compuesto HID + RNDIS/ECM (endpoints Windows/Linux) |
| `dtoverlay=dwc2,dr_mode=host` | `/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/input/event*` | Modo USB Normal: consola serial de switches, teclado USB físico y hubs |

> **Recordatorio:** no habilitar `spi1` en `config.txt`, ya que colisiona directamente con `GPIO19`, `GPIO20`, `GPIO21` y `GPIO26` del Waveshare 1.3" OLED HAT.

---

<div align="center">

## Estructura del Repositorio

</div>

```text
rei/
├── AGENTS.md                        # Guía técnica y reglas de arquitectura para desarrollo
├── LICENSE                          # Licencia GNU General Public License v3.0 (GPL-3.0)
├── README.md                        # Documentación principal del proyecto
├── install.sh                       # Instalador interactivo/CLI, buses HW, ConfigFS y systemd
├── main.py                          # Controlador REIApp, bucle 30 FPS y árbol de menús
├── splash.py                        # Pantalla de arranque temprano (rei-splash.service)
├── requirements.txt                 # Dependencias Python para el entorno virtual .venv
├── config/
│   └── settings.example.json        # Plantilla de configuración (copiar a config/settings.json)
├── core/
│   ├── __init__.py
│   ├── ducky.py                     # Motor de inyección USB HID (/dev/hidg0, layouts ES/US)
│   ├── errors.py                    # Formateador estructurado de errores y avisos OLED
│   ├── gemini_analyzer.py           # Cliente Google Gemini + analizador heurístico local
│   ├── interfaces.py                # Contratos IDiagnosticPlugin, DiagnosticResult y Severity
│   ├── manager.py                   # DiagnosticManager (ThreadPoolExecutor + cola de resultados)
│   ├── parser.py                    # Sanitización ASCII 7-bit y ajuste de texto para OLED
│   ├── pisugar.py                   # Cliente de telemetría PiSugar 3 (socket / I2C / sysfs)
│   ├── plugins.py                   # Plugins de sistema, red, Wi-Fi, consola serial, energía y stubs
│   ├── report_renderer.py           # Generador HTML móvil autónomo (SVG, claro/oscuro, impresión)
│   ├── serial_console.py            # Descubrimiento serial, auto-baudrate y detección pasiva
│   ├── usb_modes.py                 # Gestor de perfiles USB OTG (Normal / HID Linux / HID Win)
│   ├── web_server.py                # Servidor FastAPI/Uvicorn (con fallback http.server)
│   └── wifi.py                      # Gestor Wi-Fi (nmcli / iwlist / wpa_cli + perfiles guardados)
├── plugins/
│   ├── endpoints/
│   │   ├── __init__.py
│   │   ├── base.py                  # Contrato EndpointCategory (9 categorías), timeouts y BaseEndpointHIDPlugin
│   │   ├── hid_linux.py             # Generador POSIX sh + plugin HID para endpoints Linux
│   │   ├── hid_windows.py           # Generador PowerShell + plugin HID para endpoints Windows
│   │   ├── linux_probes.py          # Sondas Linux (Rendimiento, Estabilidad, Almacenamiento, Periféricos, Dominio, General)
│   │   └── windows_probes.py        # Sondas Windows PowerShell 5.1/7 para las categorías especializadas y General
│   └── switches/
│       ├── __init__.py              # SwitchProfileRegistry y registro de perfiles por defecto
│       ├── base.py                  # Contrato ISwitchProfile, categorías y esquema switch_audit v2
│       ├── cisco_ios.py             # Perfil completo Cisco IOS / IOS-XE (7 categorías)
│       ├── cisco_parsers.py         # Parsers especializados Cisco (L1-L3, PoE, STP, MAC, DOM, DAI)
│       ├── generic_serial.py        # Perfil genérico de respaldo de solo lectura
│       ├── hpe_aruba_cx.py          # Perfil multi-categoría HPE ArubaOS-CX
│       ├── hpe_aruba_switch.py      # Perfil multi-categoría HPE ArubaOS-Switch / ProCurve
│       ├── hpe_comware.py           # Perfil multi-categoría HPE Comware / FlexNetwork
│       └── tplink_jetstream.py      # Perfil multi-categoría TP-Link JetStream / Omada
├── ui/
│   ├── __init__.py
│   ├── console_auth_view.py         # Vista de credenciales de consola serial por teclado USB
│   ├── display.py                   # ScreenManager y vistas (Hero, Detail, Telemetry, Notice, QR, etc.)
│   ├── icons.py                     # IconRenderer (librería de 96 iconos/alias 20x20 monocromáticos)
│   ├── input_handler.py             # GPIOInputHandler (gpiozero) y USBKeyboardListener (evdev/stdin)
│   ├── keyboard_layouts.py          # Detección de layout y mapas scancode LATAM / ES / US
│   ├── keyboard_view.py             # Teclado virtual matricial 4x10 para joystick (VirtualKeyboardInputView)
│   ├── theme.py                     # Primitivas visuales OLED, tipografía medida en píxeles y badges
│   └── wifi_password_view.py        # Vista de contraseña Wi-Fi por teclado físico USB
├── tests/
│   ├── __init__.py
│   ├── test_endpoints_hid.py        # Pruebas E2E, contrato y ejecución real de los 9 diagnósticos HID de endpoints
│   ├── test_serial_console.py       # Pruebas de transporte serial, auto-baud y detección pasiva
│   ├── test_switch_cisco.py         # Pruebas de contrato base y parsers Cisco IOS (7 categorías)
│   ├── test_switch_flow.py          # Pruebas E2E del flujo serial, auth, IA y renderizado HTML
│   ├── test_switch_hpe_tplink.py    # Pruebas de perfiles TP-Link y familia HPE (CX/OS/Comware)
│   └── test_ui_system.py            # Pruebas de tema OLED, vistas unificadas, QR y telemetría
└── tools/
    └── deploy_pi.sh                 # Despliegue tar-over-SSH hacia la Raspberry Pi
```


---

<div align="center">

## Licencia

</div>

Este proyecto se distribuye bajo la licencia **GNU General Public License v3.0 (GPL-3.0)**. Puedes usar, estudiar, modificar y redistribuir el software bajo los términos de esta licencia, manteniendo el mismo licenciamiento copyleft en cualquier obra derivada y sin garantía explícita ni implícita.

Consulta el texto completo en el archivo [LICENSE](LICENSE).

---
