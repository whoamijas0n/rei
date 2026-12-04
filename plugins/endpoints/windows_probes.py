"""
REI - Sondas de Telemetría Windows (PowerShell 5.1/7) para Endpoints PC (plugins/endpoints/windows_probes.py)

Genera fragmentos PowerShell de solo lectura para las categorías especializadas
(RENDIMIENTO, ESTABILIDAD, ALMACENAMIENTO, PERIFERICOS, DOMINIO y GENERAL) con
degradación segura bajo usuario estándar, acotación de tiempos para discos HDD y
reportes simulados realistas para modo REI_DRY_RUN=1.
"""

from __future__ import annotations

from typing import Any, Dict

from plugins.endpoints.base import EndpointCategory

# Detección común de elevación en PowerShell 5.1 y 7 (sin requerir privilegios).
WINDOWS_PS_HELPERS: str = """
$is_adm=$false;
try{$wp=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent());$is_adm=$wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{};
"""


def build_windows_probe_ps(category: EndpointCategory) -> str:
    """Devuelve el fragmento PowerShell correspondiente a la categoría solicitada."""
    if category == EndpointCategory.RENDIMIENTO:
        return """
        $cs=Get-CimInstance Win32_ComputerSystem;
        $bios=Get-CimInstance Win32_BIOS;
        $os=Get-CimInstance Win32_OperatingSystem;
        $cpus=@(Get-CimInstance Win32_Processor);
        $cpu=$cpus | Select-Object -First 1;
        $hw=@{manufacturer=$cs.Manufacturer;model=$cs.Model;serial=$bios.SerialNumber;os_name=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;cpu_model=$cpu.Name;ram_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);ram_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1)};
        $cpu_pct=[math]::Round((($cpus | Measure-Object -Property LoadPercentage -Average).Average),1);
        $cpu_cores=($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum;
        $ram_tot=[math]::Round($cs.TotalPhysicalMemory/1GB,1);
        $ram_free=[math]::Round($os.FreePhysicalMemory/1MB,1);
        $ram_used=[math]::Round($ram_tot - $ram_free,1);
        $ram_pct=if($os.TotalVisibleMemorySize -gt 0){[math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory)/$os.TotalVisibleMemorySize * 100),1)}else{0};
        $up_h=if($os.LastBootUpTime){[math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours,1)}else{0};
        $last_boot=if($os.LastBootUpTime){$os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss')}else{'N/A'};
        $pf=@(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue);
        $sw_tot=($pf | Measure-Object -Property AllocatedBaseSize -Sum).Sum;
        $sw_used=($pf | Measure-Object -Property CurrentUsage -Sum).Sum;
        $sw_pct=if($sw_tot -gt 0){[math]::Round(($sw_used / $sw_tot)*100,1)}else{0};
        $pwr='N/A';
        try{$ps_out=(powercfg /getactivescheme 2>$null | Out-String);if($ps_out -match '\\(([^\\)]+)\\)'){$pwr=$matches[1].Trim()}}catch{};
        $procs=@(Get-Process -ErrorAction SilentlyContinue);
        $top_cpu=@($procs | Sort-Object CPU -Descending | Select-Object -First 5 | ForEach-Object {@{pid=$_.Id;name=$_.ProcessName;cpu=if($_.CPU){[math]::Round($_.CPU,1)}else{0};ram_mb=[math]::Round($_.WorkingSet64/1MB,1)}});
        $top_ram=@($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 | ForEach-Object {@{pid=$_.Id;name=$_.ProcessName;cpu=if($_.CPU){[math]::Round($_.CPU,1)}else{0};ram_mb=[math]::Round($_.WorkingSet64/1MB,1)}});
        $st_items=@(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object {@{name=$_.Name;command=if($_.Command){$_.Command.Substring(0,[math]::Min(90,$_.Command.Length))}else{''}}});
        $perf_audit=@{
            elevated=$is_adm;uptime_hours=$up_h;last_boot=$last_boot;
            cpu_percent=$cpu_pct;cpu_cores=$cpu_cores;load_1m=$null;load_5m=$null;load_15m=$null;
            ram_total_gb=$ram_tot;ram_used_gb=$ram_used;ram_percent=$ram_pct;
            swap_total_mb=if($sw_tot){[int]$sw_tot}else{0};swap_used_mb=if($sw_used){[int]$sw_used}else{0};swap_percent=$sw_pct;
            power_plan=$pwr;top_cpu_procs=$top_cpu;top_ram_procs=$top_ram;
            startup_count=$st_items.Count;startup_items=@($st_items | Select-Object -First 10);
            zombie_procs=0;io_wait_procs=0;oom_kills_recent=0;boot_time='N/A';slow_boot_units=@();limited_checks=@();
        };
        $t=@{cpu_percent=$cpu_pct;ram_percent=$ram_pct;uptime_hours=$up_h;hardware=$hw;performance_audit=$perf_audit};
        """

    if category == EndpointCategory.ESTABILIDAD:
        return """
        $cs=Get-CimInstance Win32_ComputerSystem;
        $bios=Get-CimInstance Win32_BIOS;
        $os=Get-CimInstance Win32_OperatingSystem;
        $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;
        $hw=@{manufacturer=$cs.Manufacturer;model=$cs.Model;serial=$bios.SerialNumber;os_name=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;cpu_model=$cpu.Name;ram_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);ram_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1)};
        $lim=@();$since=(Get-Date).AddDays(-7);
        $dumps=@();
        try{
            $md_dir="$env:windir\\Minidump";
            if(Test-Path $md_dir){
                $dumps=@(Get-ChildItem -Path $md_dir -Filter *.dmp -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 5 | ForEach-Object {@{name=$_.Name;date=$_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')}});
            }
        }catch{$lim+='Minidump (requiere permisos)'};
        $sys_ev=@();$bsod_cnt=$dumps.Count;$unexp_cnt=0;
        try{
            $ev_raw=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=41,1001,6008;StartTime=$since} -MaxEvents 6 -ErrorAction SilentlyContinue);
            foreach($e in $ev_raw){
                if($e.Id -eq 1001){$bsod_cnt=[math]::Max($bsod_cnt,1)};
                if($e.Id -in @(41,6008)){$unexp_cnt+=1};
                $msg=if($e.Message){($e.Message -replace '[\\r\\n]+',' ').Substring(0,[math]::Min(130,$e.Message.Length))}else{''};
                $sys_ev+=@{id=$e.Id;source=$e.ProviderName;date=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm');message=$msg};
            }
        }catch{$lim+='Registro System (sin acceso)'};
        $app_cr=@();
        try{
            $ap_raw=@(Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000,1002;StartTime=$since} -MaxEvents 5 -ErrorAction SilentlyContinue);
            foreach($e in $ap_raw){
                $msg=if($e.Message){($e.Message -replace '[\\r\\n]+',' ').Substring(0,[math]::Min(130,$e.Message.Length))}else{''};
                $an=if($msg -match '(?:nombre|name):\\s*([^,\\s]+)'){$matches[1]}else{$e.ProviderName};
                $app_cr+=@{app=$an;date=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm');detail=$msg};
            }
        }catch{};
        $drv_err=@(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object {$_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0} | Select-Object -First 10 | ForEach-Object {@{name=$_.Name;code=[int]$_.ConfigManagerErrorCode;device_id=$_.PNPDeviceID}});
        $ignore_svc=@('MapsBroker','sppsvc','edgeupdate','gupdate','WbioSrvc','RemoteRegistry','CDPSvc','OneSyncSvc','tiledatamodelsvc');
        $stop_svc=@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {$_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and ($_.DelayedAutoStart -ne $true) -and ($ignore_svc -notcontains $_.Name)} | Select-Object -First 8 | ForEach-Object {$_.Name});
        $reb=$false;
        if((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')){$reb=$true};
        $stab_audit=@{
            elevated=$is_adm;bsod_count=$bsod_cnt;unexpected_shutdowns=$unexp_cnt;
            minidumps=$dumps;critical_system_events=$sys_ev;app_crashes=$app_cr;coredumps=@();
            driver_errors=$drv_err;failed_services=$stop_svc;kernel_errors=@();
            readonly_mounts=@();reboot_pending=$reb;limited_checks=$lim;
        };
        $t=@{reboot_pending=$reb;hardware=$hw;stability_audit=$stab_audit};
        """

    if category == EndpointCategory.ALMACENAMIENTO:
        return """
        $cs=Get-CimInstance Win32_ComputerSystem;
        $bios=Get-CimInstance Win32_BIOS;
        $os=Get-CimInstance Win32_OperatingSystem;
        $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;
        $hw=@{manufacturer=$cs.Manufacturer;model=$cs.Model;serial=$bios.SerialNumber;os_name=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;cpu_model=$cpu.Name;ram_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);ram_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1)};
        $lim=@();
        $vols=@(Get-CimInstance Win32_LogicalDisk | Where-Object {$_.DriveType -eq 3} | ForEach-Object {
            $sz=if($_.Size -gt 0){[math]::Round($_.Size/1GB,1)}else{0};
            $fr=if($_.FreeSpace -gt 0){[math]::Round($_.FreeSpace/1GB,1)}else{0};
            $us=[math]::Round($sz - $fr,1);
            $fp=if($_.Size -gt 0){[math]::Round(($_.FreeSpace/$_.Size)*100,1)}else{0};
            $up=[math]::Round(100 - $fp,1);
            @{drive=$_.DeviceID;mount=$_.DeviceID;fs=$_.FileSystem;size_gb=$sz;used_gb=$us;free_gb=$fr;use_pct=$up;free_pct=$fp;readonly=$false}
        });
        $sw_scan=[System.Diagnostics.Stopwatch]::StartNew();
        $cand=@(
            @{label='Descargas';path=(Join-Path $env:USERPROFILE 'Downloads')},
            @{label='Escritorio';path=(Join-Path $env:USERPROFILE 'Desktop')},
            @{label='Documentos';path=(Join-Path $env:USERPROFILE 'Documents')},
            @{label='Videos';path=(Join-Path $env:USERPROFILE 'Videos')},
            @{label='Temp Usuario';path=$env:TEMP},
            @{label='Cache Chrome';path=(Join-Path $env:LOCALAPPDATA 'Google\\Chrome\\User Data\\Default\\Cache')},
            @{label='Cache Edge';path=(Join-Path $env:LOCALAPPDATA 'Microsoft\\Edge\\User Data\\Default\\Cache')},
            @{label='Outlook OST';path=(Join-Path $env:LOCALAPPDATA 'Microsoft\\Outlook')},
            @{label='Windows Temp';path="$env:windir\\Temp"},
            @{label='WinUpdate DL';path="$env:windir\\SoftwareDistribution\\Download"}
        );
        $heavy=@();
        foreach($c in $cand){
            if($sw_scan.Elapsed.TotalSeconds -gt 8){$lim+='Escaneo carpetas acotado por tiempo';break};
            if($c.path -and (Test-Path $c.path)){
                try{
                    $bytes=0;$fc=0;
                    Get-ChildItem -Path $c.path -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                        $bytes+=$_.Length;$fc+=1;
                        if(($fc % 400 -eq 0) -and ($sw_scan.Elapsed.TotalSeconds -gt 8)){break}
                    };
                    $mb=[math]::Round($bytes/1MB,1);
                    if($mb -ge 1){$heavy+=@{path=$c.path;label=$c.label;size_mb=$mb}}
                }catch{}
            }
        };
        $heavy=@($heavy | Sort-Object {$_.size_mb} -Descending | Select-Object -First 8);
        $rb_mb=0;
        try{
            $sh=New-Object -ComObject Shell.Application;
            $rb=$sh.Namespace(10);
            if($rb){$rb_b=0;foreach($it in $rb.Items()){$rb_b+=$it.Size};$rb_mb=[math]::Round($rb_b/1MB,1)}
        }catch{};
        $d_errs=@();
        try{
            $since=(Get-Date).AddDays(-7);
            $d_errs=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='disk','ntfs','storahci','stornvme';Level=1,2,3;StartTime=$since} -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object {
                $m=if($_.Message){($_.Message -replace '[\\r\\n]+',' ').Substring(0,[math]::Min(130,$_.Message.Length))}else{''};
                "[$($_.TimeCreated.ToString('MM-dd HH:mm'))] $($_.ProviderName): $m"
            })
        }catch{};
        $bl=@();
        try{
            if($is_adm -and (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)){
                $bl=@(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {@{drive=$_.MountPoint;status=$_.ProtectionStatus.ToString();method=$_.EncryptionMethod.ToString()}})
            }else{$lim+='BitLocker (requiere administrador)'}
        }catch{$lim+='BitLocker (no disponible)'};
        $stor_audit=@{
            elevated=$is_adm;volumes=$vols;inodes=@();heavy_folders=$heavy;
            recycle_bin_mb=$rb_mb;deleted_open_files=@();bitlocker=$bl;
            disk_errors=$d_errs;readonly_mounts=@();limited_checks=$lim;
        };
        $t=@{hardware=$hw;storage_audit=$stor_audit};
        """

    if category == EndpointCategory.PERIFERICOS:
        return """
        $cs=Get-CimInstance Win32_ComputerSystem;
        $bios=Get-CimInstance Win32_BIOS;
        $os=Get-CimInstance Win32_OperatingSystem;
        $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;
        $hw=@{manufacturer=$cs.Manufacturer;model=$cs.Model;serial=$bios.SerialNumber;os_name=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;cpu_model=$cpu.Name;ram_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);ram_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1)};
        $sp_svc=Get-Service -Name Spooler -ErrorAction SilentlyContinue;
        $sp_run=if($sp_svc -and $sp_svc.Status -eq 'Running'){$true}else{$false};
        $printers=@();$p_jobs=@();
        try{
            $pr_raw=@(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Select-Object -First 12);
            foreach($pr in $pr_raw){
                $st=if($pr.WorkOffline){'Offline'}elseif($pr.PrinterStatus -in @(1,2,7)){'Error'}else{'Normal'};
                $printers+=@{name=$pr.Name;port=$pr.PortName;status=$st;default=[bool]$pr.Default;jobs=0}
            };
            $jb_raw=@(Get-CimInstance Win32_PrintJob -ErrorAction SilentlyContinue | Select-Object -First 10);
            foreach($jb in $jb_raw){
                $p_name=($jb.Name -split ',')[0];
                $p_jobs+=@{printer=$p_name;id=$jb.JobId;document=$jb.Document;status=if($jb.Status){$jb.Status}else{'Pending'}};
            }
        }catch{};
        $pnp_err=@(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object {$_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0} | Select-Object -First 10 | ForEach-Object {@{name=$_.Name;code=[int]$_.ConfigManagerErrorCode}});
        $usb_d=@(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object {$_.PNPDeviceID -like 'USB\\VID_*' -and $_.Name -notlike '*Root Hub*'} | Select-Object -First 12 | ForEach-Object {
            $vid=if($_.PNPDeviceID -match 'VID_([0-9A-F]{4})&PID_([0-9A-F]{4})'){"$($matches[1]):$($matches[2])"}else{'USB'};
            @{id=$vid;name=$_.Name}
        });
        $aud_d=@(Get-CimInstance Win32_SoundDevice -ErrorAction SilentlyContinue | Select-Object -First 6 | ForEach-Object {$_.Name});
        $cams=@(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object {$_.PNPClass -in @('Camera','Image')} | Select-Object -First 4 | ForEach-Object {$_.Name});
        $disps=@(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 4 | ForEach-Object {if($_.VideoModeDescription){"$($_.Name) ($($_.VideoModeDescription))"}else{$_.Name}});
        $periph_audit=@{
            elevated=$is_adm;spooler_service='Spooler';spooler_running=$sp_run;
            printers=$printers;print_jobs=$p_jobs;usb_devices=$usb_d;pnp_errors=$pnp_err;
            usb_kernel_errors=@();audio_devices=$aud_d;cameras=$cams;displays=$disps;limited_checks=@();
        };
        $t=@{spooler_running=$sp_run;hardware=$hw;peripherals_audit=$periph_audit};
        """

    if category == EndpointCategory.DOMINIO:
        return """
        $cs=Get-CimInstance Win32_ComputerSystem;
        $bios=Get-CimInstance Win32_BIOS;
        $os=Get-CimInstance Win32_OperatingSystem;
        $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;
        $hw=@{manufacturer=$cs.Manufacturer;model=$cs.Model;serial=$bios.SerialNumber;os_name=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;cpu_model=$cpu.Name;ram_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);ram_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1)};
        $usr="$env:USERDOMAIN\\$env:USERNAME";
        $prof=$env:USERPROFILE;
        $tmp_prof=($prof -match '(?i)\\\\TEMP(\\.|$)');
        $grps=@();
        try{$id_cur=[Security.Principal.WindowsIdentity]::GetCurrent();$grps=@($id_cur.Groups | Select-Object -First 10 | ForEach-Object {try{$_.Translate([Security.Principal.NTAccount]).Value}catch{$null}} | Where-Object {$_})}catch{};
        $dom_j=[bool]$cs.PartOfDomain;
        $dom_name=if($cs.Domain){$cs.Domain}else{'WORKGROUP'};
        $entra_j=$false;$wp_j=$false;$prt_ok=$false;
        try{
            $ds=(dsregcmd /status 2>$null | Out-String);
            if($ds -match 'AzureAdJoined\\s*:\\s*YES'){$entra_j=$true};
            if($ds -match 'WorkplaceJoined\\s*:\\s*YES'){$wp_j=$true};
            if($ds -match 'AzureAdPrt\\s*:\\s*YES'){$prt_ok=$true};
        }catch{};
        $ntp_sync=$false;$ntp_src='Desconocido';$ntp_off=0;$tz=(Get-TimeZone -ErrorAction SilentlyContinue).Id;
        try{
            $w32=(w32tm /query /status 2>$null | Out-String);
            if($w32 -match '(?:Source|Origen)\\s*:\\s*(.+)'){
                $ntp_src=$matches[1].Trim();
                if($ntp_src -notmatch '(?i)Local CMOS|Free-running'){$ntp_sync=$true}
            };
            if($w32 -match '(?:Phase Offset|Desplazamiento de fase)\\s*:\\s*([+-]?[0-9]+[\\.,]?[0-9]*)'){
                $ntp_off=[double]($matches[1].Replace(',','.'))
            }
        }catch{};
        $m_drvs=@(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object {$_.DriveType -eq 4} | Select-Object -First 10 | ForEach-Object {
            $acc=try{Test-Path "$($_.DeviceID)\\"}catch{$false};
            @{name=$_.DeviceID;target=$_.ProviderName;accessible=[bool]$acc;fs='SMB'}
        });
        $px_on=$false;$px_srv='';$px_pac='';
        try{
            $inet=Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -ErrorAction SilentlyContinue;
            if($inet){
                $px_on=[bool]($inet.ProxyEnable -eq 1);
                if($inet.ProxyServer){$px_srv=($inet.ProxyServer.ToString() -replace '://[^/@]+@','://***@')};
                if($inet.AutoConfigURL){$px_pac=($inet.AutoConfigURL.ToString() -replace '://[^/@]+@','://***@')};
            }
        }catch{};
        $vpns=@();
        try{
            $vpns=@(Get-VpnConnection -ErrorAction SilentlyContinue | Select-Object -First 6 | ForEach-Object {@{name=$_.Name;type=$_.TunnelType.ToString();status=$_.ConnectionStatus.ToString()}})
        }catch{};
        $certs=@();
        try{
            $lim_d=(Get-Date).AddDays(30);
            $certs=@(Get-ChildItem -Path Cert:\\CurrentUser\\My -ErrorAction SilentlyContinue | Where-Object {$_.NotAfter -lt $lim_d} | Select-Object -First 8 | ForEach-Object {
                $dl=[int](($_.NotAfter - (Get-Date)).TotalDays);
                @{subject=$_.Subject;expires=$_.NotAfter.ToString('yyyy-MM-dd');days_left=$dl}
            })
        }catch{};
        $dom_audit=@{
            elevated=$is_adm;
            identity=@{username=$usr;profile_path=$prof;temp_profile=$tmp_prof;groups=$grps;is_admin=$is_adm};
            directory=@{domain_joined=$dom_j;domain_name=$dom_name;entra_joined=$entra_j;workplace_joined=$wp_j;sso_prt=$prt_ok;directory_service='ActiveDirectory';directory_service_ok=$true;kerberos_valid=$dom_j;kerberos_principal=$usr};
            time_sync=@{synchronized=$ntp_sync;source=$ntp_src;timezone=if($tz){$tz}else{'N/A'};offset_seconds=$ntp_off};
            mapped_drives=$m_drvs;
            proxy=@{enabled=$px_on;server=$px_srv;pac_url=$px_pac};
            vpn_connections=$vpns;
            expiring_certs=$certs;
            limited_checks=@();
        };
        $t=@{domain_joined=$dom_j;ntp_synchronized=$ntp_sync;hardware=$hw;domain_audit=$dom_audit};
        """

    # ANALISIS GENERAL (Triaje rápido consolidado)
    return """
    $cs=Get-CimInstance Win32_ComputerSystem;
    $bios=Get-CimInstance Win32_BIOS;
    $os=Get-CimInstance Win32_OperatingSystem;
    $cpus=@(Get-CimInstance Win32_Processor);
    $cpu=$cpus | Select-Object -First 1;
    $hw=@{manufacturer=$cs.Manufacturer;model=$cs.Model;serial=$bios.SerialNumber;os_name=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;cpu_model=$cpu.Name;ram_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);ram_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1)};
    $cpu_pct=($cpus | Measure-Object -Property LoadPercentage -Average).Average;
    $ram_pct=if($os.TotalVisibleMemorySize -gt 0){[math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory)/$os.TotalVisibleMemorySize * 100), 1)}else{0};
    $up_h=if($os.LastBootUpTime){[math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours,1)}else{0};
    $sys_drv=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue;
    $root_use=if($sys_drv -and $sys_drv.Size -gt 0){[math]::Round((($sys_drv.Size - $sys_drv.FreeSpace)/$sys_drv.Size)*100,1)}else{0};
    $crit_24h=0;
    try{$crit_24h=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 10 -ErrorAction SilentlyContinue).Count}catch{};
    $adapters=Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.IPEnabled};
    $nac=($adapters | Where-Object {$_.DefaultIPGateway -and ($_.IPAddress -notlike '10.0.0.*')} | Select-Object -First 1);
    if(-not $nac){$nac=($adapters | Where-Object {$_.DefaultIPGateway} | Select-Object -First 1)};
    if(-not $nac){$nac=($adapters | Select-Object -First 1)};
    $ip=if($nac){$nac.IPAddress[0]}else{$null};
    $mask=if($nac){$nac.IPSubnet[0]}else{$null};
    $gw=if($nac -and $nac.DefaultIPGateway){$nac.DefaultIPGateway[0]}else{$null};
    $dns=if($nac){$nac.DNSServerSearchOrder}else{@()};
    $mac=if($nac){$nac.MACAddress}else{$null};
    $dhcp_on=if($nac){$nac.DHCPEnabled}else{$false};
    $dhcp_srv=if($nac){$nac.DHCPServer}else{$null};
    $adapter_name=if($nac){$nac.Description}else{$null};
    $dns_ok=$false;$dns_ms=0;
    $sw=[System.Diagnostics.Stopwatch]::StartNew();
    try{$r=[System.Net.Dns]::GetHostAddresses('google.com');if($r){$dns_ok=$true}}catch{};
    $sw.Stop();$dns_ms=[int]$sw.ElapsedMilliseconds;
    $http_code=0;$captive=$false;
    try{$req=[System.Net.WebRequest]::Create('http://www.msftconnecttest.com/connecttest.txt');$req.Timeout=2000;$resp=$req.GetResponse();$http_code=[int]$resp.StatusCode;$resp.Close()}catch{if($_.Exception.Response){$http_code=[int]$_.Exception.Response.StatusCode}};
    if($http_code -ne 200 -and $http_code -ne 0){$captive=$true};
    $gw_ping=if($gw){(Test-Connection -ComputerName $gw -Count 2 -Quiet)}else{$false};
    $ext_ping=(Test-Connection -ComputerName '8.8.8.8' -Count 2 -Quiet);
    $av=(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty displayName);
    $osi=@{
        l7_application=@{dns_servers=$dns;dns_ok=$dns_ok;dns_ms=$dns_ms;http_status=$http_code;captive_portal=$captive};
        l3_network=@{ip=$ip;subnet=$mask;gateway=$gw;ping_gateway=$gw_ping;ping_internet=$ext_ping};
        l2_datalink=@{adapter=$adapter_name;mac=$mac;dhcp_enabled=$dhcp_on;dhcp_server=$dhcp_srv};
    };
    $t=@{cpu_percent=$cpu_pct;ram_percent=$ram_pct;uptime_hours=$up_h;root_disk_use_pct=$root_use;critical_events_24h=$crit_24h;ip=$ip;gateway=$gw;antivirus_enabled=$av;ping_gateway=$gw_ping;hardware=$hw;osi_network=$osi};
    """


def build_windows_dry_run_payload(category: EndpointCategory) -> Dict[str, Any]:
    """Construye un reporte simulado realista para Windows según la categoría elegida."""
    hw = {
        "manufacturer": "Dell Inc.",
        "model": "OptiPlex 7090",
        "serial": "8X7Y6Z1",
        "os_name": "Microsoft Windows 11 Pro",
        "os_version": "10.0.22631",
        "cpu_model": "11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz",
        "ram_total_gb": 16.0,
        "ram_free_gb": 9.4,
    }
    base: Dict[str, Any] = {
        "os_type": "WINDOWS",
        "category": category.value,
        "hostname": "WIN-MOCK-HOST",
        "hardware": hw,
        "telemetry": {
            "cpu_percent": 18.5,
            "ram_percent": 45.2,
            "uptime_hours": 16.2,
            "root_disk_use_pct": 34.4,
            "critical_events_24h": 0,
            "ip": "192.168.1.145",
            "gateway": "192.168.1.1",
            "mac": "00:1A:2B:3C:4D:5E",
            "ping_gateway": True,
            "ping_internet": True,
            "antivirus_enabled": "Microsoft Defender Antivirus",
            "threat_level": "BAJO",
            "hardware": hw,
        },
    }

    if category == EndpointCategory.RENDIMIENTO:
        perf = {
            "elevated": False,
            "uptime_hours": 16.2,
            "last_boot": "2026-11-29 10:40:00",
            "cpu_percent": 21.4,
            "cpu_cores": 16,
            "load_1m": None,
            "load_5m": None,
            "load_15m": None,
            "ram_total_gb": 16.0,
            "ram_used_gb": 7.2,
            "ram_percent": 45.0,
            "swap_total_mb": 2432,
            "swap_used_mb": 180,
            "swap_percent": 7.4,
            "power_plan": "Equilibrado",
            "top_cpu_procs": [
                {"pid": 5204, "name": "msedge", "cpu": 42.1, "ram_mb": 890.5},
                {"pid": 3180, "name": "Teams", "cpu": 28.4, "ram_mb": 640.0},
            ],
            "top_ram_procs": [
                {"pid": 5204, "name": "msedge", "cpu": 42.1, "ram_mb": 890.5},
                {"pid": 3180, "name": "Teams", "cpu": 28.4, "ram_mb": 640.0},
            ],
            "startup_count": 5,
            "startup_items": [
                {"name": "OneDrive", "command": "OneDrive.exe /background"},
                {"name": "SecurityHealth", "command": "SecurityHealthSystray.exe"},
            ],
            "zombie_procs": 0,
            "io_wait_procs": 0,
            "oom_kills_recent": 0,
            "boot_time": "N/A",
            "slow_boot_units": [],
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
                {"drive": "C:", "mount": "C:", "fs": "NTFS", "size_gb": 476.1, "used_gb": 163.7, "free_gb": 312.4, "use_pct": 34.4, "free_pct": 65.6, "readonly": False},
            ],
            "inodes": [],
            "heavy_folders": [
                {"path": "C:\\Users\\Usuario\\Downloads", "label": "Descargas", "size_mb": 3450.2},
                {"path": "C:\\Users\\Usuario\\AppData\\Local\\Temp", "label": "Temp Usuario", "size_mb": 820.5},
            ],
            "recycle_bin_mb": 145.0,
            "deleted_open_files": [],
            "bitlocker": [],
            "disk_errors": [],
            "readonly_mounts": [],
            "limited_checks": ["BitLocker (requiere administrador)"],
        }
        base["storage_audit"] = stor
        base["telemetry"]["storage_audit"] = stor
    elif category == EndpointCategory.PERIFERICOS:
        periph = {
            "elevated": False,
            "spooler_service": "Spooler",
            "spooler_running": True,
            "printers": [
                {"name": "HP LaserJet Pro M404", "port": "192.168.1.50", "status": "Normal", "default": True, "jobs": 0},
            ],
            "print_jobs": [],
            "usb_devices": [
                {"id": "046D:C52B", "name": "Logitech USB Input Device"},
            ],
            "pnp_errors": [],
            "usb_kernel_errors": [],
            "audio_devices": ["Realtek(R) Audio"],
            "cameras": ["Integrated Webcam"],
            "displays": ["Intel(R) UHD Graphics 750 (1920 x 1080 x 32-bit)"],
            "limited_checks": [],
        }
        base["peripherals_audit"] = periph
        base["telemetry"]["peripherals_audit"] = periph
    elif category == EndpointCategory.DOMINIO:
        dom = {
            "elevated": False,
            "identity": {
                "username": "CORP\\usuario",
                "profile_path": "C:\\Users\\usuario",
                "temp_profile": False,
                "groups": ["BUILTIN\\Users", "CORP\\Domain Users"],
                "is_admin": False,
            },
            "directory": {
                "domain_joined": True,
                "domain_name": "CORP.LOCAL",
                "entra_joined": True,
                "workplace_joined": False,
                "sso_prt": True,
                "directory_service": "ActiveDirectory",
                "directory_service_ok": True,
                "kerberos_valid": True,
                "kerberos_principal": "CORP\\usuario",
            },
            "time_sync": {
                "synchronized": True,
                "source": "dc01.corp.local",
                "timezone": "Central Standard Time (Mexico)",
                "offset_seconds": 0.12,
            },
            "mapped_drives": [
                {"name": "Z:", "target": "\\\\fileserver\\compartido", "accessible": True, "fs": "SMB"},
            ],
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
                "manufacturer": "Dell Inc.",
                "model": "OptiPlex 7090",
                "serial": "8X7Y6Z1",
                "board_mfr": "Dell Inc.",
                "board_product": "0K375V",
                "bios_version": "1.14.0",
                "bios_date": "2023-04-12",
                "os_name": "Microsoft Windows 11 Pro",
                "os_build": "22631",
            },
            "cpu": {"name": "11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz", "cores": 8, "threads": 16, "max_mhz": 4900, "current_mhz": 2500, "load_pct": 18.5},
            "memory": {
                "total_gb": 16.0,
                "free_gb": 9.4,
                "used_gb": 6.6,
                "usage_pct": 41.2,
                "slots_total": 4,
                "slots_used": 2,
                "dimms": [
                    {"slot": "DIMM1", "size_gb": 8.0, "speed_mhz": 3200, "mfr": "SK Hynix", "part": "HMA81GU6CJR8N-XN"},
                    {"slot": "DIMM2", "size_gb": 8.0, "speed_mhz": 3200, "mfr": "SK Hynix", "part": "HMA81GU6CJR8N-XN"},
                ],
            },
            "storage": {
                "physical_drives": [{"model": "NVMe KIOXIA 512GB", "size_gb": 476.9, "bus": "NVMe", "smart_fail": False}],
                "volumes": [{"drive": "C:", "fs": "NTFS", "size_gb": 476.1, "free_gb": 312.4, "free_pct": 65.6}],
            },
            "graphics": [{"name": "Intel(R) UHD Graphics 750", "driver": "31.0.101.4575", "vram_mb": 1024, "res": "1920 x 1080 x 32-bit"}],
            "battery": None,
        }
        base["hardware_audit"] = hw_audit
        base["telemetry"]["hardware_audit"] = hw_audit
    elif category == EndpointCategory.MALWARE:
        mal = {
            "defenses": {"antivirus_name": "Microsoft Defender Antivirus", "antivirus_active": True, "firewall_enabled": True},
            "suspicious_processes": [],
            "persistence": [{"type": "Registro Run", "name": "OneDrive", "path": "C:\\Users\\User\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /background", "location": "HKCU"}],
            "network_c2": {"listening_ports": [{"port": 135, "ip": "0.0.0.0", "process": "svchost"}], "established_connections": [], "hosts_file_hijack": False},
            "recent_artifacts": [],
            "threat_score": 0,
            "threat_level": "BAJO",
        }
        base["malware_audit"] = mal
        base["telemetry"]["malware_audit"] = mal
    else:
        osi = {
            "l7_application": {"dns_servers": ["10.0.0.1", "8.8.8.8"], "dns_ok": True, "dns_ms": 14, "http_status": 200, "captive_portal": False},
            "l6_l5_session": {"domain_joined": True, "domain_name": "CORP.LOCAL", "active_tcp_conns": 24},
            "l4_transport": {"gateway_port53_open": True, "internet_port443_open": True},
            "l3_network": {"ip": "192.168.1.145", "subnet": "255.255.255.0", "gateway": "192.168.1.1", "ping_gateway": True, "ping_internet": True, "mtu": 1500, "traceroute_hops": [[1, "192.168.1.1"], [2, "8.8.8.8"]]},
            "l2_datalink": {"adapter": "Intel Ethernet Connection I219-LM", "mac": "00:1A:2B:3C:4D:5E", "dhcp_enabled": True, "dhcp_server": "192.168.1.1", "gateway_arp": "E0:5A:02:11:22:33", "wifi": {"is_wifi": False}},
            "l1_physical": {"link_speed": "1 Gbps", "status": "Up"},
        }
        base["osi_network"] = osi
        base["telemetry"]["osi_network"] = osi

    return base

