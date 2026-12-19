<#
.SYNOPSIS
    AgenticIA - Diagnostico Integral de Sistema y Hardware
.DESCRIPTION
    Script de auditoria rapida de salud para Windows 10/11 y Windows Server.
    Genera un reporte en consola y archivo de texto con metricas de CPU, RAM,
    almacenamiento, adaptadores de red y estado del sistema.
.NOTES
    Autor: AgenticIA (https://agenticia.co)
    Licencia: MIT
#>

[CmdletBinding()]
param()

Clear-Host
$host.UI.RawUI.WindowTitle = "AgenticIA - Diagnostico de Sistema"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "         AGENTICIA | DIAGNOSTICO DE SISTEMA Y HARDWARE      " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
Write-Host ""

# 1. Informacion del SO
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$uptime = (Get-Date) - $os.LastBootUpTime

Write-Host "[1] Sistema Operativo & Equipo" -ForegroundColor Green
Write-Host "    Equipo       : $($cs.Name)"
Write-Host "    Fabricante   : $($cs.Manufacturer) $($cs.Model)"
Write-Host "    SO           : $($os.Caption) ($($os.OSArchitecture))"
Write-Host "    Compilacion  : $($os.BuildNumber)"
Write-Host "    Uptime       : $($uptime.Days) dias, $($uptime.Hours) horas, $($uptime.Minutes) min"
Write-Host ""

# 2. CPU y Memoria RAM
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramTotalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$ramFreeGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$ramUsedPct = [math]::Round((($ramTotalGB - $ramFreeGB) / $ramTotalGB) * 100, 1)

Write-Host "[2] Procesador & Memoria" -ForegroundColor Green
Write-Host "    CPU          : $($cpu.Name)"
Write-Host "    Nucleos      : $($cpu.NumberOfCores) fisicos / $($cpu.NumberOfLogicalProcessors) logicos"
Write-Host "    RAM Total    : $ramTotalGB GB"
Write-Host "    RAM Usada    : $([math]::Round($ramTotalGB - $ramFreeGB, 2)) GB ($ramUsedPct%)"
if ($ramUsedPct -gt 85) {
    Write-Host "    ALERTA: Uso de RAM critico (>85%)" -ForegroundColor Red
}

Write-Host ""

# 3. Discos y Almacenamiento
Write-Host "[3] Almacenamiento & Unidades" -ForegroundColor Green
$drives = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"
foreach ($d in $drives) {
    $totalGB = [math]::Round($d.Size / 1GB, 1)
    $freeGB  = [math]::Round($d.FreeSpace / 1GB, 1)
    $usedPct = [math]::Round((($totalGB - $freeGB) / $totalGB) * 100, 1)
    $color = if ($usedPct -gt 90) { "Red" } elseif ($usedPct -gt 75) { "Yellow" } else { "White" }
    Write-Host "    Unidad $($d.DeviceID)  Capacidad: $totalGB GB | Libre: $freeGB GB | Uso: $usedPct%" -ForegroundColor $color
}
Write-Host ""

# 4. Estado de Red y Conectividad
Write-Host "[4] Conectividad & Red" -ForegroundColor Green
$adapters = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias "Wi-Fi*","Ethernet*" -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne "127.0.0.1" }
foreach ($ip in $adapters) {
    Write-Host "    Interfaz     : $($ip.InterfaceAlias) -> $($ip.IPAddress)"
}
$pingDNS = Test-Connection -ComputerName 1.1.1.1 -Count 1 -Quiet -ErrorAction SilentlyContinue
Write-Host "    Salida Net   : $(if ($pingDNS) { 'OK (Conectado a Internet)' } else { 'ERROR (Sin salida a Internet)' })" -ForegroundColor $(if ($pingDNS) { 'Green' } else { 'Red' })
Write-Host ""

# 5. Servicios Criticos
Write-Host "[5] Verificacion de Seguridad & Parches" -ForegroundColor Green
$defender = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
$spooler  = Get-Service -Name "Spooler" -ErrorAction SilentlyContinue
$wuauserv = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue

Write-Host "    Antivirus Defender : $($defender.Status)"
Write-Host "    Cola de Impresion  : $($spooler.Status)"
Write-Host "    Windows Update     : $($wuauserv.Status)"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Diagnostico completado con exito por AgenticIA." -ForegroundColor Yellow
Write-Host " ¿Necesitas optimizacion o soporte profesional? Contáctanos." -ForegroundColor Cyan
Write-Host " WhatsApp: +57 316 055 5729 | https://agenticia.co" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
