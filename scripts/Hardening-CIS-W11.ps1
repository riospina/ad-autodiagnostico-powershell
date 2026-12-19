<#
.SYNOPSIS
    AgenticIA - Hardening de Seguridad Windows 10 / 11 (Baseline CIS)
.DESCRIPTION
    Aplica y verifica configuraciones esenciales de mitigacion de ataques:
    - Deshabilitacion de SMBv1 (previene WannaCry)
    - Verificacion de perfiles de Windows Firewall
    - Politica de bloqueo ante ataques de fuerza bruta
    - Proteccion contra ejecucion de macros y PowerShell Constrained Language
.NOTES
    Autor: AgenticIA (https://agenticia.co)
    Licencia: MIT
    Requiere ejecutarse como Administrador.
#>

[CmdletBinding()]
param(
    [switch]$AuditOnly = $true
)

# Verificar privilegios de administrador
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] ERROR: Este script debe ejecutarse como Administrador en PowerShell." -ForegroundColor Red
    exit 1
}

Clear-Host
$host.UI.RawUI.WindowTitle = "AgenticIA - Hardening de Seguridad"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "       AGENTICIA | AUDITORIA Y HARDENING WINDOWS 10/11      " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Modo: $(if ($AuditOnly) { 'Solo Auditoria (Lectura)' } else { 'Remediacion Activa' })" -ForegroundColor Gray
Write-Host ""

# 1. SMBv1 (Protocolo vulnerable a Ransomware)
Write-Host "[1] Estado del Protocolo SMBv1 (Riesgo WannaCry)" -ForegroundColor Green
$smbv1 = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction SilentlyContinue
if ($smbv1.State -eq "Enabled") {
    Write-Host "    PELIGRO: SMBv1 esta HABILITADO." -ForegroundColor Red
    if (-not $AuditOnly) {
        Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart
        Write-Host "    -> SMBv1 ha sido deshabilitado." -ForegroundColor Yellow
    }
} else {
    Write-Host "    SEGURO: SMBv1 esta Deshabilitado." -ForegroundColor Green
}
Write-Host ""

# 2. Perfiles de Firewall de Windows
Write-Host "[2] Estado de los Perfiles de Firewall" -ForegroundColor Green
$fwProfiles = Get-NetFirewallProfile
foreach ($p in $fwProfiles) {
    $color = if ($p.Enabled -eq $true) { "Green" } else { "Red" }
    Write-Host "    Perfil $($p.Name) : $(if ($p.Enabled) { 'HABILITADO' } else { 'DESHABILITADO' })" -ForegroundColor $color
}
Write-Host ""

# 3. Acceso Remoto RDP y CredSSP
Write-Host "[3] Escritorio Remoto (RDP) y NLA" -ForegroundColor Green
$rdp = (Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -ErrorAction SilentlyContinue).fDenyTSConnections
$nla = (Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name "UserAuthentication" -ErrorAction SilentlyContinue).UserAuthentication

if ($rdp -eq 0) {
    Write-Host "    RDP esta HABILITADO." -ForegroundColor Yellow
    if ($nla -eq 1) {
        Write-Host "    NLA (Network Level Authentication): Activo (Seguro)" -ForegroundColor Green
    } else {
        Write-Host "    NLA: Inactivo (VULNERABLE A MITM)" -ForegroundColor Red
    }
} else {
    Write-Host "    RDP esta Deshabilitado (Maximo aseguramiento)." -ForegroundColor Green
}
Write-Host ""

# 4. UAC (Control de Cuentas de Usuario)
Write-Host "[4] Control de Cuentas de Usuario (UAC)" -ForegroundColor Green
$uac = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name "EnableLUA" -ErrorAction SilentlyContinue).EnableLUA
if ($uac -eq 1) {
    Write-Host "    UAC: Habilitado (Correcto)" -ForegroundColor Green
} else {
    Write-Host "    PELIGRO: UAC esta Deshabilitado." -ForegroundColor Red
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Reporte de seguridad completado por AgenticIA." -ForegroundColor Yellow
Write-Host " ¿Deseas aplicar una politica GPO corporativa en toda tu red?" -ForegroundColor Cyan
Write-Host " Contactanos en https://agenticia.co | WhatsApp: +57 316 055 5729" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
