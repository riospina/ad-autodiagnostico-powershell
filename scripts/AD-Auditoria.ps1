<#
.SYNOPSIS
    AgenticIA - Auditoria de Directorio Activo y Seguridad de Dominio
.DESCRIPTION
    Inspecciona Active Directory para detectar cuentas inactivas, contraseñas
    que nunca expiran, miembros de Domain Admins y nivel funcional del bosque.
.NOTES
    Autor: AgenticIA (https://agenticia.co)
    Licencia: MIT
    Requiere modulo ActiveDirectory (RSAT).
#>

[CmdletBinding()]
param(
    [int]$DiasInactivo = 90
)

Clear-Host
$host.UI.RawUI.WindowTitle = "AgenticIA - Auditoria de Active Directory"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "       AGENTICIA | AUDITORIA RAPIDA DE ACTIVE DIRECTORY     " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
Write-Host ""

# Verificar Modulo ActiveDirectory
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Host "[!] ERROR: El modulo 'ActiveDirectory' (RSAT) no esta instalado en este equipo." -ForegroundColor Red
    Write-Host "    Instalalo en Windows Server con: Install-WindowsFeature RSAT-AD-PowerShell" -ForegroundColor Yellow
    Write-Host "    O en Windows 11 con: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" -ForegroundColor Yellow
    exit 1
}

Import-Module ActiveDirectory -ErrorAction Stop

try {
    $domain = Get-ADDomain
    $forest = Get-ADForest
} catch {
    Write-Host "[!] ERROR: No se pudo conectar al Controlador de Dominio. ¿Estas en red de dominio?" -ForegroundColor Red
    exit 1
}

# 1. Informacion del Dominio
Write-Host "[1] Informacion del Dominio & Bosque" -ForegroundColor Green
Write-Host "    Dominio              : $($domain.DNSRoot)"
Write-Host "    PDC Emulator         : $($domain.PDCEmulator)"
Write-Host "    Nivel Funcional Dom. : $($domain.DomainMode)"
Write-Host "    Nivel Funcional Bosq.: $($forest.ForestMode)"
Write-Host ""

# 2. Cuentas Privilegiadas (Domain Admins)
Write-Host "[2] Administradores del Dominio (Domain Admins)" -ForegroundColor Green
try {
    $admins = Get-ADGroupMember -Identity "Domain Admins" -Recursive | Select-Object Name, SamAccountName
    foreach ($a in $admins) {
        Write-Host "    - $($a.Name) ($($a.SamAccountName))" -ForegroundColor Yellow
    }
    Write-Host "    Total administradores: $($admins.Count)" -ForegroundColor Gray
} catch {
    Write-Host "    No se pudo consultar el grupo Domain Admins." -ForegroundColor Red
}
Write-Host ""

# 3. Usuarios con Contraseña que Nunca Expira (Riesgo de Seguridad)
Write-Host "[3] Cuentas con 'Password Never Expires'" -ForegroundColor Green
$passNeverExpires = Get-ADUser -Filter {PasswordNeverExpires -eq $true -and Enabled -eq $true} -Properties PasswordNeverExpires | Select-Object Name, SamAccountName
if ($passNeverExpires.Count -gt 0) {
    Write-Host "    ALERTA: Se encontraron $($passNeverExpires.Count) cuentas activas sin expiracion de clave." -ForegroundColor Red
    $passNeverExpires | Select-Object -First 5 | ForEach-Object {
        Write-Host "    - $($_.Name) ($($_.SamAccountName))"
    }
    if ($passNeverExpires.Count -gt 5) {
        Write-Host "    ... y $(($passNeverExpires.Count) - 5) cuentas mas." -ForegroundColor Gray
    }
} else {
    Write-Host "    Excelente: 0 cuentas activas con clave que nunca expira." -ForegroundColor Green
}
Write-Host ""

# 4. Usuarios Inactivos (> $DiasInactivo dias)
Write-Host "[4] Cuentas de Usuario Inactivas (> $DiasInactivo dias)" -ForegroundColor Green
$cutoff = (Get-Date).AddDays(-$DiasInactivo)
$inactiveUsers = Get-ADUser -Filter {LastLogonDate -lt $cutoff -and Enabled -eq $true} -Properties LastLogonDate | Select-Object Name, SamAccountName, LastLogonDate
if ($inactiveUsers.Count -gt 0) {
    Write-Host "    ALERTA: $($inactiveUsers.Count) usuarios habilitados sin iniciar sesion en $DiasInactivo dias." -ForegroundColor Red
    $inactiveUsers | Select-Object -First 5 | ForEach-Object {
        Write-Host "    - $($_.Name) | Ultimo login: $($_.LastLogonDate)"
    }
} else {
    Write-Host "    Todo en orden: No hay usuarios inactivos > $DiasInactivo dias." -ForegroundColor Green
}
Write-Host ""

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " ¿Necesitas una auditoria forense o hardening de tu dominio?" -ForegroundColor Yellow
Write-Host " En AgenticIA aseguramos infraestructuras corporativas." -ForegroundColor Cyan
Write-Host " Contacto directo: +57 316 055 5729 | https://agenticia.co" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
