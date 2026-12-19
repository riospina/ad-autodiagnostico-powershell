<#
.SYNOPSIS
    AgenticIA - Limpieza y Gestion de Objetos Inactivos en Active Directory
.DESCRIPTION
    Identifica computadores y usuarios obsoletos en el dominio que no han
    iniciado sesion en mas de 90 dias y permite exportar reporte o deshabilitarlos.
.NOTES
    Autor: AgenticIA (https://agenticia.co)
    Licencia: MIT
#>

[CmdletBinding()]
param(
    [int]$Dias = 90,
    [switch]$Deshabilitar = $false
)

Clear-Host
$host.UI.RawUI.WindowTitle = "AgenticIA - Limpieza de Directorio Activo"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "       AGENTICIA | LIMPIEZA DE OBJETOS OBSOLETOS EN AD      " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Host "[!] ERROR: Se requiere el modulo ActiveDirectory." -ForegroundColor Red
    exit 1
}
Import-Module ActiveDirectory

$fechaLimite = (Get-Date).AddDays(-$Dias)
Write-Host "Buscando objetos con inactividad previa a: $($fechaLimite.ToShortDateString())" -ForegroundColor Gray
Write-Host ""

# 1. Equipos inactivos
$equiposInactivos = Get-ADComputer -Filter {LastLogonDate -lt $fechaLimite -and Enabled -eq $true} -Properties LastLogonDate, OperatingSystem
Write-Host "[1] Computadores Inactivos encontrados: $($equiposInactivos.Count)" -ForegroundColor Green
$equiposInactivos | Select-Object -First 10 Name, OperatingSystem, LastLogonDate | Format-Table -AutoSize

# 2. Usuarios inactivos
$usuariosInactivos = Get-ADUser -Filter {LastLogonDate -lt $fechaLimite -and Enabled -eq $true} -Properties LastLogonDate, Title, Department
Write-Host "[2] Usuarios Inactivos encontrados: $($usuariosInactivos.Count)" -ForegroundColor Green
$usuariosInactivos | Select-Object -First 10 Name, SamAccountName, Department, LastLogonDate | Format-Table -AutoSize

if ($Deshabilitar) {
    Write-Host "Modo Deshabilitacion ACTIVADO. Deshabilitando cuentas..." -ForegroundColor Yellow
    foreach ($u in $usuariosInactivos) {
        Disable-ADAccount -Identity $u.DistinguishedName
        Write-Host "  -> Deshabilitado usuario: $($u.SamAccountName)" -ForegroundColor Gray
    }
} else {
    Write-Host "Aviso: Ejecuta con el parametro -Deshabilitar para desactivar estas cuentas." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Gestion de Directorio Activo por AgenticIA." -ForegroundColor Yellow
Write-Host " https://agenticia.co | WhatsApp: +57 316 055 5729" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
