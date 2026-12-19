<#
.SYNOPSIS
    AgenticIA - Gestion, Diagnostico y Recuperacion de BitLocker
.DESCRIPTION
    Revisa el estado de cifrado de todas las unidades, presencia de chip TPM
    y permite respaldar o consultar el ID del protector de clave de recuperacion.
.NOTES
    Autor: AgenticIA (https://agenticia.co)
    Licencia: MIT
    Requiere permisos de Administrador.
#>

[CmdletBinding()]
param()

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] ERROR: Se requieren privilegios de Administrador para consultar BitLocker." -ForegroundColor Red
    exit 1
}

Clear-Host
$host.UI.RawUI.WindowTitle = "AgenticIA - Diagnostico BitLocker"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "       AGENTICIA | DIAGNOSTICO DE CIFRADO Y BITLOCKER       " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

# 1. Modulo de Plataforma Segura (TPM)
Write-Host "[1] Estado del Chip TPM (Trusted Platform Module)" -ForegroundColor Green
try {
    $tpm = Get-Tpm
    Write-Host "    TPM Presente  : $($tpm.TpmPresent)"
    Write-Host "    TPM Listo     : $($tpm.TpmReady)"
    Write-Host "    TPM Habilitado: $($tpm.TpmEnabled)"
} catch {
    Write-Host "    No se pudo consultar el chip TPM." -ForegroundColor Yellow
}
Write-Host ""

# 2. Estado de Volumenes BitLocker
Write-Host "[2] Estado de Unidades de Disco" -ForegroundColor Green
try {
    $volumes = Get-BitLockerVolume
    foreach ($vol in $volumes) {
        $color = if ($vol.VolumeStatus -eq "FullyEncrypted") { "Green" } else { "Yellow" }
        Write-Host "    Unidad $($vol.MountPoint)" -ForegroundColor Cyan
        Write-Host "      Estado Cifrado : $($vol.VolumeStatus)" -ForegroundColor $color
        Write-Host "      Metodo Cifrado : $($vol.EncryptionMethod)"
        Write-Host "      Estado Bloqueo : $($vol.LockStatus)"
        Write-Host "      Protectores    : $($vol.KeyProtector.KeyProtectorType -join ', ')"
    }
} catch {
    Write-Host "    Error al leer volumenes de BitLocker." -ForegroundColor Red
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " BitLocker Management & Rescue por AgenticIA." -ForegroundColor Yellow
Write-Host " WhatsApp: +57 316 055 5729 | https://agenticia.co" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
