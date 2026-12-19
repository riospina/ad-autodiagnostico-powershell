<#
.SYNOPSIS
    AgenticIA - Instalador Express de Aplicaciones Desatendidas (Winget)
.DESCRIPTION
    Instala de forma limpia, silenciosa y oficial los programas esenciales
    sin publicidad ni instaladores de terceros utilizando Windows Package Manager.
.NOTES
    Autor: AgenticIA (https://agenticia.co)
    Licencia: MIT
#>

[CmdletBinding()]
param(
    [string[]]$Apps = @(
        "Google.Chrome",
        "7zip.7zip",
        "VideoLAN.VLC",
        "AnyDeskSoftwareGmbH.AnyDesk",
        "Microsoft.VisualStudioCode"
    )
)

Clear-Host
$host.UI.RawUI.WindowTitle = "AgenticIA - Instalador Express Winget"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "       AGENTICIA | INSTALADOR SILENCIOSO DESATENDIDO        " -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Verificando disponibilidad de Winget..." -ForegroundColor Gray

# Verificar si winget esta disponible
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Host "[!] ERROR: 'winget' no esta disponible en este sistema." -ForegroundColor Red
    Write-Host "    Instala App Installer desde la Microsoft Store o actualiza Windows 10/11." -ForegroundColor Yellow
    exit 1
}

Write-Host "Se instalaran $($Apps.Count) aplicaciones oficiales:" -ForegroundColor Green
$Apps | ForEach-Object { Write-Host "  -> $_" -ForegroundColor Cyan }
Write-Host ""

foreach ($appId in $Apps) {
    Write-Host "Instalando: $appId ..." -NoNewline -ForegroundColor White
    $proc = Start-Process winget -ArgumentList "install --id $appId --silent --accept-package-agreements --accept-source-agreements" -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -eq 0) {
        Write-Host " [OK]" -ForegroundColor Green
    } else {
        Write-Host " [Codigo $($proc.ExitCode)]" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Proceso finalizado. Aplicaciones listas para usar." -ForegroundColor Yellow
Write-Host " AgenticIA | Soluciones TI y Automatizacion Inteligente" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
