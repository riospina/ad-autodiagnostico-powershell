<#
.SYNOPSIS
    Autodiagnóstico Rápido de Seguridad para Active Directory (Solo Lectura).
.DESCRIPTION
    Evalúa indicadores clave de higiene y seguridad en Active Directory sin realizar
    ningún cambio en el dominio y genera un reporte HTML ejecutivo en español.
    Autor: Ricardo Ospina Franco — Consultoría de Infraestructura TI & Automatización
.PARAMETER InactiveDays
    Días sin inicio de sesión para considerar una cuenta como inactiva (por defecto: 90).
.PARAMETER OutputPath
    Ruta del archivo HTML de salida. Por defecto se guarda en el directorio actual.
#>

[CmdletBinding()]
param(
    [int]$InactiveDays = 90,
    [string]$OutputPath = ""
)

$ErrorActionPreference = "Stop"

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "El módulo 'ActiveDirectory' (RSAT) no está instalado en este equipo. Ejecuta este script en un Controlador de Dominio o equipo con RSAT."
    exit 1
}

Import-Module ActiveDirectory

Write-Host "Iniciando autodiagnóstico de Active Directory (solo lectura)..." -ForegroundColor Cyan

$domain = Get-ADDomain
$forest = Get-ADForest
$cutoffDate = (Get-Date).AddDays(-$InactiveDays)

# 1. Usuarios habilitados e inactivos
$enabledUsers = Get-ADUser -Filter { Enabled -eq $true } -Properties LastLogonDate, PasswordNeverExpires, PasswordNotRequired, Department, Title
$inactiveUsers = $enabledUsers | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt $cutoffDate }

# 2. Usuarios con contraseña que nunca expira
$pwdNeverExpires = $enabledUsers | Where-Object { $_.PasswordNeverExpires -eq $true }

# 3. Usuarios que no requieren contraseña
$pwdNotRequired = $enabledUsers | Where-Object { $_.PasswordNotRequired -eq $true }

# 4. Grupos con privilegios altos (Tier-0 / Operadores)
$domainAdmins = @(try { Get-ADGroupMember -Identity "Domain Admins" -Recursive | Select-Object Name, SamAccountName, objectClass } catch { @() })
$privGroupNames = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Server Operators", "Backup Operators", "DHCP Administrators")
$privGroupRows = ($privGroupNames | ForEach-Object {
    $gName = $_
    $members = @(try { Get-ADGroupMember -Identity $gName -Recursive | Select-Object -ExpandProperty SamAccountName } catch { @() })
    $badge = if ($gName -in @("Account Operators", "Server Operators", "Backup Operators", "DHCP Administrators") -and $members.Count -gt 0) {
        '<span class="badge crit">REVISAR</span>'
    } elseif ($members.Count -ge 6) {
        '<span class="badge warn">ELEVADO</span>'
    } else {
        '<span class="badge ok">OK</span>'
    }
    "<tr><td>$gName</td><td>$($members.Count)</td><td>$($members -join ', ')</td><td>$badge</td></tr>"
}) -join "`n"

# 5. Política de contraseñas por defecto
$pwdPolicy = Get-ADDefaultDomainPasswordPolicy

# 6. Infraestructura: Sites, DHCP, AD CS, Replicación y Test DNS (Solo lectura)
$sites = @(try { Get-ADReplicationSite -Filter * | Select-Object -ExpandProperty Name } catch { @() })
$subnets = @(try { Get-ADReplicationSubnet -Filter * | Select-Object -ExpandProperty Name } catch { @() })
$dhcpServers = @(try { Get-DhcpServerInDC | Select-Object -ExpandProperty DnsName } catch { @() })

$configNC = (Get-ADRootDSE).configurationNamingContext
$caList = @(try {
    Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC" -Filter * -Properties dNSHostName |
        ForEach-Object { "$($_.Name) ($($_.dNSHostName))" }
} catch { @() })

$replFailures = @(try { Get-ADReplicationFailure -Target $domain.DNSRoot -Scope Domain } catch { @() })

$dnsDomainOk = try { [bool](Resolve-DnsName -Name $domain.DNSRoot -Type A -ErrorAction Stop) } catch { $false }
$dnsSrvOk = try { [bool](Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -Type SRV -ErrorAction Stop) } catch { $false }

$gpoScriptsWithPwd = 0
$sysvolPolicies = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies"
if (Test-Path $sysvolPolicies) {
    try {
        $scriptFiles = Get-ChildItem -Path $sysvolPolicies -Recurse -Include *.ps1,*.bat,*.cmd,*.vbs -ErrorAction SilentlyContinue
        foreach ($sf in $scriptFiles) {
            if (Select-String -Path $sf.FullName -Pattern "(password|pwd|cpassword|net use\s+.*\s+/user:)" -Quiet -ErrorAction SilentlyContinue) {
                $gpoScriptsWithPwd++
            }
        }
    } catch {}
}

$gpoTotal = "N/A"
$gpoEmpty = "N/A"
$gpoOrphan = "N/A"
if (Get-Module -ListAvailable -Name GroupPolicy) {
    try {
        Import-Module GroupPolicy -ErrorAction Stop
        $allGpos = @(Get-GPO -All)
        $gpoTotal = $allGpos.Count
        $gpoEmpty = @($allGpos | Where-Object { $_.User.DSVersion -eq 0 -and $_.Computer.DSVersion -eq 0 }).Count
        $gpoOrphan = @($allGpos | Where-Object {
            ([xml](Get-GPOReport -Guid $_.Id -ReportType Xml)).GPO.LinksTo -eq $null
        }).Count
    } catch {}
}

$ntlmLevel = try {
    $val = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LmCompatibilityLevel" -ErrorAction Stop).LmCompatibilityLevel
    if ($val -ge 5) { "Nivel $val (Solo NTLMv2 - Seguro)" } else { "Nivel $val (Permite NTLMv1/LM - Mejorable)" }
} catch { "No definido explícitamente (por defecto OS)" }

$auditSummary = try {
    $auditOut = auditpol /get /category:"Account Logon","Logon/Logoff" 2>$null | Out-String
    if ($auditOut -match "Success and Failure") { "Activa (Éxito y Error)" } else { "Parcial o Sin configurar" }
} catch { "No consultable" }

$smb1Status = try {
    $smb = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
    if ($smb) { '<span class="badge crit">HABILITADO (RIESGO)</span>' } else { '<span class="badge ok">DESHABILITADO</span>' }
} catch { "No consultable" }

$sysvolStatus = try {
    $dfsr = Get-Service -Name DFSR -ErrorAction Stop
    if ($dfsr.Status -eq "Running") { '<span class="badge ok">DFSR ACTIVO</span>' } else { "<span class='badge warn'>DFSR $($dfsr.Status)</span>" }
} catch { "Servicio DFSR no detectado" }

$dcs = @(try { Get-ADDomainController -Filter * } catch { @() })
$gcCount = @($dcs | Where-Object { $_.IsGlobalCatalog }).Count
$dcSummary = if ($dcs.Count -ge 2) { "<span class='badge ok'>$($dcs.Count) DCs ($gcCount GC)</span>" } elseif ($dcs.Count -eq 1) { "<span class='badge warn'>1 DC (Sin redundancia)</span>" } else { "No consultable" }

$trusts = @(try { Get-ADTrust -Filter * | Select-Object -ExpandProperty Name } catch { @() })
$trustSummary = if ($trusts.Count -eq 0) { "Ninguna" } else { "$($trusts.Count) ($($trusts -join ', '))" }

$ntpStatus = try {
    $w32 = w32tm /query /status 2>$null | Out-String
    if ($w32 -match "Source:\s*(.+)") { $matches[1].Trim() } else { "No determinable" }
} catch { "No consultable" }

$recycleBin = try {
    $rb = Get-ADOptionalFeature -Filter 'name -like "Recycle Bin Feature"' -ErrorAction Stop
    if ($rb.EnabledScopes.Count -gt 0) { '<span class="badge ok">HABILITADA</span>' } else { '<span class="badge warn">DESHABILITADA</span>' }
} catch { "No consultable" }

$compCutoff = (Get-Date).AddDays(-60)
$inactiveComputers = @(try {
    Get-ADComputer -Filter { Enabled -eq $true } -Properties LastLogonDate | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt $compCutoff }
} catch { @() })

$dupSpns = @(try { setspn -X -F 2>&1 | Where-Object { $_ -match "Duplicate" } } catch { @() })

$riskyAcls = @(try {
    $rootDn = $domain.DistinguishedName
    (Get-Acl "AD:$rootDn").Access | Where-Object {
        $_.ActiveDirectoryRights -match "GenericAll|WriteDacl" -and
        $_.IdentityReference -notmatch "Domain Admins|Enterprise Admins|Administrators|SYSTEM"
    }
} catch { @() })

$lockedAccounts = @(try { Search-ADAccount -LockedOut } catch { @() })

$emptyGroups = @(try { Get-ADGroup -Filter * -Properties Members | Where-Object { $_.Members.Count -eq 0 } } catch { @() })
$staleDisabled = @(try {
    $sixMonths = (Get-Date).AddMonths(-6)
    Get-ADUser -Filter { Enabled -eq $false } -Properties WhenChanged | Where-Object { $_.WhenChanged -lt $sixMonths }
} catch { @() })

$advAuditMissing = try {
    $subOut = auditpol /get /subcategory:"Directory Service Changes","Security Group Management","Sensitive Privilege Use" 2>$null | Out-String
    if ($subOut -match "No Auditing|Sin auditoría") { '<span class="badge warn">FALTAN SUBCATEGORÍAS</span>' } else { '<span class="badge ok">ACTIVA</span>' }
} catch { "No consultable" }

$nestedPrivGroups = @(try {
    foreach ($pg in @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")) {
        Get-ADGroupMember -Identity $pg -ErrorAction SilentlyContinue | Where-Object { $_.objectClass -eq "group" } | ForEach-Object { "$pg -> $($_.Name)" }
    }
} catch { @() })

$rc4Accounts = @(try { Get-ADUser -Filter * -Properties KerberosEncryptionType | Where-Object { $_.KerberosEncryptionType -eq 4 } } catch { @() })
$rc4Computers = @(try { Get-ADComputer -Filter * -Properties KerberosEncryptionType | Where-Object { $_.KerberosEncryptionType -eq 4 } } catch { @() })

$adBackupStatus = try {
    $bkOut = repadmin /showbackup 2>$null | Out-String
    if ($bkOut -match "(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})") {
        "<span class='badge ok'>Último: $($matches[1])</span>"
    } else {
        '<span class="badge warn">SIN FECHA DETECTADA</span>'
    }
} catch { "No consultable" }

function Get-RiskBadge {
    param([int]$Count, [int]$WarnThreshold, [int]$CritThreshold)
    if ($Count -ge $CritThreshold) { return '<span class="badge crit">CRÍTICO</span>' }
    elseif ($Count -ge $WarnThreshold) { return '<span class="badge warn">MEDIO</span>' }
    else { return '<span class="badge ok">OK</span>' }
}

$inactiveBadge = Get-RiskBadge -Count $inactiveUsers.Count -WarnThreshold 1 -CritThreshold 10
$neverExpBadge = Get-RiskBadge -Count $pwdNeverExpires.Count -WarnThreshold 1 -CritThreshold 10
$notReqBadge   = Get-RiskBadge -Count $pwdNotRequired.Count -WarnThreshold 1 -CritThreshold 1
$adminsBadge   = Get-RiskBadge -Count $domainAdmins.Count -WarnThreshold 4 -CritThreshold 6

$timestamp = Get-Date -Format "yyyyMMdd_HHmm"
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path (Get-Location) "Reporte_Autodiagnostico_AD_$timestamp.html"
}

$inactiveRows = ($inactiveUsers | Select-Object -First 25 | ForEach-Object {
    "<tr><td>$($_.SamAccountName)</td><td>$($_.Name)</td><td>$($_.LastLogonDate)</td></tr>"
}) -join "`n"
if (-not $inactiveRows) { $inactiveRows = "<tr><td colspan='3'>Sin cuentas inactivas detectadas.</td></tr>" }

$adminRows = ($domainAdmins | ForEach-Object {
    "<tr><td>$($_.SamAccountName)</td><td>$($_.Name)</td><td>$($_.objectClass)</td></tr>"
}) -join "`n"

$html = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Autodiagnóstico Active Directory - $($domain.DNSRoot)</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #1f2937; background: #f9fafb; }
  .card { background: #fff; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }
  h1 { margin-top: 0; color: #111827; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; font-size: 14px; }
  th { background: #f3f4f6; }
  .badge { padding: 3px 8px; border-radius: 12px; font-size: 12px; font-weight: 700; color: #fff; }
  .ok { background: #16a34a; }
  .warn { background: #d97706; }
  .crit { background: #dc2626; }
  .footer { font-size: 12px; color: #6b7280; margin-top: 24px; }
</style>
</head>
<body>
  <div class="card">
    <h1>Autodiagnóstico Rápido de Active Directory</h1>
    <p><strong>Dominio:</strong> $($domain.DNSRoot) | <strong>Fecha:</strong> $(Get-Date -Format "yyyy-MM-dd HH:mm") | <strong>Cuentas activas evaluadas:</strong> $($enabledUsers.Count)</p>
  </div>

  <div class="card">
    <h2>Resumen de Hallazgos</h2>
    <table>
      <tr><th>Indicador</th><th>Cantidad</th><th>Estado</th></tr>
      <tr><td>Cuentas habilitadas inactivas (&gt; $InactiveDays días)</td><td>$($inactiveUsers.Count)</td><td>$inactiveBadge</td></tr>
      <tr><td>Cuentas con contraseña que nunca expira</td><td>$($pwdNeverExpires.Count)</td><td>$neverExpBadge</td></tr>
      <tr><td>Cuentas que no requieren contraseña</td><td>$($pwdNotRequired.Count)</td><td>$notReqBadge</td></tr>
      <tr><td>Miembros en Domain Admins</td><td>$($domainAdmins.Count)</td><td>$adminsBadge</td></tr>
      <tr><td>Longitud mínima de contraseña</td><td>$($pwdPolicy.MinPasswordLength) caracteres</td><td>$(if ($pwdPolicy.MinPasswordLength -lt 10) { '<span class="badge warn">MEJORABLE</span>' } else { '<span class="badge ok">OK</span>' })</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>Infraestructura, Topología y Salud del Dominio</h2>
    <table>
      <tr><th>Componente</th><th>Detalle / Resultado</th></tr>
      <tr><td>Nivel Funcional (Dominio / Bosque)</td><td>$($domain.DomainMode) / $($forest.ForestMode)</td></tr>
      <tr><td>Roles FSMO</td><td>PDC: $($domain.PDCEmulator) | RID: $($domain.RIDMaster) | Infra: $($domain.InfrastructureMaster) | Schema: $($forest.SchemaMaster) | Naming: $($forest.DomainNamingMaster)</td></tr>
      <tr><td>Sites / Subredes</td><td>$($sites.Count) sites ($($sites -join ', ')) | $($subnets.Count) subredes</td></tr>
      <tr><td>Servidores DHCP Autorizados</td><td>$(if ($dhcpServers.Count) { $dhcpServers -join ', ' } else { 'Ninguno / No consultable' })</td></tr>
      <tr><td>Entidades Certificadoras (AD CS)</td><td>$(if ($caList.Count) { $caList -join ', ' } else { 'Ninguna activa' })</td></tr>
      <tr><td>Replicación de Dominio</td><td>$(if ($replFailures.Count -eq 0) { '<span class="badge ok">SIN FALLOS</span>' } else { "<span class='badge crit'>$($replFailures.Count) FALLOS</span>" })</td></tr>
      <tr><td>Test DNS (Dominio / SRV LDAP)</td><td>$(if ($dnsDomainOk -and $dnsSrvOk) { '<span class="badge ok">OK</span>' } else { '<span class="badge warn">REVISAR</span>' })</td></tr>
      <tr><td>Políticas de Grupo (GPOs Totales / Vacías / Huérfanas)</td><td>$gpoTotal totales / $gpoEmpty vacías / $gpoOrphan sin vincular</td></tr>
      <tr><td>Scripts en GPO/SYSVOL con posibles contraseñas</td><td>$(if ($gpoScriptsWithPwd -eq 0) { '<span class="badge ok">0 DETECTADOS</span>' } else { "<span class='badge crit'>$gpoScriptsWithPwd SCRIPTS</span>" })</td></tr>
      <tr><td>Configuración NTLM (LmCompatibilityLevel)</td><td>$ntlmLevel</td></tr>
      <tr><td>Auditoría de Eventos (Logon / Account Logon)</td><td>$auditSummary</td></tr>
      <tr><td>Protocolo SMBv1</td><td>$smb1Status</td></tr>
      <tr><td>Replicación SYSVOL (DFSR)</td><td>$sysvolStatus</td></tr>
      <tr><td>Controladores de Dominio / Catálogo Global</td><td>$dcSummary</td></tr>
      <tr><td>Relaciones de Confianza (Trusts)</td><td>$trustSummary</td></tr>
      <tr><td>Fuente Horaria (NTP / w32tm)</td><td>$ntpStatus</td></tr>
      <tr><td>Papelera de Reciclaje de AD</td><td>$recycleBin</td></tr>
      <tr><td>Computadoras Inactivas (&gt; 60 días)</td><td>$($inactiveComputers.Count) equipos</td></tr>
      <tr><td>SPNs Duplicados</td><td>$(if ($dupSpns.Count -eq 0) { '<span class="badge ok">0 DUPLICADOS</span>' } else { "<span class='badge crit'>$($dupSpns.Count) DUPLICADOS</span>" })</td></tr>
      <tr><td>ACLs Riesgosas en Raíz del Dominio</td><td>$(if ($riskyAcls.Count -eq 0) { '<span class="badge ok">0 RIESGOS</span>' } else { "<span class='badge crit'>$($riskyAcls.Count) DETECTADAS</span>" })</td></tr>
      <tr><td>Cuentas Bloqueadas Actualmente</td><td>$($lockedAccounts.Count) cuentas</td></tr>
      <tr><td>Grupos Vacíos / Deshabilitados &gt; 6 meses</td><td>$($emptyGroups.Count) grupos / $($staleDisabled.Count) cuentas</td></tr>
      <tr><td>Auditoría Avanzada (DS Changes / Sec Group / Priv Use)</td><td>$advAuditMissing</td></tr>
      <tr><td>Grupos Anidados en Privilegiados</td><td>$(if ($nestedPrivGroups.Count -eq 0) { '<span class="badge ok">0 ANIDADOS</span>' } else { "<span class='badge warn'>$($nestedPrivGroups.Count) ($($nestedPrivGroups -join '; '))</span>" })</td></tr>
      <tr><td>Kerberos RC4 Legacy (Cuentas / Equipos)</td><td>$(if (($rc4Accounts.Count + $rc4Computers.Count) -eq 0) { '<span class="badge ok">0 EN RC4</span>' } else { "<span class='badge crit'>$($rc4Accounts.Count) cuentas / $($rc4Computers.Count) equipos</span>" })</td></tr>
      <tr><td>Último Backup de AD (repadmin /showbackup)</td><td>$adBackupStatus</td></tr>
    </table>
  </div>

  <div class="card">
    <h2>Bloque de Grupos con Privilegios Altos</h2>
    <table>
      <tr><th>Grupo Privilegiado</th><th>Cantidad</th><th>Miembros</th><th>Estado</th></tr>
      $privGroupRows
    </table>
  </div>

  <div class="card">
    <h2>Miembros de Domain Admins</h2>
    <table>
      <tr><th>Usuario</th><th>Nombre</th><th>Tipo</th></tr>
      $adminRows
    </table>
  </div>

  <div class="card">
    <h2>Muestra de Cuentas Inactivas (máx. 25)</h2>
    <table>
      <tr><th>Usuario</th><th>Nombre</th><th>Último Inicio de Sesión</th></tr>
      $inactiveRows
    </table>
  </div>

  <div class="footer">
    Generado por Ricardo Ospina Franco — Consultoría de Infraestructura TI, Servidores &amp; Automatización (Medellín).
  </div>
</body>
</html>
"@

$html | Out-File -FilePath $OutputPath -Encoding UTF8
Write-Host "Reporte generado exitosamente en: $OutputPath" -ForegroundColor Green
