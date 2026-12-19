# Autodiagnóstico Rápido de Active Directory (PowerShell — Solo Lectura)

Herramienta en PowerShell **100% solo lectura** y código abierto en texto plano diseñada para evaluar la salud, seguridad, arquitectura y privilegios de un dominio de **Active Directory** en menos de 1 minuto.

No instala software, no modifica usuarios, no cambia contraseñas ni altera políticas de grupo.

---

## ¿Qué evalúa? (4 bloques en un solo informe HTML)

1. **Seguridad e Identidad:** Cuentas habilitadas inactivas (> 90 días), contraseñas que nunca expiran, cuentas sin contraseña requerida, protocolo **SMBv1**, nivel **NTLM (`LmCompatibilityLevel`)**, **Kerberos RC4 Legacy**, ACLs riesgosas en la raíz del dominio y auditoría avanzada (`auditpol`).
2. **Arquitectura y Salud del Dominio:** Nivel funcional de dominio y bosque, roles FSMO, redundancia de Controladores de Dominio y Catálogo Global, Sites y Subredes, servidores DHCP autorizados, entidades certificadoras (AD CS), replicación de dominio, **SYSVOL (DFSR)**, test DNS, fuente horaria NTP, Papelera de Reciclaje de AD, relaciones de confianza (*Trusts*), computadoras inactivas (> 60 días), SPNs duplicados y cuentas bloqueadas.
3. **Políticas de Grupo (GPOs) y Limpieza:** Conteo de GPOs totales, vacías y huérfanas (sin vincular), revisión de scripts en **SYSVOL** buscando patrones de contraseñas en texto plano, grupos vacíos y cuentas deshabilitadas hace más de 6 meses.
4. **Grupos Privilegiados:** Auditoría de `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account Operators`, `Server Operators`, `Backup Operators`, `DHCP Administrators` y detección de **grupos anidados** dentro de grupos privilegiados.

---

## Transparencia y Verificación (VirusTotal)
Este script es texto plano legible para que cualquier administrador de sistemas pueda revisarlo antes de ejecutarlo.
- **Análisis en VirusTotal:** *(pega aquí tu enlace de VirusTotal una vez subido el archivo)*
- **Ejemplo visual del reporte generado:** [`ejemplo_reporte_ad.html`](ejemplo_reporte_ad.html)

---

## Requisitos y Uso

Ejecutar en un Controlador de Dominio o equipo con el módulo RSAT `ActiveDirectory` (y opcionalmente `GroupPolicy`):

```powershell
.\ad_autodiagnostico.ps1
```

Parámetros opcionales:
```powershell
.\ad_autodiagnostico.ps1 -InactiveDays 90 -OutputPath "C:\Temp\Reporte_AD.html"
```

---

## Autor & Consultoría
**Ricardo Ospina Franco** — *Infraestructura & Sistemas*  
Ingeniero de Sistemas | Administración de Servidores, Seguridad y Automatización  
Contacto: `rof.ospina+SistemasTI@gmail.com` | Facebook: [Infraestructura & Sistemas](https://www.facebook.com/CyberSupportcol)
