# ==========================================
# MENÚ DE HARDENING - PRÁCTICA 9
# ==========================================

# Importar las funciones de seguridad (Ruta dinámica)
. "$PSScriptRoot\funciones_ptc9.ps1"

do {
    Clear-Host
    Write-Host "=========================================" -ForegroundColor DarkRed
    Write-Host "   PANEL DE SEGURIDAD Y HARDENING (AD)   " -ForegroundColor White
    Write-Host "=========================================" -ForegroundColor DarkRed
    Write-Host "1. FASE 1: Delegación de Roles y RBAC (Test 1)"
    Write-Host "2. FASE 2: Directivas de Contraseña - FGPP (Test 2)"
    Write-Host "3. FASE 3: Generar Reporte de Auditoría (Test 5)"
    Write-Host "-----------------------------------------"
    Write-Host "4. Salir"
    Write-Host "=========================================" -ForegroundColor DarkRed
    
    $seleccion = Read-Host "Elige una opción (1-4)"

    switch ($seleccion) {
        '1' { Configurar-RolesRBAC; Write-Host "`nPresiona Enter para continuar..." ; Read-Host }
        '2' { Configurar-PoliticasFGPP; Write-Host "`nPresiona Enter para continuar..." ; Read-Host }
        '3' { Generar-ReporteAuditoria; Write-Host "`nPresiona Enter para continuar..." ; Read-Host }
        '4' { Write-Host "Cerrando panel de seguridad..." -ForegroundColor Green }
        default { Write-Host "Opción no válida." -ForegroundColor Red; Start-Sleep -Seconds 2 }
    }
} until ($seleccion -eq '4')