# ==========================================
# FUNCIONES DE SEGURIDAD - PRÁCTICA 9
# ==========================================

Import-Module ActiveDirectory

# --- VARIABLES GLOBALES DINÁMICAS (INFALIBLES) ---
# El script detecta tu dominio real y tu NetBIOS automáticamente
$global:Dominio = (Get-ADDomain).DistinguishedName
$global:NetBIOS = (Get-ADDomain).NetBIOSName
$global:PasswordDefault = ConvertTo-SecureString "Practica_Fim2026!" -AsPlainText -Force

# ==========================================
# FASE 1: ROLES Y RBAC
# ==========================================
Function Configurar-RolesRBAC {
    Clear-Host
    Write-Host "--- 1. CREANDO ROLES Y APLICANDO RBAC ---" -ForegroundColor Cyan
    
    $OUCuates = "OU=Cuates,$global:Dominio"
    $OUNoCuates = "OU=No Cuates,$global:Dominio"

    Write-Host "-> Verificando y creando usuarios de administración delegada..." -ForegroundColor Yellow
    $UsuariosAdmin = @("admin_identidad", "admin_storage", "admin_politicas", "admin_auditoria")
    
    foreach ($User in $UsuariosAdmin) {
        if (!(Get-ADUser -Filter {SamAccountName -eq $User} -ErrorAction SilentlyContinue)) {
            New-ADUser -Name $User -SamAccountName $User -AccountPassword $global:PasswordDefault -Enabled $true -PasswordNeverExpires $true
            Write-Host "   [+] Usuario $User creado." -ForegroundColor Green
        }
    }

    # VACUNA: Desbloquear cuentas y darles permiso de abrir ventanas
    Write-Host "`n-> Curando cuentas y otorgando permisos de interfaz gráfica..." -ForegroundColor Yellow
    foreach ($User in $UsuariosAdmin) {
        Unlock-ADAccount -Identity $User -ErrorAction SilentlyContinue
        Set-ADAccountPassword -Identity $User -NewPassword $global:PasswordDefault -Reset:$true
    }
    Add-ADGroupMember -Identity "Print Operators" -Members "admin_identidad", "admin_storage" -ErrorAction SilentlyContinue

    # Asignar Permisos Granulares (ACLs)
    Write-Host "`n-> Inyectando Listas de Control de Acceso (ACLs)..." -ForegroundColor Yellow
    
    # Rol 1: admin_identidad (Permiso para Resetear Contraseña)
    dsacls $OUCuates /I:T /G "$($global:NetBIOS)\admin_identidad:CA;Reset Password" | Out-Null
    dsacls $OUNoCuates /I:T /G "$($global:NetBIOS)\admin_identidad:CA;Reset Password" | Out-Null
    
    # Rol 2: admin_storage (Denegación para Resetear Contraseña)
    dsacls $OUCuates /I:T /D "$($global:NetBIOS)\admin_storage:CA;Reset Password" | Out-Null
    dsacls $OUNoCuates /I:T /D "$($global:NetBIOS)\admin_storage:CA;Reset Password" | Out-Null

    # Rol 3 y 4 (GPOs y Auditoría)
    Add-ADGroupMember -Identity "Group Policy Creator Owners" -Members "admin_politicas" -ErrorAction SilentlyContinue
    Add-ADGroupMember -Identity "Event Log Readers" -Members "admin_auditoria" -ErrorAction SilentlyContinue

    Write-Host "`n[+] ¡Fase 1 completada! RBAC configurado exitosamente." -ForegroundColor Green
}

# ==========================================
# FASE 2: DIRECTIVAS FGPP Y AUDITORÍA
# ==========================================
Function Configurar-PoliticasFGPP {
    Clear-Host
    Write-Host "--- 2. CONFIGURANDO FGPP Y HARDENING DE AUDITORÍA ---" -ForegroundColor Cyan

    Write-Host "-> Creando directiva de contraseñas de 12 caracteres para Admins..." -ForegroundColor Yellow
    try {
        New-ADFineGrainedPasswordPolicy -Name "FGPP_Admins_12Chars" -Precedence 10 `
            -ComplexityEnabled $true -MinPasswordLength 12 `
            -MaxPasswordAge "90.00:00:00" -MinPasswordAge "1.00:00:00" `
            -PasswordHistoryCount 5 -LockoutDuration "00:30:00" `
            -LockoutObservationWindow "00:15:00" -LockoutThreshold 3 -ErrorAction Stop
        Write-Host "   [+] Directiva FGPP creada." -ForegroundColor Green
    } catch {
        Write-Host "   [*] La directiva FGPP ya existe. Omitiendo creación." -ForegroundColor DarkYellow
    }

    Write-Host "-> Vinculando FGPP a los roles administrativos..." -ForegroundColor Yellow
    Add-ADFineGrainedPasswordPolicySubject -Identity "FGPP_Admins_12Chars" -Subjects "admin_identidad","admin_storage","admin_politicas","admin_auditoria" -ErrorAction SilentlyContinue

    Write-Host "`n-> Activando rastreo de inicios de sesión (Logon Audit)..." -ForegroundColor Yellow
    auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
    
    Write-Host "`n[+] ¡Fase 2 completada! Contraseñas seguras y auditoría activa." -ForegroundColor Green
}

# ==========================================
# FASE 3: SCRIPT DE EXTRACCIÓN DE EVENTOS
# ==========================================
Function Generar-ReporteAuditoria {
    Clear-Host
    Write-Host "--- 3. EXTRACCIÓN AUTOMÁTICA DE AUDITORÍA ---" -ForegroundColor Cyan
    
    $RutaReporte = "$env:USERPROFILE\Desktop\Reporte_Accesos_Denegados.txt"
    Write-Host "-> Buscando los últimos 10 intentos fallidos (ID 4625)..." -ForegroundColor Yellow

    $Eventos = Get-EventLog -LogName Security -InstanceId 4625 -Newest 10 -ErrorAction SilentlyContinue
    
    if ($Eventos) {
        $Eventos | Select-Object TimeGenerated, 
                      @{Name="Usuario";Expression={$_.ReplacementStrings[5]}}, 
                      @{Name="Motivo";Expression={$_.Message.Split("`n")[0]}} | 
        Out-File $RutaReporte -Encoding UTF8

        Write-Host "`n[+] Reporte generado exitosamente en el Escritorio:" -ForegroundColor Green
        Write-Host "    Ruta: $RutaReporte" -ForegroundColor White
    } else {
        Write-Host "`n[*] No se encontraron eventos de Acceso Denegado (4625) aún." -ForegroundColor DarkYellow
        Write-Host "    Intenta fallar un inicio de sesión primero para generar logs." -ForegroundColor White
    }
}