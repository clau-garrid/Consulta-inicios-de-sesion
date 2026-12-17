# ============================================================
#  Buscador de Sesiones - Visor de Eventos Windows
#  Version final: XPath + nombre exacto, maxima velocidad
# ============================================================

# ------------------------------------------------------------
#  Elevacion automatica
#  Aunque la cuenta sea de administrador, Windows (UAC) ejecuta
#  los programas sin privilegios elevados, y sin ellos no se puede
#  leer el log de Seguridad. Si no estamos elevados, el script se
#  vuelve a abrir pidiendo "Ejecutar como administrador".
# ------------------------------------------------------------
$Identidad = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$EsAdmin   = $Identidad.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $EsAdmin -and -not $PSCommandPath) {
    # Ejecutado desde un link (iex ... DownloadString): no hay archivo que reabrir elevado.
    Write-Host "Este script necesita permisos de administrador para leer el log de Seguridad." -ForegroundColor Red
    Write-Host "Abra PowerShell con 'Ejecutar como administrador' y vuelva a pegar el comando." -ForegroundColor Yellow
    return
}

if (-not $EsAdmin) {
    try {
        Start-Process -FilePath 'powershell.exe' `
            -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"") `
            -WorkingDirectory $PSScriptRoot `
            -Verb RunAs -ErrorAction Stop
    } catch {
        Write-Host "Se cancelo la solicitud de permisos de administrador." -ForegroundColor Red
        Write-Host "El script necesita permisos elevados para leer el log de Seguridad." -ForegroundColor Red
        Read-Host "Presione Enter para salir"
    }
    exit
}

Add-Type -AssemblyName Microsoft.VisualBasic
Add-Type -AssemblyName PresentationFramework

$AutoDomain = $env:USERDOMAIN

$User = [Microsoft.VisualBasic.Interaction]::InputBox(
    "Nombre de usuario (dominio detectado: $AutoDomain):",
    "Buscador de Sesiones",
    "Administrador"
)
if ([string]::IsNullOrWhiteSpace($User)) { return }

$DaysInput = [Microsoft.VisualBasic.Interaction]::InputBox(
    "Dias hacia atras (1-365):",
    "Rango de busqueda",
    "20"
)

$temp = 0
$Days = if ([int]::TryParse($DaysInput, [ref]$temp)) {
    [Math]::Max(1, [Math]::Min($temp, 365))
} else { 7 }

$IncluirTodo = [Microsoft.VisualBasic.Interaction]::MsgBox(
    "Desea incluir tambien los inicios de red, de servicios y de sistema?`n`n" +
    "Normalmente NO: solo agregan ruido (accesos a carpetas compartidas, tareas, etc.).",
    ([Microsoft.VisualBasic.MsgBoxStyle]::YesNo -bor [Microsoft.VisualBasic.MsgBoxStyle]::DefaultButton2),
    "Filtro de sesiones"
) -eq [Microsoft.VisualBasic.MsgBoxResult]::Yes

# Nombres de los tipos de logon de Windows
$TiposLogon = @{
    '0'  = 'Sistema'
    '2'  = 'Interactivo (local)'
    '3'  = 'Red'
    '4'  = 'Tarea programada'
    '5'  = 'Servicio'
    '7'  = 'Desbloqueo'
    '8'  = 'Red (texto plano)'
    '9'  = 'Credenciales nuevas (RunAs)'
    '10' = 'Escritorio remoto'
    '11' = 'Interactivo (cache)'
    '12' = 'Escritorio remoto (cache)'
    '13' = 'Desbloqueo (cache)'
}
# Tipos que corresponden a una persona sentada frente al equipo o por escritorio remoto
$TiposPersona = @('2', '7', '9', '10', '11', '12', '13')

Write-Host "Buscando sesiones para '$User' en los ultimos $Days dias..." -ForegroundColor Cyan
Write-Host "Dominio detectado: $AutoDomain" -ForegroundColor DarkCyan

try {
    $StartTimeFmt = (Get-Date).AddDays(-$Days).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z")

    # XPath no permite escapar comillas: si el nombre trae apostrofo se usan comillas dobles
    # (un nombre de usuario de Windows no puede contener comillas dobles).
    $UserXPath = if ($User.Contains("'")) { '"' + $User + '"' } else { "'" + $User + "'" }

    # Filtro XPath: corre dentro del motor de Windows Event Log.
    # 4624 = inicio de sesion, 4634 = cierre de sesion, 4647 = cierre iniciado por el usuario.
    $XPath = @"
*[System[
    (EventID=4624 or EventID=4634 or EventID=4647)
    and TimeCreated[@SystemTime>='$StartTimeFmt']
  ]
  and EventData[
    Data[@Name='TargetUserName'] = $UserXPath
  ]
]
"@

    # Los campos se leen por NOMBRE desde el XML del evento (4624, 4634 y 4647
    # los guardan en distinto orden).
    $Registros = Get-WinEvent -LogName Security -FilterXPath $XPath -ErrorAction Stop |
        ForEach-Object {
            $Datos = @{}
            foreach ($d in ([xml]$_.ToXml()).Event.EventData.Data) { $Datos[$d.Name] = $d.'#text' }
            [PSCustomObject]@{
                Id       = $_.Id
                Fecha    = $_.TimeCreated
                LogonId  = $Datos['TargetLogonId']
                Enlazado = $Datos['TargetLinkedLogonId']
                Datos    = $Datos
            }
        } | Sort-Object Fecha

    # Primer cierre (4634 o 4647) de cada sesion, segun su identificador (LogonId)
    $Cierres = @{}
    foreach ($r in $Registros | Where-Object { $_.Id -ne 4624 }) {
        if (-not $Cierres.ContainsKey($r.LogonId)) { $Cierres[$r.LogonId] = $r.Fecha }
    }

    # Un administrador recibe dos inicios enlazados por cada sesion (token normal y elevado):
    # se muestra solo uno.
    $Vistos = @{}
    $Eventos = foreach ($r in $Registros | Where-Object { $_.Id -eq 4624 }) {
        $Tipo = $r.Datos['LogonType']
        if (-not $IncluirTodo -and $TiposPersona -notcontains $Tipo) { continue }
        if ($r.Enlazado -and $r.Enlazado -ne '0x0' -and $Vistos.ContainsKey($r.Enlazado)) { continue }
        $Vistos[$r.LogonId] = $true

        $Fin = if ($Cierres.ContainsKey($r.LogonId)) { $Cierres[$r.LogonId] }
               elseif ($r.Enlazado -and $Cierres.ContainsKey($r.Enlazado)) { $Cierres[$r.Enlazado] }
               else { $null }

        $Duracion = if ($Fin) {
            $ts = $Fin - $r.Fecha
            '{0:00}:{1:mm\:ss}' -f [Math]::Floor($ts.TotalHours), $ts
        } else { 'Sin cierre registrado' }

        $NombreTipo = if ($TiposLogon.ContainsKey($Tipo)) { $TiposLogon[$Tipo] } else { "Tipo $Tipo" }
        $Ip = $r.Datos['IpAddress']
        if (-not $Ip -or $Ip -eq '-') { $Ip = 'Local' }

        [PSCustomObject]@{
            Inicio     = $r.Fecha
            Fin        = $Fin
            Duracion   = $Duracion
            Usuario    = $r.Datos['TargetUserName']
            Dominio    = $r.Datos['TargetDomainName']
            Tipo_Logon = $NombreTipo
            IP_Origen  = $Ip
            Equipo     = $r.Datos['WorkstationName']
        }
    }
    $Eventos = @($Eventos | Sort-Object Inicio -Descending)

    if (-not $Eventos) {
        [System.Windows.MessageBox]::Show(
            "No se encontraron registros para '$User' en los ultimos $Days dias.`n`n" +
            "Verifique si el historial del Visor de Eventos llega hasta esa fecha" +
            $(if (-not $IncluirTodo) { ", o vuelva a buscar incluyendo los inicios de red y servicios." } else { "." }),
            "Sin resultados"
        )
    } else {
        $Total = $Eventos.Count
        Write-Host "Se encontraron $Total sesion(es). Abriendo grilla..." -ForegroundColor Green

        $Eventos | Out-GridView -Title "Sesiones de '$User' - Ultimos $Days dias ($Total sesiones)"

        $Exportar = [Microsoft.VisualBasic.Interaction]::MsgBox(
            "Se encontraron $Total sesion(es).`n`nDesea exportar los resultados a CSV?",
            [Microsoft.VisualBasic.MsgBoxStyle]::YesNo,
            "Exportar resultados"
        )
        if ($Exportar -eq [Microsoft.VisualBasic.MsgBoxResult]::Yes) {
            # Junto al script si es un archivo; en Documentos si se ejecuto desde un link
            $Carpeta = if ($PSScriptRoot) { $PSScriptRoot } else { [Environment]::GetFolderPath('MyDocuments') }
            $Archivo = Join-Path $Carpeta "sesiones_${User}_$(Get-Date -Format 'yyyyMMdd_HHmm').csv"
            $Eventos | Export-Csv -Path $Archivo -NoTypeInformation -Encoding UTF8
            Write-Host "Exportado en: $Archivo" -ForegroundColor Green
            [System.Windows.MessageBox]::Show("Archivo guardado en:`n$Archivo", "Exportacion exitosa")
        }
    }

} catch [System.Exception] {
    if ($_.Exception.Message -match 'No events were found') {
        [System.Windows.MessageBox]::Show(
            "No se encontraron registros para '$User' en los ultimos $Days dias.",
            "Sin resultados"
        )
    } else {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        [System.Windows.MessageBox]::Show(
            "Error al acceder al log de Seguridad.`n`nDetalle: $($_.Exception.Message)`n`n" +
            "Asegurese de ejecutar el script como Administrador.",
            "Error"
        )
    }
}
