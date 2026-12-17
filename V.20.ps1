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

Write-Host "Buscando sesiones para '$User' en los ultimos $Days dias..." -ForegroundColor Cyan
Write-Host "Dominio detectado: $AutoDomain" -ForegroundColor DarkCyan

try {
    $StartTimeFmt = (Get-Date).AddDays(-$Days).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z")

    # Filtro XPath: corre dentro del motor de Windows Event Log.
    # Filtra por EventID, fecha y nombre exacto de usuario antes de enviar datos a PowerShell.
    $XPath = @"
*[System[
    (EventID=4624 or EventID=4634)
    and TimeCreated[@SystemTime>='$StartTimeFmt']
  ]
  and EventData[
    Data[@Name='TargetUserName'] = '$User'
  ]
]
"@

    # Los eventos 4624 (entrada) y 4634 (salida) guardan sus campos en distinto
    # orden, por eso se leen por NOMBRE desde el XML del evento y no por posicion.
    $Eventos = Get-WinEvent -LogName Security -FilterXPath $XPath -ErrorAction Stop |
        ForEach-Object {
            $Datos = @{}
            foreach ($d in ([xml]$_.ToXml()).Event.EventData.Data) { $Datos[$d.Name] = $d.'#text' }

            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated
                Accion      = if ($_.Id -eq 4624) { 'ENTRADA' } else { 'SALIDA' }
                Usuario     = $Datos['TargetUserName']
                Dominio     = $Datos['TargetDomainName']
                Tipo_Logon  = $Datos['LogonType']
                IP_Origen   = if ($_.Id -eq 4624) { $Datos['IpAddress'] } else { 'N/A' }
            }
        }

    if (-not $Eventos) {
        [System.Windows.MessageBox]::Show(
            "No se encontraron registros para '$User' en los ultimos $Days dias.`n`n" +
            "Verifique si el historial del Visor de Eventos llega hasta esa fecha.",
            "Sin resultados"
        )
    } else {
        $Total = @($Eventos).Count
        Write-Host "Se encontraron $Total evento(s). Abriendo grilla..." -ForegroundColor Green

        $Eventos | Out-GridView -Title "Sesiones de '$User' - Ultimos $Days dias ($Total registros)"

        $Exportar = [Microsoft.VisualBasic.Interaction]::MsgBox(
            "Se encontraron $Total registro(s).`n`nDesea exportar los resultados a CSV?",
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
