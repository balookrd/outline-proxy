#Requires -Version 5.1
# Removes the OutlineProxyTun Windows service and its privileged payload from
# %ProgramFiles%\OutlineProxy. Self-elevates through UAC when needed.
# Keep this file ASCII-only: Windows PowerShell 5.1 reads BOM-less scripts as ANSI.

$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    Write-Host 'Administrator rights are required to uninstall OutlineProxyTun...'
    $scriptPath = $MyInvocation.MyCommand.Path
    $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$scriptPath`"")
    $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $args -Wait -PassThru
    exit $proc.ExitCode
}

$installDir = Join-Path $env:ProgramFiles 'OutlineProxy'
$serviceExe = Join-Path $installDir 'outline-proxy-service.exe'

Write-Host 'Stopping and removing OutlineProxyTun service...'
if (Test-Path $serviceExe) {
    # The helper is a GUI-subsystem executable, so invoke it through
    # Start-Process -Wait -PassThru to reliably obtain its exit code.
    $proc = Start-Process -FilePath $serviceExe -ArgumentList '--uninstall-service' -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        Write-Error "Failed to uninstall service (exit code $($proc.ExitCode))."
        exit $proc.ExitCode
    }
} else {
    # Fallback when the Program Files copy is already missing.
    $service = Get-Service -Name OutlineProxyTun -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name OutlineProxyTun -Force
        }
        sc.exe delete OutlineProxyTun | Out-Null
    }
}

if (Test-Path $installDir) {
    Start-Sleep -Milliseconds 500
    Remove-Item -Recurse -Force $installDir
    Write-Host "Removed directory: $installDir"
}

Write-Host 'OutlineProxyTun service removed.'
