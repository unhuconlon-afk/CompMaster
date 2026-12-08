param(
    [string]$InstallDir = "C:\Program Files\LocalComputerUse",
    [string]$TaskName = "LocalComputerUse-Watchdog",
    [switch]$RemoveCertificate,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$programDataDir = Join-Path $env:ProgramData "LocalComputerUse"

if ($DryRun) {
    [ordered]@{
        ok = $true
        dryRun = $true
        installDir = $InstallDir
        programDataDir = $programDataDir
        taskName = $TaskName
        removeCertificate = [bool]$RemoveCertificate
    } | ConvertTo-Json -Depth 4
    exit 0
}

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "uninstall_elevated_service.ps1 must be run as Administrator."
    exit 1
}

try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
Get-Process -Name "CuWatchdog", "CuEngine" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}
if (Test-Path $programDataDir) {
    Remove-Item -Path $programDataDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($RemoveCertificate) {
    $certSubject = "CN=LocalComputerUse-LocalRoot"
    foreach ($store in @("Cert:\LocalMachine\My", "Cert:\LocalMachine\Root", "Cert:\LocalMachine\TrustedPublisher")) {
        Get-ChildItem $store | Where-Object { $_.Subject -eq $certSubject } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

[ordered]@{
    ok = $true
    dryRun = $false
    uninstalled = $true
    taskName = $TaskName
} | ConvertTo-Json -Depth 4
