param(
    [string]$ExtensionId,
    [switch]$DryRun,
    [string]$OutputManifest,
    [string]$StateDir = ""
)

$ErrorActionPreference = "Stop"

if (-not $DryRun -and -not $ExtensionId) {
    Write-Error "The -ExtensionId parameter is required unless -DryRun is specified."
    exit 1
}

if (-not $ExtensionId) {
    $ExtensionId = "abcdefghijklmnopqrstuvwxyzabcdef"
}

# Resolve python interpreter and native host path
$pythonExe = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $pythonExe) {
    $pythonExe = "python"
}

# Absolute path to native_host.py
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$rootDir = Split-Path -Parent $scriptDir
$nativeHostPy = Join-Path $rootDir "daemon\tier1_browser\native_host.py"

# Ensure state directory exists
$cuStateDir = if ($StateDir) { $StateDir } else { Join-Path $rootDir ".cu_state" }
if (-not (Test-Path $cuStateDir)) {
    New-Item -ItemType Directory -Path $cuStateDir -Force | Out-Null
}

$cmdLauncher = Join-Path $cuStateDir "cu_native_host.cmd"
$cmdContent = "@echo off`r`nset `"CU_STATE_DIR=$cuStateDir`"`r`n`"$pythonExe`" `"$nativeHostPy`" %*"
Set-Content -Path $cmdLauncher -Value $cmdContent -Encoding ASCII

# Determine output manifest path
if (-not $OutputManifest) {
    $OutputManifest = Join-Path $cuStateDir "com.cu.bridge.json"
}

$manifestDir = Split-Path -Parent $OutputManifest
if (-not (Test-Path $manifestDir)) {
    New-Item -ItemType Directory -Path $manifestDir | Out-Null
}

$jsonObj = [ordered]@{
    name = "com.cu.bridge"
    description = "Local-First Computer Use Native Messaging Bridge"
    path = $cmdLauncher
    type = "stdio"
    allowed_origins = @(
        "chrome-extension://$ExtensionId/"
    )
}

$jsonText = $jsonObj | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($OutputManifest, $jsonText, (New-Object System.Text.UTF8Encoding $false))
Write-Host "Generated native messaging manifest at: $OutputManifest"

if ($DryRun) {
    Write-Host "DryRun mode: Skipping registry write."
    exit 0
}

# Write to HKCU Native Messaging Hosts
$regPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.cu.bridge"
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}

Set-ItemProperty -Path $regPath -Name "(default)" -Value $OutputManifest
Write-Host "Successfully registered Chrome native messaging host in registry: $regPath"
