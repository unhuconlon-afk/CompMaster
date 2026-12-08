param(
    [string]$TargetDir = "$env:LOCALAPPDATA\LocalComputerUse\runtime",
    [string]$Clients = "auto",
    [switch]$UnifiedState,
    [switch]$DryRun,
    [switch]$SkipBuild,
    [string]$ExtensionId = ""
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$rootDir = Split-Path -Parent $scriptDir
$engineExe = Join-Path $rootDir "engine\CuEngine\bin\Release\net9.0-windows\CuEngine.exe"
$watchdogExe = Join-Path $rootDir "engine\CuWatchdog\bin\Release\net9.0-windows\CuWatchdog.exe"

if (-not $SkipBuild -and ((-not (Test-Path $engineExe)) -or (-not (Test-Path $watchdogExe)))) {
    if ($DryRun) {
        Write-Host "[DryRun] Would build CuEngine & CuWatchdog Release binaries"
    } else {
        dotnet build (Join-Path $rootDir "engine\CuEngine\CuEngine.csproj") -c Release --nologo | Out-Null
        dotnet build (Join-Path $rootDir "engine\CuWatchdog\CuWatchdog.csproj") -c Release --nologo | Out-Null
    }
}

if ($DryRun) {
    $env:PYTHONPATH = $rootDir
    python -m cu_mcp install --clients $Clients --dry-run
    exit $LASTEXITCODE
}

$distDir = Join-Path $rootDir "dist"
$pkgJson = python (Join-Path $rootDir "scripts\package_plugin.py") --out-dir $distDir --target mcp | ConvertFrom-Json
if (-not $pkgJson.ok) {
    Write-Error "Packaging standalone MCP bundle failed."
    exit 1
}
$stageDir = $pkgJson.stageDir

New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
Get-ChildItem -Path $stageDir -Recurse -File | ForEach-Object {
    $item = $_
    $rel = $item.FullName.Substring($stageDir.Length).TrimStart('\', '/')
    $dest = Join-Path $TargetDir $rel
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    try {
        Copy-Item -Path $item.FullName -Destination $dest -Force -ErrorAction Stop
    } catch {
        if ($item.Extension -notin @('.exe', '.dll')) { throw }
    }
}

$env:PYTHONPATH = $TargetDir
$instArgs = @("-m", "cu_mcp", "install", "--clients", $Clients)
if ($UnifiedState) { $instArgs += "--unified-state" }
$instOut = & python @instArgs | ConvertFrom-Json

if ($ExtensionId) {
    $stateDir = Join-Path $env:LOCALAPPDATA "LocalComputerUse\state"
    & (Join-Path $TargetDir "scripts\register_chrome_host.ps1") -ExtensionId $ExtensionId -StateDir $stateDir
}

[ordered]@{
    ok = $true
    installedTo = $TargetDir
    clients = $instOut.clients
} | ConvertTo-Json -Depth 5
