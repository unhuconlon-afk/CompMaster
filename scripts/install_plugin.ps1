param(
    [string]$TargetDir = "$env:USERPROFILE\.gemini\config\plugins\local-computer-use",
    [switch]$DryRun,
    [switch]$SkipBuild,
    [string]$ExtensionId = ""
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$rootDir = Split-Path -Parent $scriptDir
$pluginJsonPath = Join-Path $rootDir "plugin.json"
$hooksJsonPath = Join-Path $rootDir "hooks.json"
$logoPath = Join-Path $rootDir "assets\logo.svg"
$rulesPath = Join-Path $rootDir "rules\AGENTS.md"
$skillPath = Join-Path $rootDir "skills\computer-use\SKILL.md"
$engineExe = Join-Path $rootDir "engine\CuEngine\bin\Release\net9.0-windows\CuEngine.exe"

foreach ($req in @($pluginJsonPath, $hooksJsonPath, $logoPath, $rulesPath, $skillPath)) {
    if (-not (Test-Path $req)) {
        Write-Error "Missing required plugin artifact: $req"
        exit 1
    }
}

if (-not $SkipBuild -and -not (Test-Path $engineExe)) {
    if ($DryRun) {
        Write-Host "[DryRun] Would build CuEngine.csproj Release"
    } else {
        dotnet build (Join-Path $rootDir "engine\CuEngine\CuEngine.csproj") -c Release --nologo | Out-Null
    }
}

$pluginMeta = Get-Content -Raw -Encoding UTF8 $pluginJsonPath | ConvertFrom-Json

if ($DryRun) {
    $summary = [ordered]@{
        ok = $true
        dryRun = $true
        plugin = $pluginMeta.name
        version = $pluginMeta.version
        sourceDir = $rootDir
        targetDir = $TargetDir
        engineExists = (Test-Path $engineExe)
        chromeHostRegister = ($ExtensionId -ne "")
    }
    $summary | ConvertTo-Json -Depth 4
    exit 0
}

python (Join-Path $rootDir "scripts\package_plugin.py") --out-dir (Join-Path $rootDir "dist") | Out-Null
$bundleStage = Join-Path $rootDir ("dist\" + $pluginMeta.name + "-v" + $pluginMeta.version)

if (Test-Path $TargetDir) {
    try {
        Remove-Item -Recurse -Force $TargetDir -ErrorAction Stop
    } catch {
        # Live upgrade fallback when CuEngine/CuWatchdog binaries are currently running
    }
}
New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
Get-ChildItem -Path $bundleStage -Recurse -File | ForEach-Object {
    $item = $_
    $rel = $item.FullName.Substring($bundleStage.Length).TrimStart('\', '/')
    $dest = Join-Path $TargetDir $rel
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    try {
        Copy-Item -Path $item.FullName -Destination $dest -Force -ErrorAction Stop
    } catch {
        if ($item.Extension -notin @('.exe', '.dll')) { throw }
    }
}

if ($ExtensionId) {
    & (Join-Path $TargetDir "scripts\register_chrome_host.ps1") -ExtensionId $ExtensionId
}

[ordered]@{
    ok = $true
    dryRun = $false
    installedTo = $TargetDir
    plugin = $pluginMeta.name
    version = $pluginMeta.version
} | ConvertTo-Json -Depth 4
