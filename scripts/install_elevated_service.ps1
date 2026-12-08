param(
    [ValidateSet("strict", "unrestricted")]
    [string]$Profile = "unrestricted",
    [string]$InstallDir = "C:\Program Files\LocalComputerUse",
    [string]$StateDir = "",
    [string]$TaskName = "LocalComputerUse-Watchdog",
    [switch]$SkipBuild,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$rootDir = Split-Path -Parent $scriptDir
if (-not $StateDir) {
    $StateDir = Join-Path $rootDir ".cu_state"
}
$programDataDir = Join-Path $env:ProgramData "LocalComputerUse"
$profilePath = Join-Path $programDataDir "policy_profile.json"
$engineProj = Join-Path $rootDir "engine\CuEngine\CuEngine.csproj"
$watchdogProj = Join-Path $rootDir "engine\CuWatchdog\CuWatchdog.csproj"
$engineBinDir = Join-Path $rootDir "engine\CuEngine\bin\Release\net9.0-windows"
$watchdogBinDir = Join-Path $rootDir "engine\CuWatchdog\bin\Release\net9.0-windows"

$profileObj = [ordered]@{
    mode = $Profile
    allowL2WithoutApproval = ($Profile -eq "unrestricted")
    allowL3Targets = ($Profile -eq "unrestricted")
    allowUnrestrictedTier0 = ($Profile -eq "unrestricted")
    allowAllBrowserTabs = $false
    watchdog = [ordered]@{
        hotkeys = @("Win+Alt+K", "Ctrl+Alt+Pause")
        cornerPanicEnabled = $true
        cornerHoldMs = 350
        tripleEscEnabled = $true
        tripleEscWindowMs = 600
        heartbeatTimeoutMs = 5000
    }
}

if ($DryRun) {
    [ordered]@{
        ok = $true
        dryRun = $true
        profile = $Profile
        installDir = $InstallDir
        programDataProfile = $profilePath
        stateDir = $StateDir
        taskName = $TaskName
        uiAccessManifest = (Test-Path (Join-Path $rootDir "engine\CuEngine\CuEngine.uiaccess.manifest"))
        watchdogProjectExists = (Test-Path $watchdogProj)
        policyConfig = $profileObj
    } | ConvertTo-Json -Depth 5
    exit 0
}

# Require Administrator privileges for Program Files, LocalMachine Cert Store, ProgramData ACL, and Highest Task
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "install_elevated_service.ps1 must be run as Administrator."
    exit 1
}

if (-not $SkipBuild) {
    Write-Host "[1/6] Building CuEngine (Release + uiAccess=true manifest) and CuWatchdog (Release)..."
    $uiAccessOut = Join-Path $env:TEMP "cu_uiaccess_build"
    if (Test-Path $uiAccessOut) { Remove-Item -Recurse -Force $uiAccessOut }
    dotnet build $engineProj -c Release -p:EnableUiAccessManifest=true --no-incremental -o $uiAccessOut --nologo
    if ($LASTEXITCODE -ne 0) { throw "CuEngine build failed." }
    $engineBinDir = $uiAccessOut
    dotnet build $watchdogProj -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw "CuWatchdog build failed." }
}

Write-Host "[2/6] Copying binaries to secure location: $InstallDir"
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path (Join-Path $engineBinDir "*") -Destination $InstallDir -Recurse -Force
Copy-Item -Path (Join-Path $watchdogBinDir "*") -Destination $InstallDir -Recurse -Force

$installedEngine = Join-Path $InstallDir "CuEngine.exe"
$installedWatchdog = Join-Path $InstallDir "CuWatchdog.exe"

Write-Host "[3/6] Creating/Reusing local Authenticode Code Signing certificate..."
$certSubject = "CN=LocalComputerUse-LocalRoot"
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq $certSubject -and $_.HasPrivateKey } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $certSubject -CertStoreLocation "Cert:\LocalMachine\My" -NotAfter (Get-Date).AddYears(5)
}
$tmpCer = Join-Path $env:TEMP "LocalComputerUse_LocalRoot.cer"
Export-Certificate -Cert $cert -FilePath $tmpCer -Force | Out-Null
Import-Certificate -FilePath $tmpCer -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
Import-Certificate -FilePath $tmpCer -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
Remove-Item -Path $tmpCer -Force -ErrorAction SilentlyContinue

Write-Host "[4/6] Signing CuEngine.exe and CuWatchdog.exe..."
$sig1 = Set-AuthenticodeSignature -FilePath $installedEngine -Certificate $cert
$sig2 = Set-AuthenticodeSignature -FilePath $installedWatchdog -Certificate $cert
if ($sig1.Status -ne "Valid" -or $sig2.Status -ne "Valid") {
    throw "Authenticode signing failed: CuEngine=$($sig1.Status), CuWatchdog=$($sig2.Status)"
}

Write-Host "[5/6] Writing Admin-protected policy profile to $profilePath"
New-Item -ItemType Directory -Path $programDataDir -Force | Out-Null
$profileObj | ConvertTo-Json -Depth 5 | Set-Content -Path $profilePath -Encoding UTF8

# Lock policy_profile.json: SYSTEM & Administrators FullControl, Users ReadOnly
$acl = Get-Acl $profilePath
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("SYSTEM", "FullControl", "Allow")))
$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("Administrators", "FullControl", "Allow")))
$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("Users", "Read", "Allow")))
Set-Acl -Path $profilePath -AclObject $acl

Write-Host "[6/6] Registering Elevated Scheduled Task '$TaskName' (RunLevel=Highest)..."
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$taskArgs = "--engine `"$installedEngine`" --state-dir `"$StateDir`""
$action = New-ScheduledTaskAction -Execute $installedWatchdog -Argument $taskArgs -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

[ordered]@{
    ok = $true
    dryRun = $false
    profile = $Profile
    installDir = $InstallDir
    programDataProfile = $profilePath
    taskName = $TaskName
    engineSigned = $sig1.Status.ToString()
    watchdogSigned = $sig2.Status.ToString()
} | ConvertTo-Json -Depth 4
