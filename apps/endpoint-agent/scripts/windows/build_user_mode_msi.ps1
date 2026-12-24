<#
.SYNOPSIS
  Build HawkAIEndpointAgent-x64.msi: the user-mode Windows endpoint agent (no kernel driver).

.DESCRIPTION
  1. Compiles the service launcher (native/windows/service) and the TPM/CNG identity helper (native/windows/identity)
     with MSVC, and freezes the Python agent into hawk-endpoint-agent-runtime.exe with PyInstaller (run it from the
     environment made by: uv sync --frozen --extra windows-build).
  2. Signs the three executables and then the MSI, only when signing is configured:
       - PFX:             WINDOWS_SIGNING_PFX_BASE64 and WINDOWS_SIGNING_PFX_PASSWORD
       - Trusted Signing: WINDOWS_SIGNING_DLIB (Azure.CodeSigning.Dlib.dll) and WINDOWS_SIGNING_METADATA (metadata.json),
                          with the Azure sign-in already done (azure/login with OIDC).
     Without either, the build is unsigned and says so: the package manifest and release.json carry "signed": false,
     the console shows it, and Windows SmartScreen warns on a manual install.
  3. Writes hawk-agent-package.json (the digests the agent pins), builds the MSI with WiX Toolset (pinned), and writes
     release.json next to it (version, size, SHA-256, signed) for the server's download centre.

  The kernel floor (minifilter + WFP) is NOT built here: it needs a Microsoft-allocated altitude and Hardware Dev
  Center signing (build_managed_agent.ps1).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [ValidateSet("x64")][string]$Platform = "x64",
    [string]$Python = "python",
    [string]$WixVersion = "5.0.2",
    [string]$TimestampUrl = "http://timestamp.acs.microsoft.com"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptRoot = $PSScriptRoot
$AgentRoot = (Resolve-Path (Join-Path $ScriptRoot "..\..")).Path
$RepoRoot = (Resolve-Path (Join-Path $AgentRoot "..\..")).Path
$NativeRoot = Join-Path $AgentRoot "native\windows"
$Wxs = Join-Path $AgentRoot "packaging\windows\msi\HawkAIEndpointAgent.wxs"
$MsiName = "HawkAIEndpointAgent-$Platform.msi"

$Version = (Get-Content (Join-Path $RepoRoot "VERSION") -Raw).Trim()
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "VERSION must be MAJOR.MINOR.PATCH" }

if (Test-Path $OutputDirectory) { throw "Refusing to overwrite existing output directory: $OutputDirectory" }
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path $OutputDirectory).Path
$staging = Join-Path $OutputDirectory "staging"
New-Item -ItemType Directory -Path $staging | Out-Null

# ---- MSVC ----------------------------------------------------------------------------------------------------------
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { throw "Visual Studio Build Tools (C++ x64) are required." }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw "Visual Studio Build Tools (C++ x64) are required." }
    Import-Module (Join-Path $vs "Common7\Tools\Microsoft.VisualStudio.DevShell.dll")
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments "-arch=amd64 -host_arch=amd64" | Out-Null
}

Push-Location $staging
try {
    & cl.exe /nologo /O2 /W4 /WX /MT /std:c++17 /guard:cf /DUNICODE /D_UNICODE /EHsc (Join-Path $NativeRoot "service\HawkEndpointService.cpp") /Fe:HawkEndpointService.exe /link /guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA advapi32.lib shell32.lib
    if ($LASTEXITCODE -ne 0) { throw "Windows service launcher build failed." }
    & cl.exe /nologo /O2 /W4 /WX /MT /std:c++17 /guard:cf /DUNICODE /D_UNICODE /EHsc (Join-Path $NativeRoot "identity\HawkDeviceIdentity.cpp") /Fe:hawk-device-identity.exe /link /guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA bcrypt.lib ncrypt.lib crypt32.lib
    if ($LASTEXITCODE -ne 0) { throw "TPM/CNG identity helper build failed." }
    Remove-Item *.obj -ErrorAction SilentlyContinue
} finally { Pop-Location }

# ---- Frozen Python agent -------------------------------------------------------------------------------------------
$pyInstallerVersion = (& $Python -c "import PyInstaller; print(PyInstaller.__version__)").Trim()
if ($LASTEXITCODE -ne 0 -or $pyInstallerVersion -ne "6.21.0") {
    throw "PyInstaller 6.21.0 is required: uv sync --frozen --extra windows-build"
}
$sourceRoot = Join-Path $AgentRoot "src"
$cleanSourceRoot = Join-Path $OutputDirectory "runtime-source"
Get-ChildItem $sourceRoot -Recurse -File | Where-Object {
    $_.Name -notlike "._*" -and $_.FullName -notmatch '[\\/]__pycache__[\\/]'
} | ForEach-Object {
    $relative = $_.FullName.Substring($sourceRoot.Length).TrimStart('\', '/')
    $target = Join-Path $cleanSourceRoot $relative
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
    Copy-Item $_.FullName $target
}
& $Python -m PyInstaller --clean --noconfirm --onefile --name hawk-endpoint-agent-runtime --paths $cleanSourceRoot --collect-submodules hawk_endpoint_agent --collect-data hawk_endpoint_agent --distpath $staging --workpath (Join-Path $OutputDirectory "pyinstaller") --specpath $OutputDirectory (Join-Path $ScriptRoot "runtime_entry.py")
if ($LASTEXITCODE -ne 0) { throw "Endpoint runtime packaging failed." }

# ---- Signing (optional) --------------------------------------------------------------------------------------------
$signMode = "none"
if ($env:WINDOWS_SIGNING_PFX_BASE64) {
    if (-not $env:WINDOWS_SIGNING_PFX_PASSWORD) { throw "WINDOWS_SIGNING_PFX_PASSWORD is required with WINDOWS_SIGNING_PFX_BASE64." }
    $signMode = "pfx"
} elseif ($env:WINDOWS_SIGNING_DLIB -and $env:WINDOWS_SIGNING_METADATA) {
    $signMode = "trusted-signing"
}

$signtool = $null
$signingThumbprint = $null
$signerSubject = ""
if ($signMode -ne "none") {
    $signtoolCommand = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($signtoolCommand) {
        $signtool = $signtoolCommand.Source
    } else {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $signtool) { throw "signtool.exe (Windows SDK) is required to sign." }
}
if ($signMode -eq "pfx") {
    $pfxPath = Join-Path ([IO.Path]::GetTempPath()) ("hawk-signing-" + [guid]::NewGuid().ToString("N") + ".pfx")
    try {
        [IO.File]::WriteAllBytes($pfxPath, [Convert]::FromBase64String($env:WINDOWS_SIGNING_PFX_BASE64))
        $securePassword = ConvertTo-SecureString $env:WINDOWS_SIGNING_PFX_PASSWORD -AsPlainText -Force
        $imported = Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation Cert:\CurrentUser\My -Password $securePassword
        $codeSigning = @($imported | Where-Object { $_.HasPrivateKey }) | Select-Object -First 1
        if (-not $codeSigning) { throw "The signing PFX holds no certificate with a private key." }
        $signingThumbprint = $codeSigning.Thumbprint
        $signerSubject = $codeSigning.Subject
    } finally {
        Remove-Item $pfxPath -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-HawkSign([string]$Path) {
    if ($signMode -eq "pfx") {
        & $signtool sign /sha1 $signingThumbprint /s My /fd SHA256 /tr $TimestampUrl /td SHA256 /d "Hawk AI Endpoint Agent" $Path
    } elseif ($signMode -eq "trusted-signing") {
        & $signtool sign /fd SHA256 /tr $TimestampUrl /td SHA256 /d "Hawk AI Endpoint Agent" /dlib $env:WINDOWS_SIGNING_DLIB /dmdf $env:WINDOWS_SIGNING_METADATA $Path
    } else {
        return
    }
    if ($LASTEXITCODE -ne 0) { throw "Signing failed for $Path" }
    & $signtool verify /pa $Path
    if ($LASTEXITCODE -ne 0) { throw "Signature verification failed for $Path" }
}

$executables = @("HawkEndpointService.exe", "hawk-endpoint-agent-runtime.exe", "hawk-device-identity.exe")
try {
    foreach ($name in $executables) { Invoke-HawkSign (Join-Path $staging $name) }
    if ($signMode -eq "trusted-signing") {
        $signerSubject = (Get-AuthenticodeSignature (Join-Path $staging "HawkEndpointService.exe")).SignerCertificate.Subject
    }

    # ---- Package manifest: the digests the agent pins (after signing, which changes the files) -------------------
    $files = [ordered]@{}
    foreach ($name in $executables) {
        $files[$name] = (Get-FileHash (Join-Path $staging $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [ordered]@{
        schema = "hawk.windows-user-mode-package"
        version = $Version
        platform = $Platform
        signed = ($signMode -ne "none")
        signing = $signMode
        kernel_floor = $false
        files = $files
    } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $staging "hawk-agent-package.json") -Encoding utf8

    # ---- WiX ------------------------------------------------------------------------------------------------------
    $tools = Join-Path $OutputDirectory "tools"
    & dotnet tool install --tool-path $tools wix --version $WixVersion | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "WiX Toolset $WixVersion could not be installed." }
    $wix = Join-Path $tools "wix.exe"
    Push-Location $OutputDirectory
    try {
        & $wix extension add "WixToolset.Util.wixext/$WixVersion" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "The WiX util extension could not be added." }
        $msi = Join-Path $OutputDirectory $MsiName
        & $wix build $Wxs -arch $Platform -ext "WixToolset.Util.wixext" -d "Version=$Version" -d "SourceDir=$staging" -o $msi
        if ($LASTEXITCODE -ne 0) { throw "WiX build failed." }
    } finally { Pop-Location }
    Remove-Item (Join-Path $OutputDirectory "*.wixpdb") -ErrorAction SilentlyContinue

    Invoke-HawkSign $msi
} finally {
    if ($signingThumbprint) {
        Remove-Item "Cert:\CurrentUser\My\$signingThumbprint" -DeleteKey -ErrorAction SilentlyContinue
    }
}

# ---- release.json for the server's download centre (app/services/endpoint_agent_downloads.py) -----------------------
$msiItem = Get-Item $msi
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, [object[]]@([string]$msiItem.FullName, [int]0))
$view = $database.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $database, [object[]]@([string]"SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductCode'"))
$view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null) | Out-Null
$record = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
$productCode = $record.GetType().InvokeMember("StringData", "GetProperty", $null, $record, [object[]]@([int]1))
$view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null) | Out-Null
[Runtime.InteropServices.Marshal]::FinalReleaseComObject($view) | Out-Null
[Runtime.InteropServices.Marshal]::FinalReleaseComObject($database) | Out-Null
if ($productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw "The MSI has no readable ProductCode." }
[ordered]@{
    schema = "hawk.endpoint-agent-release"
    version = $Version
    platform = $Platform
    file = $MsiName
    size = $msiItem.Length
    sha256 = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant()
    signed = ($signMode -ne "none")
    signing = $signMode
    signer = $signerSubject
    product_code = $productCode
    kernel_floor = $false
} | ConvertTo-Json -Depth 3 | Set-Content (Join-Path $OutputDirectory "release.json") -Encoding utf8

Write-Host "Built $msi (signed: $($signMode -ne 'none'))"
