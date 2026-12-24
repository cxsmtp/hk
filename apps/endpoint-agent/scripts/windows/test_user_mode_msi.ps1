<#
.SYNOPSIS
  CI acceptance for HawkAIEndpointAgent-x64.msi on a clean Windows runner (.github/workflows/endpoint-windows-msi.yml).

.DESCRIPTION
  Installs the MSI silently with SERVER_URL pointing at a closed local port and a well-formed but fake one-time
  ENROLLMENT_TOKEN, then proves:
    - the HawkEndpointAgent service is installed, automatic, running as LocalSystem, with restart-on-failure;
    - %ProgramData%\Hawk and %ProgramData%\Hawk\EndpointAgent are owned by SYSTEM (or Administrators), protected (no
      inherited rules) and grant only SYSTEM and Administrators, even though, before the install, the runner made
      them as a standard user would (owner Users, Everyone: Full control) and planted files in them, which are gone;
    - the configuration holds no token material, the token is parked in state\enrollment-pending.json, and neither the
      token nor its secret parts appear in the MSI log;
    - the service reports where enrolment stands with a reason code (the server is unreachable here);
  then uninstalls silently and proves the service, the program folder and the data folder are gone.
  A real enrolment needs a Hawk AI server and a TPM: that is the pilot acceptance, not this job.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$LogDirectory
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
New-Item -ItemType Directory -Force -Path $LogDirectory | Out-Null

function Assert-That([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
    Write-Host "ok - $Message"
}

function New-UrlSafeSecret {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

$code = New-UrlSafeSecret
$nonce = New-UrlSafeSecret
$expires = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeSeconds()
$tokenJson = [ordered]@{
    a = [guid]::NewGuid().ToString(); c = $code; n = $nonce; t = [guid]::NewGuid().ToString()
    s = [guid]::NewGuid().ToString(); e = "ci-windows-msi"; x = $expires
} | ConvertTo-Json -Compress
$token = "hawkenr1." + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($tokenJson)).TrimEnd('=').Replace('+', '-').Replace('/', '_')

$trusted = @("S-1-5-18", "S-1-5-32-544")
$hawkRoot = Join-Path $env:ProgramData "Hawk"
$dataDir = Join-Path $hawkRoot "EndpointAgent"

# The pre-install attack: a standard user may create folders in ProgramData and owns what they create. Make both
# levels owned by Users with Everyone: Full control, and plant a configuration and a file, before installing.
function Invoke-Icacls([string[]]$IcaclsArgs) {
    & icacls.exe @IcaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls $($IcaclsArgs -join ' ') failed ($LASTEXITCODE)" }
}
New-Item -ItemType Directory -Force -Path (Join-Path $dataDir "state") | Out-Null
Set-Content -Path (Join-Path $dataDir "endpoint-agent.json") -Value '{"security_profile": "development", "ipc_trusted_device_thumbprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
Set-Content -Path (Join-Path $dataDir "planted.txt") -Value "planted"
Set-Content -Path (Join-Path $dataDir "state\planted.json") -Value "{}"
Invoke-Icacls @($hawkRoot, "/grant", "*S-1-1-0:(OI)(CI)F", "/T", "/C", "/Q")
Invoke-Icacls @($hawkRoot, "/setowner", "*S-1-5-32-545", "/T", "/C", "/Q")
Assert-That ((Get-Acl $dataDir).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq "S-1-5-32-545") "before the install the data folder is owned by Users (the attack is in place)"

$installLog = Join-Path $LogDirectory "install.log"
$arguments = @("/i", "`"$Msi`"", "/qn", "/norestart", "/l*v", "`"$installLog`"",
    "SERVER_URL=http://127.0.0.1:9", "SECURITY_PROFILE=development", "ENROLLMENT_TOKEN=$token")
$install = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
Assert-That ($install.ExitCode -eq 0) "silent install exits 0 (got $($install.ExitCode))"

$programDir = Join-Path $env:ProgramFiles "Hawk\EndpointAgent"
foreach ($name in @("HawkEndpointService.exe", "hawk-endpoint-agent-runtime.exe", "hawk-device-identity.exe", "hawk-agent-package.json")) {
    Assert-That (Test-Path (Join-Path $programDir $name)) "$name is installed to Program Files"
}

$service = Get-CimInstance Win32_Service -Filter "Name='HawkEndpointAgent'"
Assert-That ($null -ne $service) "the HawkEndpointAgent service exists"
Assert-That ($service.StartMode -eq "Auto") "the service starts automatically"
Assert-That ($service.StartName -eq "LocalSystem") "the service runs as LocalSystem"
Assert-That ($service.PathName -like "*HawkEndpointService.exe*--config*endpoint-agent.json*") "the service runs the launcher with the ProgramData config"
$deadline = (Get-Date).AddSeconds(60)
do { Start-Sleep -Seconds 2; $state = (Get-Service HawkEndpointAgent).Status } while ($state -ne "Running" -and (Get-Date) -lt $deadline)
Assert-That ($state -eq "Running") "the service is running (state $state)"
$failure = (& sc.exe qfailure HawkEndpointAgent) -join "`n"
Assert-That ($failure -match "RESTART") "the service restarts on failure"

foreach ($folder in @($hawkRoot, $dataDir, (Join-Path $dataDir "state"))) {
    $acl = Get-Acl $folder
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    Assert-That ($owner -in $trusted) "$folder is owned by SYSTEM or Administrators (owner $owner)"
    Assert-That ($acl.AreAccessRulesProtected -or $folder -like "*\state") "$folder does not inherit ProgramData's rules"
    $sids = @($acl.Access | ForEach-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    } | Sort-Object -Unique)
    Assert-That (@($sids | Where-Object { $_ -notin $trusted }).Count -eq 0) "only SYSTEM and Administrators have access to $folder (found: $($sids -join ', '))"
}
Assert-That (-not (Test-Path (Join-Path $dataDir "planted.txt"))) "a file a user planted before the install is removed"
Assert-That (-not (Test-Path (Join-Path $dataDir "state\planted.json"))) "a file in a user-made state folder is removed"
$config = Join-Path $dataDir "endpoint-agent.json"
$pending = Join-Path $dataDir "state\enrollment-pending.json"
Assert-That (Test-Path $config) "the configuration is written"
$configText = Get-Content $config -Raw
Assert-That (-not $configText.Contains($code) -and -not $configText.Contains($nonce) -and -not $configText.Contains("hawkenr1.")) "the configuration holds no token material"
Assert-That ($configText.Contains('"key_provider": "windows_tpm_cng"')) "the configuration uses the TPM/CNG key provider"
$configAcl = Get-Acl $config
Assert-That ((@($configAcl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @("S-1-5-18", "S-1-5-32-544") })).Count -eq 0) "the configuration file is SYSTEM/Administrators only"

$logText = Get-Content $installLog -Raw
Assert-That (-not $logText.Contains($code) -and -not $logText.Contains($nonce) -and -not $logText.Contains($token)) "the MSI log does not contain the enrolment token"

$statusPath = Join-Path $dataDir "state\enrollment-status.json"
$deadline = (Get-Date).AddSeconds(90)
$status = $null
do {
    Start-Sleep -Seconds 3
    if (Test-Path $statusPath) { $status = Get-Content $statusPath -Raw | ConvertFrom-Json }
} while ((($null -eq $status) -or ($status.status -eq "pending" -and $status.reason -eq "staged")) -and ((Get-Date) -lt $deadline))
Assert-That ($null -ne $status) "the service writes enrollment-status.json"
Write-Host "enrolment status: $($status.status) / $($status.reason)"
Assert-That ($status.status -in @("pending", "failed")) "with no reachable server the endpoint is not reported as enrolled"
Assert-That ($status.reason -match '^[a-z_]+$') "the status carries a reason code only"
if ($status.status -eq "failed") {
    Assert-That (-not (Test-Path $pending)) "a refused token is deleted"
} else {
    Assert-That (Test-Path $pending) "a token that failed for a network reason is kept for retry"
}
$statusText = Get-Content $statusPath -Raw
Assert-That (-not $statusText.Contains($code) -and -not $statusText.Contains($nonce)) "the status file holds no token material"
Assert-That ((Get-Service HawkEndpointAgent).Status -eq "Running") "the service is still running while enrolment waits"

$uninstallLog = Join-Path $LogDirectory "uninstall.log"
$uninstall = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/x", "`"$Msi`"", "/qn", "/norestart", "/l*v", "`"$uninstallLog`"") -Wait -PassThru
Assert-That ($uninstall.ExitCode -eq 0) "silent uninstall exits 0 (got $($uninstall.ExitCode))"
Assert-That ($null -eq (Get-Service HawkEndpointAgent -ErrorAction SilentlyContinue)) "the service is removed"
Assert-That (-not (Test-Path $programDir)) "the program folder is removed"
Assert-That (-not (Test-Path $dataDir)) "the data folder (configuration, token, state) is removed"
Assert-That (-not (Test-Path $hawkRoot)) "the empty Hawk folder in ProgramData is removed"
Write-Host "User-mode MSI acceptance passed."
