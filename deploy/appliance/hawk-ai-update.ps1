# Hawk AI, one container, Podman on Windows: update (or roll back) in one go, in PowerShell.
#
#   powershell -ExecutionPolicy Bypass -File hawk-ai-update.ps1            # the newest version
#   powershell -ExecutionPolicy Bypass -File hawk-ai-update.ps1 0.3.54     # a given version (also to go back)
#
# It keeps the volume (database, settings, keys and backups) and the ports the container already uses, and gives the
# new container Podman's socket, so from then on Hawk AI updates itself (Settings > Updates: auto-update and Update now).
param([string]$Tag = "latest")
$ErrorActionPreference = "Stop"

$Name = if ($env:HAWK_CONTAINER) { $env:HAWK_CONTAINER } else { "hawk-ai" }
$Volume = if ($env:HAWK_VOLUME) { $env:HAWK_VOLUME } else { "hawk-ai" }
$Image = if ($env:HAWK_IMAGE) { $env:HAWK_IMAGE } else { "ghcr.io/cxsmtp/hk-appliance" }

function Say($text) { Write-Host "`n==> $text" }
function Fail($text) { Write-Host "`nHawk AI update stopped: $text" -ForegroundColor Red; exit 1 }

if ($Tag -notmatch '^(latest|stable|\d+\.\d+\.\d+)$') { Fail "`"$Tag`" is not a version (like 0.3.54), latest or stable." }
if (-not (Get-Command podman -ErrorAction SilentlyContinue)) { Fail "podman is not installed (winget install RedHat.Podman)." }

# 1. Podman's machine, and the socket the container updates itself through.
Say "Starting Podman's machine"
podman machine start 2>$null | Out-Null
podman info 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "Podman's machine is not running: run 'podman machine init' once, then this script again." }
$Socket = (podman info --format '{{.Host.RemoteSocket.Path}}') -replace '^unix://', ''
if (-not $Socket) { Fail "Podman did not say where its socket is." }

# 2. The ports the container uses now (else 443 and 80).
$HttpsPort = "443"; $HttpPort = "80"
podman container exists $Name 2>$null
$Exists = ($LASTEXITCODE -eq 0)
if ($Exists) {
  $Running = podman inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' $Name 2>$null
  $p = podman port $Name 8443/tcp 2>$null | Select-Object -First 1
  if ($p) { $HttpsPort = ($p -split ':')[-1] }
  $p = podman port $Name 8080/tcp 2>$null | Select-Object -First 1
  if ($p) { $HttpPort = ($p -split ':')[-1] }
  Say "Running now: $Running ($Name)"
} else {
  Say "No container called $Name yet: installing"
}

# 3. The new image first: if the download fails, nothing has been stopped.
Say "Downloading ${Image}:$Tag"
podman pull "${Image}:$Tag"
if ($LASTEXITCODE -ne 0) { Fail "could not download ${Image}:$Tag (network, or a version that is not published)." }

# 4. The container made again on the same volume.
if ($Exists) {
  Say "Stopping $Name (up to 60 s, so the database shuts down cleanly)"
  podman stop -t 60 $Name | Out-Null
  podman rm $Name | Out-Null
}
Say "Starting $Name on ${Image}:$Tag (ports $HttpsPort and $HttpPort, volume $Volume, self-update on)"
podman run -d --name $Name --restart unless-stopped `
  --label ai.hawk.appliance=app --security-opt label=disable `
  -v "${Socket}:/run/hawk/engine.sock" `
  -p "${HttpsPort}:8443" -p "${HttpPort}:8080" `
  -v "${Volume}:/data" "${Image}:$Tag" | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "the container did not start." }

# 5. Wait until it answers (the database is brought up to date as it starts).
Say "Waiting for Hawk AI to start (up to 5 minutes)"
$State = ""
for ($i = 0; $i -lt 60; $i++) {
  $State = podman inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' $Name 2>$null
  if ($State -eq "running healthy") { break }
  if ($State -notlike "running*") {
    podman logs --tail 40 $Name
    Fail "the container stopped ($State). Its last lines are above; the volume is untouched: run this script with the version you had to go back."
  }
  Start-Sleep -Seconds 5
}
$Version = podman inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' $Name 2>$null
if ($State -eq "running healthy") { Say "Hawk AI $Version is up: https://localhost:$HttpsPort (self-update is on: Settings > Updates)" }
else { Say "Hawk AI $Version is still starting ($State): give it a minute, then open https://localhost:$HttpsPort" }
