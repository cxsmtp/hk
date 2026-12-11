"""Silent rollout scripts for the browser extension, one per operating system (app/services/extension_device_service.py).

Each script force-installs the extension in Chrome, Edge and Brave from this server (ExtensionInstallForcelist, as the
browser policy of app/services/extension_downloads.py) and writes the extension's own managed settings
(chrome.storage.managed, read by extension/src/policy-sync.ts and extension/src/device-enrollment.ts): the server
address, the tenant, the enrolment token, and the machine's facts read on the machine itself — host name, serial
number, asset tag, OS version and the signed-in OS user. The extension then enrols by itself; nobody signs in.

- Windows: PowerShell for Intune (platform script), Configuration Manager or a Group Policy computer startup script,
  run as SYSTEM. HKLM policy keys; $env:COMPUTERNAME, Win32_BIOS.SerialNumber, Win32_SystemEnclosure.SMBIOSAssetTag.
- macOS: shell for Jamf Pro or Kandji, run as root. Managed preferences; scutil ComputerName / LocalHostName and
  ioreg IOPlatformSerialNumber.
- Linux: shell, run as root (Ansible, Puppet, a package's postinst). JSON policy files in
  /etc/opt/chrome/policies/managed, /etc/chromium/policies/managed, /etc/opt/edge/policies/managed and
  /etc/brave/policies/managed; /sys/class/dmi/id/product_serial when it can be read.

The scripts are idempotent (run them at every start-up or check-in: they rewrite the same values and keep other
extensions' entries) and never print the token. The token is written into a script only by the server, when an
administrator makes a fresh one (POST /extension/enrollment-tokens); every other copy carries TOKEN_PLACEHOLDER and,
run as is, installs the extension without enrolment (people then sign in in the extension's options).
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.services import extension_catalogue

TOKEN_PLACEHOLDER = "__HAWK_ENROLLMENT_TOKEN__"
TENANT_PLACEHOLDER = "__HAWK_TENANT_ID__"
EXTENSION_ID_PLACEHOLDER = "__HAWK_EXTENSION_ID__"

WINDOWS_POLICY_KEYS = {
    "chrome": r"SOFTWARE\Policies\Google\Chrome",
    "edge": r"SOFTWARE\Policies\Microsoft\Edge",
    "brave": r"SOFTWARE\Policies\BraveSoftware\Brave",
}
MACOS_DOMAINS = {"chrome": "com.google.Chrome", "edge": "com.microsoft.Edge", "brave": "com.brave.Browser"}
LINUX_POLICY_DIRS = [
    "/etc/opt/chrome/policies/managed",
    "/etc/chromium/policies/managed",
    "/etc/opt/edge/policies/managed",
    "/etc/brave/policies/managed",
]
SCRIPT_FILES = {
    "windows": "hawk-ai-extension-rollout.ps1",
    "macos": "hawk-ai-extension-rollout.sh",
    "linux": "hawk-ai-extension-rollout-linux.sh",
}

_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/?=&%~+@\[\]-]*$")


def _safe(value: str, name: str) -> str:
    """Values put in the scripts are URLs, ids and tokens: refused if they could break out of a quoted string."""

    text = str(value or "")
    if not _SAFE_VALUE.match(text) or len(text) > 512:
        raise ValueError(f"{name} has characters a rollout script cannot carry")
    return text


def _settings_entry(update_url: str) -> dict[str, Any]:
    return {
        "installation_mode": "force_installed",
        "update_url": update_url,
        "override_update_url": True,
        "runtime_allowed_hosts": extension_catalogue.catalogue_hosts(),
    }


def windows_powershell(
    *, extension_id: str, update_url: str, api_base_url: str, tenant_id: str, token: str,
    block_ai_sites_when_unprotected: bool = False,
) -> str:
    settings_json = json.dumps(_settings_entry(update_url), separators=(",", ":"))
    keys = "\n".join(f"    '{name}' = 'HKLM:\\{path}'" for name, path in WINDOWS_POLICY_KEYS.items())
    return f"""<#
  Hawk AI browser extension: silent rollout for Windows (Chrome, Edge, Brave).
  Run as SYSTEM: Intune (Devices > Scripts and remediations > Platform scripts: run as system, 64-bit), Configuration
  Manager (a script or package), or a Group Policy computer startup script. Safe to run again at every start-up.
  It force-installs the extension from {api_base_url} and gives it this computer's name, serial number and OS, so the
  extension enrols by itself and reports to the Hawk AI console: nobody signs in.
  To remove Hawk AI (the end of a trial, a computer leaving): run it with -Uninstall, or, where the tool cannot pass
  arguments (Intune platform scripts), change the default below to $true. The browsers then remove the extension.
#>
param([switch]$Uninstall = $false)
$ErrorActionPreference = 'Stop'
$ExtensionId = '{_safe(extension_id, "extension id")}'
$UpdateUrl = '{_safe(update_url, "update url")}'
$ApiBaseUrl = '{_safe(api_base_url, "api url")}'
$TenantId = '{_safe(tenant_id, "tenant id")}'
$EnrollmentToken = '{_safe(token, "token")}'
# A value still reading __HAWK_..._ was never filled in. The test is a pattern, so a find-and-replace of the
# placeholder fills the value without also changing the test.
if ($TenantId -like '__HAWK_*__') {{ $TenantId = '' }}
if ($EnrollmentToken -like '__HAWK_*__') {{ $EnrollmentToken = '' }}
$ExtensionSettingsEntry = '{settings_json}'
# 1 = AI sites show a Hawk AI page ("protection isn't active on this browser yet") until the extension is signed in or
# enrolled and has its policy. 0 (the default) = they open, with a "protection is not active" banner.
$BlockAiSitesWhenUnprotected = {1 if block_ai_sites_when_unprotected else 0}

function Get-Text([scriptblock]$Read) {{
  try {{ $value = & $Read; if ($null -eq $value) {{ return '' }}; return ([string]$value).Trim() }} catch {{ return '' }}
}}
$Hostname = $env:COMPUTERNAME
$Serial = Get-Text {{ (Get-CimInstance -ClassName Win32_BIOS).SerialNumber }}
$AssetTag = Get-Text {{ (Get-CimInstance -ClassName Win32_SystemEnclosure).SMBIOSAssetTag }}
$OsVersion = Get-Text {{ $os = Get-CimInstance -ClassName Win32_OperatingSystem; "$($os.Caption) $($os.Version)" }}
$OsUser = Get-Text {{ (Get-CimInstance -ClassName Win32_ComputerSystem).UserName }}
if ($Serial -in @('0', 'Default string', 'To be filled by O.E.M.', 'System Serial Number')) {{ $Serial = '' }}
if ($AssetTag -in @('0', 'Default string', 'To be filled by O.E.M.', 'No Asset Tag', 'Asset-1234567890')) {{ $AssetTag = '' }}

$Browsers = [ordered]@{{
{keys}
}}
if ($Uninstall) {{
  foreach ($Browser in $Browsers.Keys) {{
    $Base = $Browsers[$Browser]
    # Only this extension's entries: other extensions' policy is left as it is.
    $Forcelist = "$Base\\ExtensionInstallForcelist"
    if (Test-Path $Forcelist) {{
      foreach ($Name in @((Get-Item -Path $Forcelist).Property)) {{
        if (([string](Get-ItemPropertyValue -Path $Forcelist -Name $Name)) -like "$ExtensionId;*") {{ Remove-ItemProperty -Path $Forcelist -Name $Name }}
      }}
    }}
    try {{
      $Current = (Get-ItemProperty -Path $Base -Name ExtensionSettings -ErrorAction SilentlyContinue).ExtensionSettings
      if ($Current) {{
        $Settings = $Current | ConvertFrom-Json
        $Settings.PSObject.Properties.Remove($ExtensionId)
        if (@($Settings.PSObject.Properties).Count -eq 0) {{ Remove-ItemProperty -Path $Base -Name ExtensionSettings }}
        else {{ Set-ItemProperty -Path $Base -Name ExtensionSettings -Value ($Settings | ConvertTo-Json -Depth 8 -Compress) -Type String }}
      }}
    }} catch {{
      Write-Output "Hawk AI: ExtensionSettings for $Browser left as it is (it could not be read as JSON)."
    }}
    $Own = "$Base\\3rdparty\\extensions\\$ExtensionId"
    if (Test-Path $Own) {{ Remove-Item -Path $Own -Recurse -Force }}
    Write-Output "Hawk AI: policy removed for $Browser."
  }}
  Write-Output "Hawk AI: removed on $env:COMPUTERNAME. The browsers remove the extension at their next policy refresh."
  return
}}
foreach ($Browser in $Browsers.Keys) {{
  $Base = $Browsers[$Browser]
  # ExtensionInstallForcelist: this extension's entry, under its own number, other entries kept.
  $Forcelist = "$Base\\ExtensionInstallForcelist"
  if (-not (Test-Path $Forcelist)) {{ New-Item -Path $Forcelist -Force | Out-Null }}
  $Names = @((Get-Item -Path $Forcelist).Property)
  $Slot = $Names | Where-Object {{ ([string](Get-ItemPropertyValue -Path $Forcelist -Name $_)) -like "$ExtensionId;*" }} | Select-Object -First 1
  if (-not $Slot) {{ $Number = 1; while ($Names -contains "$Number") {{ $Number++ }}; $Slot = "$Number" }}
  Set-ItemProperty -Path $Forcelist -Name $Slot -Value "$ExtensionId;$UpdateUrl" -Type String

  # ExtensionSettings: this extension's entry added to what is there (keeps checking this server for updates).
  try {{
    $Current = (Get-ItemProperty -Path $Base -Name ExtensionSettings -ErrorAction SilentlyContinue).ExtensionSettings
    $Settings = if ($Current) {{ $Current | ConvertFrom-Json }} else {{ New-Object -TypeName PSObject }}
    $Settings | Add-Member -NotePropertyName $ExtensionId -NotePropertyValue ($ExtensionSettingsEntry | ConvertFrom-Json) -Force
    Set-ItemProperty -Path $Base -Name ExtensionSettings -Value ($Settings | ConvertTo-Json -Depth 8 -Compress) -Type String
  }} catch {{
    Write-Output "Hawk AI: ExtensionSettings for $Browser left as it is (it could not be read as JSON)."
  }}

  # The extension's own settings (chrome.storage.managed).
  $Policy = "$Base\\3rdparty\\extensions\\$ExtensionId\\policy"
  if (-not (Test-Path $Policy)) {{ New-Item -Path $Policy -Force | Out-Null }}
  # The tenant only when the script names one: a placeholder would win over the tenant people sign in to.
  $Values = [ordered]@{{
    'api_base_url' = $ApiBaseUrl; 'tenant_id' = $TenantId; 'browser' = $Browser; 'hostname' = $Hostname
    'serial_number' = $Serial; 'asset_tag' = $AssetTag; 'os_version' = $OsVersion; 'os_user' = $OsUser
  }}
  foreach ($Name in $Values.Keys) {{
    if ($Values[$Name]) {{ Set-ItemProperty -Path $Policy -Name $Name -Value $Values[$Name] -Type String }}
  }}
  if ($EnrollmentToken) {{
    Set-ItemProperty -Path $Policy -Name 'enrollment_token' -Value $EnrollmentToken -Type String
  }}
  Set-ItemProperty -Path $Policy -Name 'enterprise_managed' -Value 1 -Type DWord
  Set-ItemProperty -Path $Policy -Name 'policy_locked' -Value 1 -Type DWord
  Set-ItemProperty -Path $Policy -Name 'block_ai_sites_when_unprotected' -Value $BlockAiSitesWhenUnprotected -Type DWord
  Write-Output "Hawk AI: policy written for $Browser."
}}
if (-not $EnrollmentToken) {{
  Write-Output 'Hawk AI: no enrolment token in this script: the extension is installed, and people sign in in its options.'
}}
Write-Output "Hawk AI: done on $Hostname. The browsers pick the policy up within minutes (chrome://policy, edge://policy)."
"""


def macos_shell(
    *, extension_id: str, update_url: str, api_base_url: str, tenant_id: str, token: str,
    block_ai_sites_when_unprotected: bool = False,
) -> str:
    entry = _settings_entry(update_url)
    hosts = "".join(f"<string>{host}</string>" for host in entry["runtime_allowed_hosts"])
    settings_dict = (
        f"<dict><key>installation_mode</key><string>force_installed</string>"
        f"<key>update_url</key><string>{update_url}</string>"
        f"<key>override_update_url</key><true/>"
        f"<key>runtime_allowed_hosts</key><array>{hosts}</array></dict>"
    )
    domains = " ".join(MACOS_DOMAINS.values())
    return f"""#!/bin/sh
# Hawk AI browser extension: silent rollout for macOS (Chrome, Edge, Brave).
# Run as root: Jamf Pro (a script in a policy, trigger Recurring Check-in or Enrollment Complete) or Kandji (a Custom
# Script library item, run on every check-in). Safe to run again: it rewrites the same values and keeps other entries.
# It force-installs the extension from {api_base_url} and gives it this Mac's name, serial number and macOS version,
# so the extension enrols by itself and reports to the Hawk AI console: nobody signs in.
# To remove Hawk AI (the end of a trial, a Mac leaving): run it with the argument uninstall (in Jamf, Parameter 4).
set -eu
MODE=install
for ARG in "$@"; do [ "$ARG" = uninstall ] && MODE=uninstall; done

EXTENSION_ID='{_safe(extension_id, "extension id")}'
UPDATE_URL='{_safe(update_url, "update url")}'
API_BASE_URL='{_safe(api_base_url, "api url")}'
TENANT_ID='{_safe(tenant_id, "tenant id")}'
ENROLLMENT_TOKEN='{_safe(token, "token")}'
# A value still reading __HAWK_..._ was never filled in. The test is a pattern, so a find-and-replace of the
# placeholder fills the value without also changing the test.
case "$TENANT_ID" in __HAWK_*__) TENANT_ID="" ;; esac
case "$ENROLLMENT_TOKEN" in __HAWK_*__) ENROLLMENT_TOKEN="" ;; esac
SETTINGS_DICT='{settings_dict}'
# true = AI sites show a Hawk AI page ("protection isn't active on this browser yet") until the extension is signed in
# or enrolled and has its policy. false (the default) = they open, with a "protection is not active" banner.
BLOCK_AI_SITES_WHEN_UNPROTECTED={"true" if block_ai_sites_when_unprotected else "false"}

if [ "$(id -u)" -ne 0 ]; then echo "Hawk AI: run this script as root." >&2; exit 1; fi

COMPUTER_NAME=$(scutil --get ComputerName 2>/dev/null || hostname)
LOCAL_HOST_NAME=$(scutil --get LocalHostName 2>/dev/null || true)
SERIAL=$(ioreg -c IOPlatformExpertDevice -d 2 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/ {{print $4; exit}}')
OS_VERSION="macOS $(sw_vers -productVersion 2>/dev/null || echo unknown)"
CONSOLE_USER=$(stat -f %Su /dev/console 2>/dev/null || true)
case "$CONSOLE_USER" in root|_mbsetupuser|loginwindow) CONSOLE_USER="" ;; esac
HOST_VALUE="${{LOCAL_HOST_NAME:-$COMPUTER_NAME}}"
PLISTBUDDY="${{PLISTBUDDY:-/usr/libexec/PlistBuddy}}"

if [ "$MODE" = uninstall ]; then
  for DOMAIN in {domains}; do
    PREFS="/Library/Managed Preferences/$DOMAIN"
    # Only this extension's entries: other extensions' policy is left as it is.
    LIST=$("$PLISTBUDDY" -c "Print :ExtensionInstallForcelist" "$PREFS.plist" 2>/dev/null | sed -n 's/^    //p' || true)
    if printf '%s\n' "$LIST" | grep -q "^$EXTENSION_ID;"; then
      defaults delete "$PREFS" ExtensionInstallForcelist 2>/dev/null || true
      printf '%s\n' "$LIST" | while IFS= read -r ITEM; do
        case "$ITEM" in "" | "$EXTENSION_ID;"*) ;; *) defaults write "$PREFS" ExtensionInstallForcelist -array-add "$ITEM" ;; esac
      done
    fi
    "$PLISTBUDDY" -c "Delete :ExtensionSettings:$EXTENSION_ID" "$PREFS.plist" >/dev/null 2>&1 || true
    rm -f "/Library/Managed Preferences/$DOMAIN.extensions.$EXTENSION_ID.plist"
    echo "Hawk AI: policy removed for $DOMAIN."
  done
  killall cfprefsd 2>/dev/null || true
  echo "Hawk AI: removed on $HOST_VALUE. The browsers remove the extension at their next policy refresh."
  exit 0
fi

for DOMAIN in {domains}; do
  PREFS="/Library/Managed Preferences/$DOMAIN"
  # ExtensionInstallForcelist: this extension's entry with this server's update URL, other extensions' entries kept.
  # An older entry for this extension (an earlier server address) is replaced, or the browser keeps the old server.
  WANT="$EXTENSION_ID;$UPDATE_URL"
  LIST=$("$PLISTBUDDY" -c "Print :ExtensionInstallForcelist" "$PREFS.plist" 2>/dev/null | sed -n 's/^    //p' || true)
  if ! printf '%s\n' "$LIST" | grep -qxF "$WANT"; then
    defaults delete "$PREFS" ExtensionInstallForcelist 2>/dev/null || true
    defaults write "$PREFS" ExtensionInstallForcelist -array "$WANT"
    printf '%s\n' "$LIST" | while IFS= read -r ITEM; do
      case "$ITEM" in "" | "$EXTENSION_ID;"*) ;; *) defaults write "$PREFS" ExtensionInstallForcelist -array-add "$ITEM" ;; esac
    done
  fi
  defaults write "$PREFS" ExtensionSettings -dict-add "$EXTENSION_ID" "$SETTINGS_DICT"

  # The extension's own settings (chrome.storage.managed).
  EXT="/Library/Managed Preferences/$DOMAIN.extensions.$EXTENSION_ID"
  defaults write "$EXT" api_base_url -string "$API_BASE_URL"
  # The tenant only when the script names one: a placeholder would win over the tenant people sign in to.
  if [ -n "$TENANT_ID" ]; then defaults write "$EXT" tenant_id -string "$TENANT_ID"; fi
  defaults write "$EXT" hostname -string "$HOST_VALUE"
  defaults write "$EXT" os_version -string "$OS_VERSION"
  if [ -n "$SERIAL" ]; then defaults write "$EXT" serial_number -string "$SERIAL"; fi
  if [ -n "$CONSOLE_USER" ]; then defaults write "$EXT" os_user -string "$CONSOLE_USER"; fi
  if [ -n "$ENROLLMENT_TOKEN" ]; then
    defaults write "$EXT" enrollment_token -string "$ENROLLMENT_TOKEN"
  fi
  defaults write "$EXT" enterprise_managed -bool true
  defaults write "$EXT" policy_locked -bool true
  defaults write "$EXT" block_ai_sites_when_unprotected -bool "$BLOCK_AI_SITES_WHEN_UNPROTECTED"
  chmod 644 "$PREFS.plist" "$EXT.plist" 2>/dev/null || true
  echo "Hawk AI: policy written for $DOMAIN."
done
# Managed preferences are cached: make the browsers read the new values.
killall cfprefsd 2>/dev/null || true
if [ -z "$ENROLLMENT_TOKEN" ]; then
  echo "Hawk AI: no enrolment token in this script: the extension is installed, and people sign in in its options."
fi
echo "Hawk AI: done on $HOST_VALUE. Quit and reopen the browsers, or wait for their next policy refresh."
"""


def linux_shell(
    *, extension_id: str, update_url: str, api_base_url: str, tenant_id: str, token: str,
    block_ai_sites_when_unprotected: bool = False,
) -> str:
    settings_json = json.dumps({extension_id: _settings_entry(update_url)}, separators=(",", ":"))
    dirs = " ".join(LINUX_POLICY_DIRS)
    return f"""#!/bin/sh
# Hawk AI browser extension: silent rollout for Linux (Chrome, Chromium, Edge, Brave).
# Run as root from your configuration management (Ansible, Puppet, Salt) or a package's postinst. Safe to run again: it
# rewrites one file of its own (hawk-ai.json) in each browser's managed policy folder.
# It force-installs the extension from {api_base_url} and gives it this machine's name, serial number and OS, so the
# extension enrols by itself and reports to the Hawk AI console: nobody signs in.
# Note: if another policy file in these folders also sets ExtensionInstallForcelist, the browser uses only one of them:
# add this extension's entry there instead.
# To remove Hawk AI (the end of a trial, a machine leaving): run it with the argument uninstall.
set -eu
MODE=install
for ARG in "$@"; do [ "$ARG" = uninstall ] && MODE=uninstall; done

EXTENSION_ID='{_safe(extension_id, "extension id")}'
UPDATE_URL='{_safe(update_url, "update url")}'
API_BASE_URL='{_safe(api_base_url, "api url")}'
TENANT_ID='{_safe(tenant_id, "tenant id")}'
ENROLLMENT_TOKEN='{_safe(token, "token")}'
# A value still reading __HAWK_..._ was never filled in. The test is a pattern, so a find-and-replace of the
# placeholder fills the value without also changing the test.
case "$TENANT_ID" in __HAWK_*__) TENANT_ID="" ;; esac
case "$ENROLLMENT_TOKEN" in __HAWK_*__) ENROLLMENT_TOKEN="" ;; esac
EXTENSION_SETTINGS='{settings_json}'
# true = AI sites show a Hawk AI page ("protection isn't active on this browser yet") until the extension is signed in
# or enrolled and has its policy. false (the default) = they open, with a "protection is not active" banner.
BLOCK_AI_SITES_WHEN_UNPROTECTED={"true" if block_ai_sites_when_unprotected else "false"}
case "$BLOCK_AI_SITES_WHEN_UNPROTECTED" in true|false) ;; *) BLOCK_AI_SITES_WHEN_UNPROTECTED=false ;; esac

if [ "$(id -u)" -ne 0 ]; then echo "Hawk AI: run this script as root." >&2; exit 1; fi

if [ "$MODE" = uninstall ]; then
  for DIR in {dirs}; do
    if [ -e "$DIR/hawk-ai.json" ]; then rm -f "$DIR/hawk-ai.json"; echo "Hawk AI: removed $DIR/hawk-ai.json."; fi
  done
  echo "Hawk AI: removed. The browsers remove the extension at their next policy refresh."
  exit 0
fi

json_escape() {{ printf '%s' "$1" | tr -d '\\000-\\037' | sed -e 's/\\\\/\\\\\\\\/g' -e 's/"/\\\\"/g'; }}
read_dmi() {{ [ -r "/sys/class/dmi/id/$1" ] && tr -d '\\n' < "/sys/class/dmi/id/$1" 2>/dev/null || true; }}

HOST_VALUE=$(hostname -f 2>/dev/null || hostname)
SERIAL=$(read_dmi product_serial)
ASSET_TAG=$(read_dmi chassis_asset_tag)
case "$SERIAL" in ""|0|"Default string"|"To be filled by O.E.M."|"System Serial Number") SERIAL="" ;; esac
case "$ASSET_TAG" in ""|0|"Default string"|"To be filled by O.E.M."|"No Asset Tag"|"Asset-1234567890") ASSET_TAG="" ;; esac
OS_VERSION=$( (. /etc/os-release 2>/dev/null && printf '%s' "${{PRETTY_NAME:-Linux}}") || uname -sr)
OS_USER=$(loginctl list-sessions --no-legend 2>/dev/null | awk '$3 != "root" && $3 != "gdm" {{print $3; exit}}' || true)

# The tenant only when the script names one: a placeholder would win over the tenant people sign in to.
TENANT_LINE=""
if [ -n "$TENANT_ID" ]; then
  TENANT_LINE="\\"tenant_id\\": \\"$TENANT_ID\\","
fi
TOKEN_LINE=""
if [ -n "$ENROLLMENT_TOKEN" ]; then
  TOKEN_LINE="\\"enrollment_token\\": \\"$ENROLLMENT_TOKEN\\","
fi

for DIR in {dirs}; do
  mkdir -p "$DIR"
  case "$DIR" in
    *edge*) BROWSER=edge ;;
    *brave*) BROWSER=brave ;;
    *) BROWSER=chrome ;;
  esac
  TMP="$DIR/.hawk-ai.json.$$"
  cat > "$TMP" <<EOF
{{
  "ExtensionInstallForcelist": ["$EXTENSION_ID;$UPDATE_URL"],
  "ExtensionSettings": $EXTENSION_SETTINGS,
  "3rdparty": {{
    "extensions": {{
      "$EXTENSION_ID": {{
        "api_base_url": "$API_BASE_URL",
        $TENANT_LINE
        $TOKEN_LINE
        "browser": "$BROWSER",
        "hostname": "$(json_escape "$HOST_VALUE")",
        "serial_number": "$(json_escape "$SERIAL")",
        "asset_tag": "$(json_escape "$ASSET_TAG")",
        "os_version": "$(json_escape "$OS_VERSION")",
        "os_user": "$(json_escape "$OS_USER")",
        "enterprise_managed": true,
        "policy_locked": true,
        "block_ai_sites_when_unprotected": $BLOCK_AI_SITES_WHEN_UNPROTECTED
      }}
    }}
  }}
}}
EOF
  chmod 644 "$TMP"
  mv -f "$TMP" "$DIR/hawk-ai.json"
  echo "Hawk AI: policy written to $DIR/hawk-ai.json."
done
if [ -z "$ENROLLMENT_TOKEN" ]; then
  echo "Hawk AI: no enrolment token in this script: the extension is installed, and people sign in in its options."
fi
echo "Hawk AI: done on $HOST_VALUE. Restart the browsers, or wait for their next policy refresh."
"""


def google_admin_policy(
    *, api_base_url: str, tenant_id: str, token: str, block_ai_sites_when_unprotected: bool = False,
) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "api_base_url": {"Value": api_base_url},
        "tenant_id": {"Value": tenant_id},
        "enterprise_managed": {"Value": True},
        "policy_locked": {"Value": True},
        # True: AI sites are blocked with a Hawk AI page until the extension is signed in or enrolled.
        "block_ai_sites_when_unprotected": {"Value": bool(block_ai_sites_when_unprotected)},
    }
    if token != TOKEN_PLACEHOLDER:
        policy["enrollment_token"] = {"Value": token}
    else:
        policy["enrollment_token"] = {"Value": TOKEN_PLACEHOLDER}
    return policy


MANAGED_DEVICE_NOTE = (
    "On Windows and macOS, browsers force-install an extension from outside their web store only on managed "
    "computers: on Windows, joined "
    "to an Active Directory or Microsoft Entra domain or enrolled in Intune (MDM); on a Mac, enrolled in MDM (Jamf, "
    "Kandji, Intune). Chrome Browser Cloud Management enrolment also counts. Elsewhere the policy is written but the "
    "browser does not install the extension (chrome://policy shows the reason). Linux computers need no enrolment."
)
HTTPS_NOTE = (
    "The browsers fetch the extension from this server over HTTPS and must trust its certificate. With the "
    "self-signed certificate, deploy it to the computers' trusted root store first (Intune trusted certificate "
    "profile, a Group Policy, or a Jamf configuration profile), or use a certificate from your company's CA."
)
PLAIN_HTTP_NOTE = (
    "This server's address starts with http://. The browsers still install the extension, since the update feed "
    "gives the package's SHA-256, but the enrolment token and everything the extension reports cross the network "
    "unencrypted. Turn on HTTPS in Settings > HTTPS before you roll the extension out."
)


def rollout_notes(*, api_base_url: str, self_signed: bool) -> list[str]:
    """What has to be true on the computers for a silent rollout to work, shown above the scripts."""

    notes = [MANAGED_DEVICE_NOTE]
    if str(api_base_url).lower().startswith("http://"):
        notes.append(PLAIN_HTTP_NOTE)
    elif self_signed:
        notes.append(HTTPS_NOTE)
    return notes


def guides(*, api_base_url: str) -> list[dict[str, Any]]:
    """The step-by-step silent rollout for each tool (shown in the console's Silent rollout section)."""

    items = [
        {
            "id": "intune", "os": "windows", "tool": "Microsoft Intune", "script": "windows",
            "steps": [
                "Make an enrolment token below and download the Windows script (it carries the token).",
                "In the Intune admin center go to Devices > Scripts and remediations > Platform scripts > Add > Windows 10 and later.",
                f"Upload {SCRIPT_FILES['windows']}. Run this script using the logged on credentials: No (it runs as SYSTEM). Enforce script signature check: No. Run script in 64 bit PowerShell host: Yes.",
                "Assign it to the device groups to cover, and save. Intune runs it on each device at its next check-in.",
                "Open Deployments > Browser devices: each computer appears within minutes of its browser starting.",
            ],
        },
        {
            "id": "gpo", "os": "windows", "tool": "Group Policy (Active Directory)", "script": "windows",
            "steps": [
                "Make an enrolment token below and download the Windows script.",
                f"Copy {SCRIPT_FILES['windows']} to a share every computer can read (for example \\\\domain\\NETLOGON\\hawk-ai).",
                "In Group Policy Management, edit a GPO linked to the computers' OU: Computer Configuration > Policies > Windows Settings > Scripts > Startup > PowerShell Scripts > Add the script.",
                "Computers run it at their next start-up (or after gpupdate /force and a restart), as SYSTEM.",
            ],
        },
        {
            "id": "sccm", "os": "windows", "tool": "Configuration Manager (SCCM / MECM)", "script": "windows",
            "steps": [
                "Make an enrolment token below and download the Windows script.",
                "In the console go to Software Library > Scripts > Create Script, paste the script, approve it, and run it on a device collection.",
                "Or package it: a Package with the program powershell.exe -ExecutionPolicy Bypass -File " + SCRIPT_FILES["windows"] + ", run with administrative rights, whether or not a user is logged on.",
                "Re-run it on a schedule (for example daily) so new computers in the collection get it too.",
            ],
        },
        {
            "id": "jamf", "os": "macos", "tool": "Jamf Pro", "script": "macos",
            "steps": [
                "Make an enrolment token below and download the macOS script.",
                f"In Jamf Pro go to Settings > Computer management > Scripts > New, and paste {SCRIPT_FILES['macos']}.",
                "Make a Policy with the script, trigger Enrollment Complete and Recurring Check-in, frequency Once per computer (or Ongoing to keep the values current), scoped to the Macs to cover.",
                "The script runs as root on each Mac; the browsers install the extension at their next start.",
            ],
        },
        {
            "id": "kandji", "os": "macos", "tool": "Kandji", "script": "macos",
            "steps": [
                "Make an enrolment token below and download the macOS script.",
                "In Kandji go to Library > Add new > Custom Script, and paste the script as the Audit/Remediation script.",
                "Execution frequency: Run every 15 minutes or Run daily; assign it to the Blueprints of the Macs to cover.",
            ],
        },
        {
            "id": "linux", "os": "linux", "tool": "Linux (Ansible, Puppet, Salt, shell)", "script": "linux",
            "steps": [
                "Make an enrolment token below and download the Linux script.",
                f"Run it as root on each machine, for example with Ansible: ansible all -b -m script -a {SCRIPT_FILES['linux']}.",
                "It writes hawk-ai.json into the managed policy folders of Chrome, Chromium, Edge and Brave; restart the browsers.",
            ],
        },
        {
            "id": "google-admin", "os": "chromeos", "tool": "Google Admin console (Chrome Browser Cloud Management)", "script": "google-admin",
            "steps": [
                "Make an enrolment token below.",
                "In admin.google.com go to Devices > Chrome > Apps & extensions > Users & browsers, and choose the organisational unit.",
                f"Add the extension by ID from a custom URL ({api_base_url}/downloads/extension-updates.xml), Installation policy Force install.",
                "In Policy for extensions paste the JSON shown (server, tenant and enrolment token). Machine names and serial numbers come from the endpoint agent or the browser where available.",
                "To remove Hawk AI, take the extension off the organisational unit: the browsers remove it.",
            ],
        },
    ]
    for item in items:
        if item["script"] in UNINSTALL_STEPS:
            item["steps"].append(UNINSTALL_STEPS[item["script"]])
    return items


# Ending a trial or retiring computers: the same script takes Hawk AI's policy away, and the browsers remove the
# extension at their next policy refresh. Other extensions' entries are left as they are.
UNINSTALL_STEPS = {
    "windows": "To remove Hawk AI, run the same script with -Uninstall (in Intune, where scripts take no arguments, upload a copy whose param line reads [switch]$Uninstall = $true). The browsers then remove the extension.",
    "macos": "To remove Hawk AI, run the same script with the argument uninstall (in Jamf, put uninstall in Parameter 4). The browsers then remove the extension.",
    "linux": "To remove Hawk AI, run the same script with the argument uninstall: it deletes hawk-ai.json, and the browsers remove the extension.",
}


def scripts(
    *,
    extension_id: str | None,
    update_url: str,
    api_base_url: str,
    tenant_id: str | None,
    token: str | None,
    block_ai_sites_when_unprotected: bool = False,
) -> dict[str, Any]:
    """The scripts, with the token when one was just made (else TOKEN_PLACEHOLDER).

    Every script also writes block_ai_sites_when_unprotected (extension/managed_schema.json), false unless asked for,
    so the administrator sees the option and can turn it on in one place.
    """

    values = {
        "extension_id": extension_id or EXTENSION_ID_PLACEHOLDER,
        "update_url": update_url,
        "api_base_url": api_base_url,
        "tenant_id": tenant_id or TENANT_PLACEHOLDER,
        "token": token or TOKEN_PLACEHOLDER,
        "block_ai_sites_when_unprotected": bool(block_ai_sites_when_unprotected),
    }
    return {
        "windows": {"fileName": SCRIPT_FILES["windows"], "contentType": "text/plain", "text": windows_powershell(**values)},
        "macos": {"fileName": SCRIPT_FILES["macos"], "contentType": "text/x-shellscript", "text": macos_shell(**values)},
        "linux": {"fileName": SCRIPT_FILES["linux"], "contentType": "text/x-shellscript", "text": linux_shell(**values)},
        "googleAdmin": {
            "fileName": "hawk-ai-extension-google-admin.json",
            "contentType": "application/json",
            "text": json.dumps(google_admin_policy(
                api_base_url=api_base_url,
                tenant_id=values["tenant_id"],
                token=values["token"],
                block_ai_sites_when_unprotected=values["block_ai_sites_when_unprotected"],
            ), indent=2) + "\n",
        },
        "hasToken": bool(token),
        "tokenPlaceholder": TOKEN_PLACEHOLDER,
    }
