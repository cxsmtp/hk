"""Hawk AI in one container, updated by the machine that runs it (Settings → Updates, https://docs.cyquake.com/t/install): what to
set up on the host when the container is not given the container engine's socket (self-update is opt-in), so that it
is still updated by itself every night, without anyone typing the two commands.

- Linux with Podman: a Quadlet unit (``hawk-ai.container``) with ``AutoUpdate=registry``, and Podman's own
  ``podman-auto-update.timer``: systemd runs the container, and Podman pulls the tag and restarts it on the newer image
  (rolling back by itself when the new one does not start).
- Linux with Docker: a small script run by cron, which pulls the tag and makes the container again only when the image
  changed.
- macOS (Podman or Docker): the same script, run by a LaunchAgent every night and at log-in (as the Mac installer's
  ``--auto-update`` does).
- Windows (Podman or Docker): the same in PowerShell, run by a Scheduled Task.

What these install is the tag the installation follows (latest or stable), as the registry serves it: unlike Update now
and auto-update from the page, nothing here checks that the release workflow built and signed it.
"""

from __future__ import annotations

from collections.abc import Mapping

from app.services import appliance


def _hour(hour: int | None) -> int:
    return hour if isinstance(hour, int) and not isinstance(hour, bool) and 0 <= hour <= 23 else 3


def _run_args(tag: str, env: Mapping[str, str]) -> str:
    """The part of `run` after the engine's name: the same container as the install command makes."""

    return appliance.run_command(tag, env, engine="docker", self_update=False).split(" ", 1)[1]


def update_script(engine: str, tag: str, env: Mapping[str, str]) -> str:
    """A POSIX shell script: pull the tag; make the container again only when the image changed."""

    cli = "podman" if engine.startswith("podman") else "docker"
    name = appliance.container_name(env)
    ref = f"{appliance.image(env)}:{tag}"
    machine = "podman machine start >/dev/null 2>&1 || true\n" if engine == "podman-machine" else ""
    return (
        "#!/bin/sh\n"
        "# Hawk AI: update the one container when a newer image is published (Settings → Updates).\n"
        "set -eu\n"
        f"{machine}"
        f"{cli} pull -q {ref} >/dev/null\n"
        f"[ \"$({cli} inspect -f '{{{{.Image}}}}' {name} 2>/dev/null)\" = \"$({cli} image inspect -f '{{{{.Id}}}}' {ref})\" ] && exit 0\n"
        f"echo \"$(date '+%Y-%m-%d %H:%M') updating {name} to the newest {ref}\"\n"
        f"{cli} stop -t 60 {name} && {cli} rm {name}\n"
        f"{cli} {_run_args(tag, env)}\n"
    )


def powershell_script(engine: str, tag: str, env: Mapping[str, str]) -> str:
    cli = "podman" if engine.startswith("podman") else "docker"
    name = appliance.container_name(env)
    ref = f"{appliance.image(env)}:{tag}"
    machine = "podman machine start 2>$null | Out-Null\n" if cli == "podman" else ""
    return (
        "# Hawk AI: update the one container when a newer image is published (Settings → Updates).\n"
        "$ErrorActionPreference = 'Stop'\n"
        f"{machine}"
        f"{cli} pull -q {ref} | Out-Null\n"
        f"$running = {cli} inspect -f '{{{{.Image}}}}' {name}\n"
        f"$newest = {cli} image inspect -f '{{{{.Id}}}}' {ref}\n"
        "if ($running -eq $newest) { exit 0 }\n"
        f"{cli} stop -t 60 {name}\n"
        f"{cli} rm {name}\n"
        f"{cli} {_run_args(tag, env)}\n"
    )


def quadlet(tag: str, env: Mapping[str, str]) -> str:
    """Podman's Quadlet unit for the same container: systemd runs it, podman auto-update keeps it on the newest image."""

    https_port = appliance._port(env, "PORT", 443)
    http_port = appliance._port(env, "HTTP_REDIRECT_PORT", 80)
    return (
        "[Unit]\n"
        "Description=Hawk AI (one container)\n"
        "Wants=network-online.target\n"
        "After=network-online.target\n"
        "\n"
        "[Container]\n"
        f"ContainerName={appliance.container_name(env)}\n"
        f"Image={appliance.image(env)}:{tag}\n"
        "AutoUpdate=registry\n"
        f"PublishPort={https_port}:8443\n"
        f"PublishPort={http_port}:8080\n"
        f"Volume={appliance.volume_name(env)}:/data\n"
        "PodmanArgs=--stop-timeout=60\n"
        "\n"
        "[Service]\n"
        "Restart=always\n"
        "TimeoutStartSec=900\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def host_automation(tag: str = "latest", env: Mapping[str, str] | None = None, *, hour: int | None = None) -> list[dict[str, object]]:
    """Every way to have the machine update the container by itself, Podman first then Docker, per system. ``tag`` is
    the channel the installation follows; ``hour`` the hour it updates in (Settings → Updates), else 03:15."""

    env = appliance._env(env)
    tag = tag if tag in ("latest", "stable") else "latest"
    at = _hour(hour)
    name = appliance.container_name(env)
    unit = quadlet(tag, env)
    out: list[dict[str, object]] = []

    out.append(
        {
            "id": "linux-podman",
            "system": "linux",
            "engine": "podman",
            "label": "Linux · Podman (Quadlet)",
            "lines": [
                f"podman stop -t 60 {name} && podman rm {name}",
                "mkdir -p ~/.config/containers/systemd ~/.config/systemd/user/podman-auto-update.timer.d",
                f"cat > ~/.config/containers/systemd/{name}.container <<'EOF'\n{unit}EOF",
                f"printf '[Timer]\\nOnCalendar=\\nOnCalendar=*-*-* {at:02d}:15:00\\n' > ~/.config/systemd/user/podman-auto-update.timer.d/hour.conf",
                f"systemctl --user daemon-reload && systemctl --user start {name}",
                "systemctl --user enable --now podman-auto-update.timer",
                'loginctl enable-linger "$USER"',
            ],
            "note": f"systemd runs the container; every night at {at:02d}:15 podman auto-update pulls {tag} and restarts it on a newer image, going back by itself when it does not start. Rootful Podman: put the file in /etc/containers/systemd and use sudo systemctl without --user.",
        }
    )
    out.append(
        {
            "id": "linux-docker",
            "system": "linux",
            "engine": "docker",
            "label": "Linux · Docker (cron)",
            "lines": [
                f"sudo tee /usr/local/bin/hawk-ai-update >/dev/null <<'EOF'\n{update_script('docker', tag, env)}EOF",
                "sudo chmod 0755 /usr/local/bin/hawk-ai-update",
                f"echo '15 {at} * * * root /usr/local/bin/hawk-ai-update >> /var/log/hawk-ai-update.log 2>&1' | sudo tee /etc/cron.d/hawk-ai-update",
            ],
            "note": f"Every night at {at:02d}:15 the script pulls {tag} and makes the container again only when the image changed. Log: /var/log/hawk-ai-update.log.",
        }
    )
    for engine, label in (("podman", "Podman"), ("docker", "Docker")):
        folder = "$HOME/Library/Application Support/Hawk AI"
        agent = "$HOME/Library/LaunchAgents/ai.hawk.update.plist"
        path = "/opt/podman/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
        plist = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            "  <key>Label</key><string>ai.hawk.update</string>\n"
            f'  <key>ProgramArguments</key><array><string>/bin/sh</string><string>{folder}/hawk-ai-update.sh</string></array>\n'
            f"  <key>EnvironmentVariables</key><dict><key>PATH</key><string>{path}</string></dict>\n"
            f"  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>{at}</integer><key>Minute</key><integer>15</integer></dict>\n"
            "  <key>RunAtLoad</key><true/>\n"
            "  <key>StandardOutPath</key><string>$HOME/Library/Logs/hawk-ai-update.log</string>\n"
            "  <key>StandardErrorPath</key><string>$HOME/Library/Logs/hawk-ai-update.log</string>\n"
            "</dict></plist>\n"
        )
        out.append(
            {
                "id": f"macos-{engine}",
                "system": "macos",
                "engine": engine,
                "label": f"macOS · {label} (LaunchAgent)",
                "lines": [
                    f'mkdir -p "{folder}" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"',
                    f"cat > \"{folder}/hawk-ai-update.sh\" <<'EOF'\n{update_script('podman-machine' if engine == 'podman' else 'docker', tag, env)}EOF",
                    f"cat > \"{agent}\" <<EOF\n{plist}EOF",
                    f'launchctl unload "{agent}" 2>/dev/null; launchctl load "{agent}"',
                ],
                "note": f"Every night at {at:02d}:15 and at log-in. Log: ~/Library/Logs/hawk-ai-update.log. Turn off: launchctl unload \"{agent}\".",
            }
        )
    for engine, label in (("podman", "Podman"), ("docker", "Docker")):
        script = "$env:LOCALAPPDATA\\HawkAI\\hawk-ai-update.ps1"
        out.append(
            {
                "id": f"windows-{engine}",
                "system": "windows",
                "engine": engine,
                "label": f"Windows · {label} (Scheduled Task)",
                "lines": [
                    'New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\\HawkAI" | Out-Null',
                    f"@'\n{powershell_script(engine, tag, env)}'@ | Set-Content -Encoding UTF8 \"{script}\"",
                    (
                        "Register-ScheduledTask -TaskName 'Hawk AI update' -Force "
                        f"-Trigger (New-ScheduledTaskTrigger -Daily -At '{at:02d}:15') "
                        f"-Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument \"-NoProfile -ExecutionPolicy Bypass -File `\"{script}`\"\")"
                    ),
                ],
                "note": f"In PowerShell, as the user who runs {label}. Every day at {at:02d}:15 while you are signed in. Turn off: Unregister-ScheduledTask -TaskName 'Hawk AI update'.",
            }
        )
    return out
