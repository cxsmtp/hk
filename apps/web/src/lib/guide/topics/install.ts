import type { GuideTopic } from "../types";

/** infra/Dockerfile.appliance and deploy/appliance/compose.yaml (one container), deploy/install.sh, deploy/.env.example,
 * deploy/compose.yaml and app/services/first_run_service.py. */
export const install: GuideTopic = {
  slug: "install",
  title: "Install on one Linux machine",
  summary: "One command that pulls Hawk AI as one image and runs it (Podman or Docker), how to update it, how to let it update itself or have the machine update it, the same on macOS and Windows with Podman (and how to trust its certificate), and for larger installations the installer, the settings in deploy/.env and the first administrator's sign-in.",
  sections: [
    {
      id: "one-command",
      title: "Install with one command",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "On any Linux machine with Podman or Docker, one command pulls Hawk AI as one image and runs it: the database, Redis, the API, the background work, the console and the HTTPS proxy, in one container, with everything they keep in one volume. Put the name people will type in their browser after `HAWK_HOST`:",
        },
        {
          kind: "commands",
          caption: "Install and start:",
          variants: [
            { label: "Podman", lines: ["podman run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data -e HAWK_HOST=hawk.example.com ghcr.io/cxsmtp/hk-appliance:latest"], note: "As an ordinary user (rootless), Podman publishes ports above 1024 only: use -p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080, or run it with sudo." },
            { label: "Docker", lines: ["docker run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data -e HAWK_HOST=hawk.example.com ghcr.io/cxsmtp/hk-appliance:latest"] },
          ],
        },
        {
          kind: "commands",
          caption: "Then read the first administrator's sign-in (shown once, after a minute or two):",
          variants: [
            { label: "Podman", lines: ["podman logs hawk-ai"] },
            { label: "Docker", lines: ["docker logs hawk-ai"] },
          ],
        },
        {
          kind: "list",
          items: [
            "Open `https://` and the name you gave, and sign in with the email and password in the log. Until you upload your own certificate (or set `LETSENCRYPT_DOMAIN`), the browser warns about the self-signed one.",
            "The first start makes the secrets, the database and the first administrator in the volume (`hawk-ai`); later starts bring the database up to the image's version and start. Nothing is lost when the container is removed: only `docker volume rm hawk-ai` deletes the data.",
            "Settings given with `-e` (`HAWK_HOST`, `PORT`, `TZ`, `LETSENCRYPT_DOMAIN`, the email settings …) are kept in the volume, so later commands need none of them. The first start also reads `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `FIRST_ADMIN`, `ACCEPT_TERMS` and `ORGANISATION_NAME`, as described below.",
            "Ports 443 (HTTPS) and 80 (plain http, redirected; Let's Encrypt checks the name there) must be free. On other ports, say so with `PORT` and `HTTP_REDIRECT_PORT`, for example `-p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080`. Podman takes the same command with `podman` in place of `docker` (as an ordinary user, on ports above 1024).",
            "Lost the first password? `docker exec -it hawk-ai hawk python -m app.cli.reset_admin` sets a new temporary one. Restart with `docker restart -t 60 hawk-ai`.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Prefer compose? `deploy/appliance/compose.yaml` runs the same container on the same volume, read-only and with only the capabilities it needs: `HAWK_HOST=hawk.example.com docker compose -f deploy/appliance/compose.yaml up -d`, then `docker logs hawk-ai`.",
        },
      ],
    },
    {
      id: "one-command-update",
      title: "Update the one container",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "Started for self-update (next section), Hawk AI updates itself: [Settings → Updates](/settings/updates) has **Update now** and auto-update, as with the updater. Otherwise, pull the newer image, then make the container again on the same volume. Settings → Updates lists the versions and shows these two commands for the one you choose (in place of a version, `latest` or `stable`), with your container's names; going back to an older version works the same way.",
        },
        {
          kind: "note",
          tone: "info",
          text: "These use the default ports, 443 and 80. Installed on others (`PORT` and `HTTP_REDIRECT_PORT`, for example 8443 and 8080 with rootless Podman, macOS or Windows), put yours after `-p`, or copy the commands from [Settings → Updates](/settings/updates): it fills in the ports, names and socket of the container that is running.",
        },
        {
          kind: "commands",
          caption: "On the machine that runs Hawk AI:",
          variants: [
            {
              "label": "Podman",
              "lines": [
                "podman pull ghcr.io/cxsmtp/hk-appliance:latest",
                "podman stop -t 60 hawk-ai && podman rm hawk-ai && podman run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v \"$XDG_RUNTIME_DIR/podman/podman.sock:/run/hawk/engine.sock\" -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ]
            },
            {
              "label": "Docker",
              "lines": [
                "docker pull ghcr.io/cxsmtp/hk-appliance:latest",
                "docker stop -t 60 hawk-ai && docker rm hawk-ai && docker run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v /var/run/docker.sock:/run/hawk/engine.sock -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ]
            }
          ],
        },
        {
          kind: "p",
          text: "The new container finds the database, the secrets and the settings in the volume, brings the database up to its version and starts; `docker logs hawk-ai` shows it. Make a backup first from [Settings → Backups & health](/settings/backups): backups and restores work as described in [Backups](/settings/guide/backups), and the page shows the one-container commands where they differ.",
        },
      ],
    },
    {
      id: "self-update",
      title: "Let it update itself (optional)",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "A container cannot replace itself on its own: it needs the container engine. Started with the engine's socket (and the label it finds itself by), Hawk AI updates itself from [Settings → Updates](/settings/updates), by **Update now** or auto-update, on the channel and in the hour chosen there. It checks the version as for any update (the registry's digest and the release workflow's signature), downloads it, takes a backup, then a short-lived helper container of the new version stops this one, keeps it aside with its database, starts the new one with the same settings (name, volume, ports, environment, restart policy, network) and waits up to 150 s for it to be healthy. If it does not come up, the helper removes it and starts the version before, with its data. The page shows the switch and reloads on the new version.",
        },
        {
          kind: "note",
          tone: "warn",
          text: "The socket is powerful: with Docker or rootful Podman it is as good as root on the machine. Hawk AI uses it only for the few calls an update needs (pull its own image by digest; inspect, create, start, stop, rename and remove its own container, its `-previous` copy and the helper, all labelled `ai.hawk.appliance`), refuses anything else, and logs every step in the container's log. Only the root-run self-update service in the container holds it; the API, the console and the background work never do. Prefer **rootless Podman**: its socket gives no more than the user who runs it already has.",
        },
        {
          kind: "note",
          tone: "info",
          text: "These use the default ports, 443 and 80. Installed on others (`PORT` and `HTTP_REDIRECT_PORT`, for example 8443 and 8080 with rootless Podman, macOS or Windows), put yours after `-p`, or copy the commands from [Settings → Updates](/settings/updates): it fills in the ports, names and socket of the container that is running.",
        },
        {
          kind: "commands",
          caption: "Make the container again with the socket (the same volume: nothing is lost; for a new installation, add `-e HAWK_HOST=hawk.example.com` before the image). Settings → Updates shows these with your container's names and ports:",
          variants: [
            {
              "label": "Podman (rootless, recommended)",
              "lines": [
                "systemctl --user enable --now podman.socket",
                "loginctl enable-linger \"$USER\"",
                "podman stop -t 60 hawk-ai && podman rm hawk-ai",
                "podman run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v \"$XDG_RUNTIME_DIR/podman/podman.sock:/run/hawk/engine.sock\" -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ],
              "note": "The socket of your own user's Podman: the container can do no more than you can. enable-linger keeps it running when you sign out."
            },
            {
              "label": "Podman (rootful)",
              "lines": [
                "sudo systemctl enable --now podman.socket",
                "sudo podman stop -t 60 hawk-ai && sudo podman rm hawk-ai",
                "sudo podman run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v /run/podman/podman.sock:/run/hawk/engine.sock -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ],
              "note": "The system's Podman socket is as powerful as root on this machine: prefer rootless Podman."
            },
            {
              "label": "Podman on macOS",
              "lines": [
                "podman machine start",
                "podman stop -t 60 hawk-ai && podman rm hawk-ai",
                "podman run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v \"$(podman info --format '{{.Host.RemoteSocket.Path}}' | sed 's|^unix://||'):/run/hawk/engine.sock\" -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ],
              "note": "Podman's own Linux machine runs the container; podman info says where its socket is."
            },
            {
              "label": "Podman on Windows (PowerShell)",
              "lines": [
                "podman machine start",
                "podman stop -t 60 hawk-ai",
                "podman rm hawk-ai",
                "podman run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v \"$((podman info --format '{{.Host.RemoteSocket.Path}}') -replace '^unix://',''):/run/hawk/engine.sock\" -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ],
              "note": "Podman's own Linux machine runs the container; podman info says where its socket is."
            },
            {
              "label": "Docker",
              "lines": [
                "docker stop -t 60 hawk-ai && docker rm hawk-ai",
                "docker run -d --name hawk-ai --restart unless-stopped --label ai.hawk.appliance=app --security-opt label=disable -v /var/run/docker.sock:/run/hawk/engine.sock -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"
              ],
              "note": "Docker's socket is as powerful as root on this machine: only on a machine that runs nothing but Hawk AI."
            }
          ],
        },
        {
          kind: "list",
          items: [
            "Without the socket, or when it does not answer, Settings → Updates says why (for example **Hawk AI can't reach the container engine on this machine**) and shows the two commands to type, and these.",
            "With SELinux (Fedora, RHEL), the engine refuses a container its socket unless `--security-opt label=disable` is given, as above. A socket Hawk AI may not use is reported as **permission denied**, with what to change.",
            "Running the container with compose? `deploy/appliance/compose.yaml` has the socket and the label as two commented lines to turn on.",
            "To see the commands for your own container, with its names and ports: `podman exec hawk-ai hawk-appliance commands --self-update` (or `docker exec`).",
          ],
        },
      ],
    },
    {
      id: "host-auto-update",
      title: "Or let the machine update it",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "Without giving Hawk AI the socket, the machine itself can install the newest image of the channel every night (03:15 here; Settings → Updates uses the hour chosen there): on Linux with Podman, Podman's own auto-update (a Quadlet unit, run by systemd, with `AutoUpdate=registry`); otherwise a small script that pulls the tag and makes the container again only when the image changed, run by cron (Linux), a LaunchAgent (macOS) or a Scheduled Task (Windows).",
        },
        {
          kind: "note",
          tone: "info",
          text: "These use the default ports, 443 and 80. Installed on others (`PORT` and `HTTP_REDIRECT_PORT`, for example 8443 and 8080 with rootless Podman, macOS or Windows), put yours after `-p`, or copy the commands from [Settings → Updates](/settings/updates): it fills in the ports, names and socket of the container that is running.",
        },
        {
          kind: "note",
          tone: "info",
          text: "These install what the registry serves under the tag (`latest` or `stable`): unlike Update now and auto-update from the page, they do not check that the release workflow built and signed it, and only Podman's auto-update goes back by itself when the new version does not start. For production, follow `stable`.",
        },
        {
          kind: "commands",
          caption: "On the machine that runs Hawk AI:",
          variants: [
            {
              "label": "Linux · Podman (Quadlet)",
              "lines": [
                "podman stop -t 60 hawk-ai && podman rm hawk-ai",
                "mkdir -p ~/.config/containers/systemd ~/.config/systemd/user/podman-auto-update.timer.d",
                "cat > ~/.config/containers/systemd/hawk-ai.container <<'EOF'\n[Unit]\nDescription=Hawk AI (one container)\nWants=network-online.target\nAfter=network-online.target\n\n[Container]\nContainerName=hawk-ai\nImage=ghcr.io/cxsmtp/hk-appliance:latest\nAutoUpdate=registry\nPublishPort=443:8443\nPublishPort=80:8080\nVolume=hawk-ai:/data\nPodmanArgs=--stop-timeout=60\n\n[Service]\nRestart=always\nTimeoutStartSec=900\n\n[Install]\nWantedBy=default.target\nEOF",
                "printf '[Timer]\\nOnCalendar=\\nOnCalendar=*-*-* 03:15:00\\n' > ~/.config/systemd/user/podman-auto-update.timer.d/hour.conf",
                "systemctl --user daemon-reload && systemctl --user start hawk-ai",
                "systemctl --user enable --now podman-auto-update.timer",
                "loginctl enable-linger \"$USER\""
              ],
              "note": "systemd runs the container; every night at 03:15 podman auto-update pulls latest and restarts it on a newer image, going back by itself when it does not start. Rootful Podman: put the file in /etc/containers/systemd and use sudo systemctl without --user."
            },
            {
              "label": "Linux · Docker (cron)",
              "lines": [
                "sudo tee /usr/local/bin/hawk-ai-update >/dev/null <<'EOF'\n#!/bin/sh\n# Hawk AI: update the one container when a newer image is published (Settings → Updates).\nset -eu\ndocker pull -q ghcr.io/cxsmtp/hk-appliance:latest >/dev/null\n[ \"$(docker inspect -f '{{.Image}}' hawk-ai 2>/dev/null)\" = \"$(docker image inspect -f '{{.Id}}' ghcr.io/cxsmtp/hk-appliance:latest)\" ] && exit 0\necho \"$(date '+%Y-%m-%d %H:%M') updating hawk-ai to the newest ghcr.io/cxsmtp/hk-appliance:latest\"\ndocker stop -t 60 hawk-ai && docker rm hawk-ai\ndocker run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest\nEOF",
                "sudo chmod 0755 /usr/local/bin/hawk-ai-update",
                "echo '15 3 * * * root /usr/local/bin/hawk-ai-update >> /var/log/hawk-ai-update.log 2>&1' | sudo tee /etc/cron.d/hawk-ai-update"
              ],
              "note": "Every night at 03:15 the script pulls latest and makes the container again only when the image changed. Log: /var/log/hawk-ai-update.log."
            },
            {
              "label": "macOS · Podman (LaunchAgent)",
              "lines": [
                "mkdir -p \"$HOME/Library/Application Support/Hawk AI\" \"$HOME/Library/LaunchAgents\" \"$HOME/Library/Logs\"",
                "cat > \"$HOME/Library/Application Support/Hawk AI/hawk-ai-update.sh\" <<'EOF'\n#!/bin/sh\n# Hawk AI: update the one container when a newer image is published (Settings → Updates).\nset -eu\npodman machine start >/dev/null 2>&1 || true\npodman pull -q ghcr.io/cxsmtp/hk-appliance:latest >/dev/null\n[ \"$(podman inspect -f '{{.Image}}' hawk-ai 2>/dev/null)\" = \"$(podman image inspect -f '{{.Id}}' ghcr.io/cxsmtp/hk-appliance:latest)\" ] && exit 0\necho \"$(date '+%Y-%m-%d %H:%M') updating hawk-ai to the newest ghcr.io/cxsmtp/hk-appliance:latest\"\npodman stop -t 60 hawk-ai && podman rm hawk-ai\npodman run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest\nEOF",
                "cat > \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\" <<EOF\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>ai.hawk.update</string>\n  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$HOME/Library/Application Support/Hawk AI/hawk-ai-update.sh</string></array>\n  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/podman/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>\n  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>15</integer></dict>\n  <key>RunAtLoad</key><true/>\n  <key>StandardOutPath</key><string>$HOME/Library/Logs/hawk-ai-update.log</string>\n  <key>StandardErrorPath</key><string>$HOME/Library/Logs/hawk-ai-update.log</string>\n</dict></plist>\nEOF",
                "launchctl unload \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\" 2>/dev/null; launchctl load \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\""
              ],
              "note": "Every night at 03:15 and at log-in. Log: ~/Library/Logs/hawk-ai-update.log. Turn off: launchctl unload \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\"."
            },
            {
              "label": "macOS · Docker (LaunchAgent)",
              "lines": [
                "mkdir -p \"$HOME/Library/Application Support/Hawk AI\" \"$HOME/Library/LaunchAgents\" \"$HOME/Library/Logs\"",
                "cat > \"$HOME/Library/Application Support/Hawk AI/hawk-ai-update.sh\" <<'EOF'\n#!/bin/sh\n# Hawk AI: update the one container when a newer image is published (Settings → Updates).\nset -eu\ndocker pull -q ghcr.io/cxsmtp/hk-appliance:latest >/dev/null\n[ \"$(docker inspect -f '{{.Image}}' hawk-ai 2>/dev/null)\" = \"$(docker image inspect -f '{{.Id}}' ghcr.io/cxsmtp/hk-appliance:latest)\" ] && exit 0\necho \"$(date '+%Y-%m-%d %H:%M') updating hawk-ai to the newest ghcr.io/cxsmtp/hk-appliance:latest\"\ndocker stop -t 60 hawk-ai && docker rm hawk-ai\ndocker run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest\nEOF",
                "cat > \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\" <<EOF\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>ai.hawk.update</string>\n  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$HOME/Library/Application Support/Hawk AI/hawk-ai-update.sh</string></array>\n  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/podman/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>\n  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>15</integer></dict>\n  <key>RunAtLoad</key><true/>\n  <key>StandardOutPath</key><string>$HOME/Library/Logs/hawk-ai-update.log</string>\n  <key>StandardErrorPath</key><string>$HOME/Library/Logs/hawk-ai-update.log</string>\n</dict></plist>\nEOF",
                "launchctl unload \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\" 2>/dev/null; launchctl load \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\""
              ],
              "note": "Every night at 03:15 and at log-in. Log: ~/Library/Logs/hawk-ai-update.log. Turn off: launchctl unload \"$HOME/Library/LaunchAgents/ai.hawk.update.plist\"."
            },
            {
              "label": "Windows · Podman (Scheduled Task)",
              "lines": [
                "New-Item -ItemType Directory -Force \"$env:LOCALAPPDATA\\HawkAI\" | Out-Null",
                "@'\n# Hawk AI: update the one container when a newer image is published (Settings → Updates).\n$ErrorActionPreference = 'Stop'\npodman machine start 2>$null | Out-Null\npodman pull -q ghcr.io/cxsmtp/hk-appliance:latest | Out-Null\n$running = podman inspect -f '{{.Image}}' hawk-ai\n$newest = podman image inspect -f '{{.Id}}' ghcr.io/cxsmtp/hk-appliance:latest\nif ($running -eq $newest) { exit 0 }\npodman stop -t 60 hawk-ai\npodman rm hawk-ai\npodman run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest\n'@ | Set-Content -Encoding UTF8 \"$env:LOCALAPPDATA\\HawkAI\\hawk-ai-update.ps1\"",
                "Register-ScheduledTask -TaskName 'Hawk AI update' -Force -Trigger (New-ScheduledTaskTrigger -Daily -At '03:15') -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument \"-NoProfile -ExecutionPolicy Bypass -File `\"$env:LOCALAPPDATA\\HawkAI\\hawk-ai-update.ps1`\"\")"
              ],
              "note": "In PowerShell, as the user who runs Podman. Every day at 03:15 while you are signed in. Turn off: Unregister-ScheduledTask -TaskName 'Hawk AI update'."
            },
            {
              "label": "Windows · Docker (Scheduled Task)",
              "lines": [
                "New-Item -ItemType Directory -Force \"$env:LOCALAPPDATA\\HawkAI\" | Out-Null",
                "@'\n# Hawk AI: update the one container when a newer image is published (Settings → Updates).\n$ErrorActionPreference = 'Stop'\ndocker pull -q ghcr.io/cxsmtp/hk-appliance:latest | Out-Null\n$running = docker inspect -f '{{.Image}}' hawk-ai\n$newest = docker image inspect -f '{{.Id}}' ghcr.io/cxsmtp/hk-appliance:latest\nif ($running -eq $newest) { exit 0 }\ndocker stop -t 60 hawk-ai\ndocker rm hawk-ai\ndocker run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest\n'@ | Set-Content -Encoding UTF8 \"$env:LOCALAPPDATA\\HawkAI\\hawk-ai-update.ps1\"",
                "Register-ScheduledTask -TaskName 'Hawk AI update' -Force -Trigger (New-ScheduledTaskTrigger -Daily -At '03:15') -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument \"-NoProfile -ExecutionPolicy Bypass -File `\"$env:LOCALAPPDATA\\HawkAI\\hawk-ai-update.ps1`\"\")"
              ],
              "note": "In PowerShell, as the user who runs Docker. Every day at 03:15 while you are signed in. Turn off: Unregister-ScheduledTask -TaskName 'Hawk AI update'."
            }
          ],
        },
      ],
    },
    {
      id: "podman-mac-windows",
      title: "macOS and Windows (Podman)",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "To try Hawk AI on a Mac or a Windows PC, run the same one container in Podman. Podman runs containers in a small Linux machine of its own, so the steps are the same on both.",
        },
        {
          kind: "steps",
          items: [
            "Install **Podman Desktop** from podman-desktop.io and open it once: it installs Podman itself.",
            "Make and start Podman's Linux machine (once; after a restart of the computer, only `podman machine start`).",
            "Start Hawk AI with the command below. It uses ports 8443 (HTTPS) and 8080 (plain http), which need no administrator rights.",
            "Read the first administrator's sign-in with `podman logs hawk-ai` (after a minute or two), then open https://localhost:8443 and sign in. The browser warns about the self-signed certificate: see the next section.",
          ],
        },
        {
          kind: "code",
          caption: "In a terminal (macOS) or PowerShell (Windows):",
          lines: ["podman machine init", "podman machine start"],
        },
        {
          kind: "commands",
          caption: "Install and start Hawk AI (Docker Desktop takes the same command with `docker`):",
          variants: [
            { label: "Podman", lines: ["podman run -d --name hawk-ai -p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080 -e HAWK_HOST=localhost -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"] },
            { label: "Docker", lines: ["docker run -d --name hawk-ai -p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080 -e HAWK_HOST=localhost -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest"] },
          ],
        },
        {
          kind: "commands",
          caption: "Update: make the container again from the newest image, on the same volume (the data, secrets and settings are kept). To have it update itself, or the Mac or PC update it every night, see the two sections above.",
          variants: [
            {
              label: "Podman",
              lines: [
                "podman stop -t 60 hawk-ai && podman rm hawk-ai",
                "podman run -d --pull=always --name hawk-ai -p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080 -e HAWK_HOST=localhost -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest",
              ],
            },
            {
              label: "Docker",
              lines: [
                "docker stop -t 60 hawk-ai && docker rm hawk-ai",
                "docker run -d --pull=always --name hawk-ai -p 8443:8443 -p 8080:8080 -e PORT=8443 -e HTTP_REDIRECT_PORT=8080 -e HAWK_HOST=localhost -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:latest",
              ],
            },
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Installed with the installer image instead (`ghcr.io/cxsmtp/hk-installer`, which needs `podman machine set --rootful`)? Update by running that same installer command again: it pulls the newer version and keeps your settings and data. Other people on your network reach Hawk AI only if `HAWK_HOST` is a name or address they can type, not `localhost`.",
        },
      ],
    },
    {
      id: "trust-certificate",
      title: "Trust the self-signed certificate (for the browser extension)",
      who: "Whoever runs the server, and each person testing the browser extension",
      blocks: [
        {
          kind: "p",
          text: "Until you upload your own certificate on [Settings → HTTPS](/settings/https), Hawk AI uses a self-signed one. You can click past the browser's warning for the console, but the browser extension cannot: it does not reach the server until the computer trusts the certificate. Copy it out of the container, then trust it as below, and restart the browser.",
        },
        {
          kind: "commands",
          caption: "Copy the certificate to the current folder:",
          variants: [
            { label: "Podman", lines: ["podman cp hawk-ai:/data/hawk/tls/self-signed.crt hawk-ai.crt"] },
            { label: "Docker", lines: ["docker cp hawk-ai:/data/hawk/tls/self-signed.crt hawk-ai.crt"] },
          ],
        },
        {
          kind: "steps",
          items: [
            "**macOS:** double-click `hawk-ai.crt`: Keychain Access opens and adds it to the **login** keychain (choose **System** to trust it for every user of the Mac). Double-click the certificate in the list, open **Trust**, set **When using this certificate** to **Always Trust**, close the window and enter your password.",
            "**Windows:** press Windows+R, type `certmgr.msc` and press Enter. Right-click **Trusted Root Certification Authorities** → **All Tasks** → **Import**, choose `hawk-ai.crt`, keep the store **Trusted Root Certification Authorities**, finish, and answer **Yes** to the security warning.",
            "Restart the browser, open https://localhost:8443 (or the name in `HAWK_HOST`): it should open without a warning. Then sign in from the extension's options.",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "Trust only a certificate you copied from your own Hawk AI server. Hawk AI makes a new self-signed certificate when `HAWK_HOST` changes or the old one is about to expire; trust the new one the same way.",
        },
      ],
    },
    {
      id: "larger-installations",
      title: "Larger installations: the installer",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "For larger installations, Hawk AI also runs as separate containers, each with its own memory cap, PostgreSQL over TLS on a network of its own, and the updater, which installs updates from Settings → Updates in one click. The rest of this page describes that installation, made by `deploy/install.sh`.",
        },
      ],
    },
    {
      id: "what-you-need",
      title: "What you need",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "list",
          items: [
            "A Linux machine (a virtual machine is fine) with **Docker** and its **compose plugin**, and Docker running. The installer checks all three and says how to put each right: on Ubuntu `curl -fsSL https://get.docker.com | sh` installs Docker, `apt-get install -y docker-compose-plugin` the compose plugin, and `systemctl start docker` starts it.",
            "Root access: the installer runs as root (it asks for `sudo` by itself), because it gives each secret file to the user of the container that reads it.",
            "A copy of the Hawk AI folder (the one that holds `deploy/`) on that machine. Commands in this guide are typed in that folder.",
            "Two free ports: `PORT` (3000) for HTTPS and `HTTP_REDIRECT_PORT` (80) for plain http, which is redirected to HTTPS and where Let's Encrypt checks the name.",
            "Internet access to download the published images (from ghcr.io), or to build them from the folder (`HAWK_BUILD=1`). Published images exist for amd64 and arm64.",
          ],
        },
        {
          kind: "p",
          text: "Hawk AI does not check the machine's memory or processors itself. It runs these services: proxy (the one address people use), web (the console), api, worker and beat (background work), postgres and redis, a short migrate step at every start and, with the published images, the updater.",
        },
      ],
    },
    {
      id: "run-the-installer",
      title: "Run the installer",
      who: "Whoever runs the server",
      blocks: [
        { kind: "code", caption: "In the Hawk AI folder:", lines: ["sudo deploy/install.sh"] },
        {
          kind: "steps",
          items: [
            "It checks Docker and its compose plugin.",
            "The first time, it copies `deploy/.env.example` to `deploy/.env` (readable by root only) and fills in `HAWK_DATA_DIR`, then asks which name or address people will type in their browser (Enter takes this machine's address) and writes it as `HAWK_HOST`, all in the same run. Without a keyboard (a script), give it as `HAWK_HOST=hawk.example.com sudo deploy/install.sh`, or set it in `deploy/.env`. Your own settings in `deploy/.env` are never overwritten.",
            "It creates the data folder (`HAWK_DATA_DIR`, default `/var/lib/hawk-ai`) and, the first time only, the secrets in its `secrets` folder: the database and Redis passwords and the application keys. Back this folder up with the database.",
            "It downloads the published images of the folder's version (or of `HAWK_RELEASE`) and starts everything. With `HAWK_BUILD=1`, or when the download fails on a first install, it builds them from the folder instead and says so. It writes into `deploy/.env` which images it started (by digest) and the updater's profile, below a line saying they are kept by the installer, so `docker compose -f deploy/compose.yaml up -d` and `run` start the same version; the updater keeps them current after every update or rollback from Settings → Updates.",
            "It waits until the API answers `/health/ready` (at most 600 seconds; `HAWK_WAIT_SECONDS` changes that), then prints the address and the first administrator's sign-in.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Building behind a company proxy that inspects HTTPS? Give its CA certificate to the build in `HAWK_BUILD_CA_FILE`, for example `HAWK_BUILD_CA_FILE=/path/to/ca.pem deploy/install.sh` typed as a normal user: the installer asks for sudo by itself and keeps that setting.",
        },
      ],
    },
    {
      id: "settings",
      title: "The settings in deploy/.env",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "Change a setting in `deploy/.env`, then run `sudo deploy/install.sh` again: it brings the running services up to date. Empty means the default.",
        },
        {
          kind: "table",
          head: ["Setting", "Default", "What it does"],
          rows: [
            ["`HAWK_DATA_DIR`", "`/var/lib/hawk-ai`", "Where the secrets and certificates live, outside the Hawk AI folder. Must be an absolute path."],
            ["`BIND_ADDRESS`", "`127.0.0.1`", "Which address of this machine answers. The default answers this machine only: set `0.0.0.0` (or one interface's address) to serve other machines."],
            ["`PORT`", "`3000`", "The HTTPS port people use. `443` for the usual https address."],
            ["`HAWK_HOST`", "`localhost`", "The name or address people type in their browser."],
            ["`PUBLIC_URL`", "empty", "The full address, when it is not `https://HAWK_HOST:PORT` (for example behind another proxy on port 443). Links in emails point here."],
            ["`HTTP_REDIRECT_PORT`", "`80`", "Plain http, redirected to HTTPS while HTTPS only. Let's Encrypt needs 80; set another port if 80 is taken."],
            ["`HTTPS`", "`on`", "The starting point only: `on` (HTTPS only), `off` (plain http) or `both`. Once changed under Settings → HTTPS, the page's choice wins."],
            ["`TZ`", "`UTC`", "Time zone for scheduled work, such as `Asia/Dubai`."],
            ["`BACKUP_DIR`", "`HAWK_DATA_DIR`/backups", "Where backups go. Better on another disk or a network share. Must be an absolute path."],
            ["`HAWK_RELEASE`", "this folder's version", "The published images to run, with the updater, so owners and admins update from Settings → Updates: `latest`, `stable` or a version such as `0.2.0`. A first install fills it in with the folder's version. Empty (on a server already installed) or `HAWK_BUILD=1`: build the images from this folder."],
            ["`ADMIN_EMAIL`", "`admin@hawk.local`", "The first administrator's email. With `ADMIN_PASSWORD` too, that is their first password instead of a generated one."],
            ["`FIRST_ADMIN`", "empty", "`setup-code`: print a setup code in the log instead, and create the first administrator on the sign-in page."],
            ["`ACCEPT_TERMS`", "empty", "An email: the person deploying accepts the licence agreement for the organisation and everyone, on record (a copy is emailed to them)."],
            ["`ORGANISATION_NAME`", "empty", "The organisation's name (otherwise the administrator gives it when accepting the terms)."],
            ["`LICENSOR_LEGAL_NAME`, `LICENSOR_ADDRESS`, `LICENSOR_NOTICE_EMAIL`", "the order or activation code", "The licensor's legal name, registered address and notice email, written into the licence agreement."],
            ["`GOVERNING_LAW`, `DISPUTE_FORUM`", "UAE law (Dubai); DIAC arbitration in Dubai", "The licence agreement's governing law and disputes forum."],
            ["`LIABILITY_CAP_NO_FEES`", "AED 500", "The licence agreement's liability cap when no fees were paid. Changing any of these asks every administrator to accept the agreement again."],
            ["`CELERY_WORKER_CONCURRENCY`", "`4`", "How many background jobs the worker runs at once."],
          ],
        },
        {
          kind: "p",
          text: "The other settings (HTTPS certificates, backups, email, updates, the self-check, the proxy) are described on their own pages of this guide.",
        },
        {
          kind: "table",
          head: ["Setting", "Default", "What it does"],
          rows: [
            ["`API_WORKERS`", "`3`", "The api's processes: `3` suits up to about 200 browsers on 4 CPU cores. Use `5` or `6` for 300 or more, on 8 cores, and raise `HAWK_API_MEMORY` by about `750m` for each process past 3."],
            ["`HAWK_API_MEMORY`", "`3g`", "The most memory the api may use (all its processes together). Each service has its own cap: `HAWK_WORKER_MEMORY` (`3g`), `HAWK_POSTGRES_MEMORY` (`2g`), `HAWK_MIGRATE_MEMORY` (`2g`), `HAWK_WEB_MEMORY` (`1g`), `HAWK_REDIS_MEMORY` (`1g`), `HAWK_PROXY_MEMORY` (`512m`), `HAWK_BEAT_MEMORY` (`512m`), `HAWK_UPDATER_MEMORY` (`256m`). Raise one if its service is stopped for lack of memory (`docker compose -f deploy/compose.yaml ps` shows it restarting)."],
          ],
        },
      ],
    },
    {
      id: "hardening",
      title: "How the installation is protected",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "The installer sets every service up to the CIS Docker Benchmark, with nothing to do on your side:",
        },
        {
          kind: "list",
          items: [
            "Every service runs as a fixed user that is not root, with no Linux capabilities, no way to gain privileges, a read-only file system (only its data and a scratch folder can be written), a memory cap, a CPU share, at most 512 processes, a health check and a restart policy. Logs are rotated.",
            "Only the proxy answers on the network (`BIND_ADDRESS`, `PORT`, `HTTP_REDIRECT_PORT`). PostgreSQL and Redis are on an internal network of their own: only the api, worker, beat and migrate services reach them, and they reach nothing outside this machine.",
            "PostgreSQL accepts only SCRAM-SHA-256 passwords, over TLS (with a certificate the installer makes for it, in the `secrets` folder), and logs every connection and disconnection, schema changes and slow statements: `docker compose -f deploy/compose.yaml logs postgres`.",
            "Redis needs its password, and the commands that would wipe, reconfigure or list the whole store are switched off.",
            "PostgreSQL, Redis and every image Hawk AI is built on are pinned to an exact, checked version. Each published image carries a list of its components (an SBOM) and is scanned for known vulnerabilities before it is published.",
            "The updater is the one service with access to Docker, which it needs to replace the others: it has no network at all, runs as an ordinary user in the Docker socket's group, and acts only on what an owner or admin asks from Settings → Updates.",
          ],
        },
        {
          kind: "p",
          text: "At each run the installer also checks the machine itself (firewall, SSH, automatic security updates, time, disk encryption, the audit daemon) and prints Pass or Check for each; [Settings → Backups & health](/settings/backups) shows the same list under the self-check. It changes nothing on the machine.",
        },
      ],
    },
    {
      id: "first-administrator",
      title: "The first administrator's sign-in",
      who: "Whoever runs the server",
      blocks: [
        {
          kind: "p",
          text: "On an empty database the API creates the first administrator, `admin@hawk.local` (or `ADMIN_EMAIL`), with a generated password of four groups of five characters, and prints it once in its log between two lines of 64 `=` signs. The installer shows that banner at the end:",
        },
        {
          kind: "code",
          lines: [
            "================================================================",
            "  First start: an administrator was created. Sign in with:",
            "      Email:    admin@hawk.local",
            "      Password: xxxxx-xxxxx-xxxxx-xxxxx",
            "  You choose your own password at first sign-in. This is shown only once;",
            "  until then it is also in /data/first-admin-password.txt.",
            "  Lost it? Run: python -m app.cli.reset_admin  (with Docker: docker compose -f deploy/compose.yaml exec api python -m app.cli.reset_admin)",
            "================================================================",
          ],
          caption: "An example: your password is different.",
        },
        {
          kind: "list",
          items: [
            "Until the administrator chooses their own password, it is also kept in `/data/first-admin-password.txt` inside the api container (readable by the API only); the file goes once they do.",
            "The banner scrolled away? See the log again with `docker compose -f deploy/compose.yaml logs api`, or set a new temporary password (see [First sign-in](/settings/guide/first-sign-in#lost-admin-password)).",
            "With `FIRST_ADMIN=setup-code` nobody is created: the log shows a setup code, and whoever has it creates the first administrator on the sign-in page, once.",
            "On a database that already has people, the log names an administrator and the command to reset their password instead.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "The first start also gives the installation its installation ID; the API's log shows it (`[licence] Installation HK-…: no licence`). **Nothing works until a licence is uploaded (there is no trial)**: the first administrator signs in on the page every address then shows, downloads the licence request under [Settings → Licence](/settings/activation), sends it to us at cyquake.com and uploads the `.hawkai` licence they receive ([Licence](/settings/guide/licence)).",
        },
      ],
    },
    {
      id: "run-again",
      title: "Running the installer again",
      blocks: [
        {
          kind: "p",
          text: "Running `sudo deploy/install.sh` again is safe: existing secrets, settings (`deploy/.env`) and data are never replaced or wiped. Run it after changing `deploy/.env`, and to update a Hawk AI built from the folder (after `git pull`).",
        },
        {
          kind: "note",
          tone: "warn",
          text: "Everything Hawk AI keeps is in Docker volumes and in `HAWK_DATA_DIR`. `docker compose -f deploy/compose.yaml down` keeps the volumes; `docker compose -f deploy/compose.yaml down -v` deletes them, with every record. Never use `-v` unless you mean to start from nothing. Start it again with `sudo deploy/install.sh`: it waits until Hawk AI is ready and prints where to sign in. `docker compose -f deploy/compose.yaml up -d` starts the same version too (the images are in `deploy/.env`).",
        },
      ],
    },
  ],
};
