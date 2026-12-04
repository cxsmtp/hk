#!/usr/bin/env python3
"""Run a small open model locally for the demo: Ollama in the same Podman machine as Hawk AI.

  python3 start_ollama.py              # recommended: Ollama joins Hawk AI's "hawk" network
  python3 start_ollama.py --no-network # alternative: only a published port (Hawk reaches it via host.containers.internal)
  python3 start_ollama.py --dry-run    # print the podman commands without running them
  python3 start_ollama.py --remove     # stop and remove the container (the downloaded model stays in the volume)

What it does:
  1. starts the container (pinned image), named hawk-ollama, port 11434 published on this laptop's 127.0.0.1 only
     (Ollama has no sign-in; with --no-network on every interface), models kept in the podman volume "ollama";
  2. joins it to Hawk AI's podman network "hawk" so Hawk AI's API container reaches it as http://hawk-ollama:11434/v1;
  3. pulls the model (default qwen2.5:1.5b, about 1 GB; runs on a laptop CPU);
  4. checks the model answers on http://localhost:11434/v1 (the "without Hawk AI" side of demo.py), and that Hawk AI's
     API container can reach Ollama at the URL setup_demo.py will use.

Works the same on macOS and Windows (Podman Desktop / podman machine) and Linux. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import urllib.request
from typing import List, Optional

IMAGE = "docker.io/ollama/ollama:0.40.16"
CONTAINER = "hawk-ollama"
VOLUME = "ollama"
DEFAULT_MODEL = "qwen2.5:1.5b"
NETWORK = "hawk"


def run(cmd: List[str], *, dry: bool, check: bool = True, quiet: bool = False) -> subprocess.CompletedProcess:
    print("$ " + " ".join(cmd), flush=True)
    if dry:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    result = subprocess.run(cmd, text=True, capture_output=quiet)
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip() if quiet else ""
        raise SystemExit(f"! failed ({result.returncode}): {' '.join(cmd)}{': ' + detail if detail else ''}")
    return result


def ok(cmd: List[str]) -> bool:
    return subprocess.run(cmd, capture_output=True, text=True).returncode == 0


def api_container(podman: str) -> str:
    """Hawk AI's API container (compose service "api"), or ''."""

    out = subprocess.run([podman, "ps", "--filter", "label=com.docker.compose.service=api", "--format", "{{.Names}}"], capture_output=True, text=True)
    names = [line.strip() for line in (out.stdout or "").splitlines() if line.strip()]
    return names[0] if names else ""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run Ollama with a small model next to Hawk AI in the same Podman machine.")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"the model to pull (default {DEFAULT_MODEL}; llama3.2:1b also works)")
    parser.add_argument("--image", default=IMAGE, help=f"the Ollama image (default, pinned: {IMAGE})")
    parser.add_argument("--network", default=NETWORK, help=f"Hawk AI's podman network to join (default {NETWORK})")
    parser.add_argument("--no-network", action="store_true", help="do not join Hawk AI's network (then use --ollama-url http://host.containers.internal:11434/v1 in setup_demo.py)")
    parser.add_argument("--podman", default="podman", help="the podman command (default podman)")
    parser.add_argument("--dry-run", action="store_true", help="print the commands only")
    parser.add_argument("--remove", action="store_true", help="stop and remove the hawk-ollama container (the model volume is kept)")
    args = parser.parse_args(argv)
    podman, dry = args.podman, args.dry_run

    if not dry and shutil.which(podman) is None:
        raise SystemExit(f"! '{podman}' was not found. Install Podman Desktop (or podman), start the machine, then run this again.")
    if args.remove:
        run([podman, "rm", "-f", CONTAINER], dry=dry, check=False)
        return 0

    join = not args.no_network
    if join and not dry and not ok([podman, "network", "exists", args.network]):
        raise SystemExit(
            f"! Podman network '{args.network}' not found. Is Hawk AI running (podman ps)? Its network is 'hawk' unless "
            "HAWK_NETWORK_NAME was changed. Or run with --no-network (see OLLAMA-SETUP.txt, option B)."
        )

    if not dry and ok([podman, "container", "exists", CONTAINER]):
        print(f"{CONTAINER} exists; starting it if needed.")
        run([podman, "start", CONTAINER], dry=dry, check=False, quiet=True)
        if join:
            connected = run([podman, "network", "connect", args.network, CONTAINER], dry=dry, check=False, quiet=True)
            if connected.returncode != 0 and "already" not in (connected.stderr or "").lower() and "exists" not in (connected.stderr or "").lower():
                print(f"  (network connect said: {(connected.stderr or '').strip()})")
    else:
        cmd = [podman, "run", "-d", "--name", CONTAINER, "--restart", "unless-stopped"]
        if join:
            cmd += ["--network", args.network]
        # On Hawk AI's network the API reaches Ollama directly, so the port is published to this laptop only. Without
        # it, Hawk AI comes in through host.containers.internal, which needs the port on every interface.
        cmd += ["-p", "127.0.0.1:11434:11434" if join else "11434:11434", "-v", f"{VOLUME}:/root/.ollama", args.image]
        run(cmd, dry=dry)

    print("Waiting for Ollama to start ...", flush=True)
    for _ in range(60):
        if dry or ok([podman, "exec", CONTAINER, "ollama", "list"]):
            break
        time.sleep(1)
    else:
        raise SystemExit(f"! Ollama did not start; see: {podman} logs {CONTAINER}")

    run([podman, "exec", CONTAINER, "ollama", "pull", args.model], dry=dry)
    if dry:
        return 0

    print("Checking the model answers on http://localhost:11434/v1 (the 'without Hawk AI' side of demo.py) ...", flush=True)
    body = json.dumps({"model": args.model, "messages": [{"role": "user", "content": "Reply with the single word OK."}], "stream": False}).encode()
    request = urllib.request.Request("http://localhost:11434/v1/chat/completions", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=300) as response:  # noqa: S310 - localhost
            answer = json.loads(response.read())["choices"][0]["message"]["content"]
        print(f"  the model answered: {answer.strip()[:80]!r}")
    except Exception as exc:  # noqa: BLE001
        print(f"  ! could not reach Ollama on localhost:11434 ({exc}). demo.py's 'without Hawk AI' side needs it; use --no-direct otherwise.")

    url = "http://hawk-ollama:11434/v1" if join else "http://host.containers.internal:11434/v1"
    api = api_container(podman)
    if api:
        probe = f"import urllib.request;print(urllib.request.urlopen('{url[:-3]}/api/version',timeout=10).read().decode())"
        reached = subprocess.run([podman, "exec", api, "python", "-c", probe], capture_output=True, text=True)
        if reached.returncode == 0:
            print(f"  Hawk AI's API container ({api}) reaches Ollama at {url}")
        else:
            print(f"  ! Hawk AI's API container ({api}) could not reach {url}: {(reached.stderr or '').strip().splitlines()[-1:]}")
    else:
        print("  (Hawk AI's API container was not found, so the in-network check was skipped.)")
    print("")
    print("Next: python3 setup_demo.py --allow-self-approval" + ("" if join else f" --ollama-url {url}") + (f" --model {args.model}" if args.model != DEFAULT_MODEL else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
