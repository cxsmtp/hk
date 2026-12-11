"""Every folder and file at the top of the repository that the API reads while it runs is copied into the API image
(infra/Dockerfile.api, under /workspace) and covered by the image's file list (the integrity stage's --tree and --file).

The red-team and validation catalog (simulation_catalog/) was once left out of the image: the API's code looked for
/workspace/simulation_catalog, the folder was not there, and every validation page failed with a 500. This test finds
the top-level names the API code reaches from the repository root, so that a new one cannot be forgotten the same way."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
API_APP = ROOT / "apps/api/app"
DOCKERFILE = (ROOT / "infra/Dockerfile.api").read_text(encoding="utf-8")

#: Top-level names the API reaches but does not need in the image, each with the reason.
NOT_SHIPPED = {
    # The browser-driven simulation runner (app/services/simulation_orchestrator/executor.py) looks for
    # extension/node_modules and extension/dist only when they exist: a developer checkout. The image ships the built
    # extension as extension-release instead (HAWK_EXTENSION_RELEASE_DIR).
    "extension",
}

#: Path(__file__).resolve().parents[N] / "name" ..., on one line.
_DIRECT = re.compile(r"Path\(__file__\)\.resolve\(\)\.parents\[(\d+)\]((?:\s*/\s*\"[^\"]+\")+)")
#: NAME = Path(__file__).resolve().parents[N]  or  def NAME() -> Path: return Path(__file__).resolve().parents[N]
_ROOT_NAME = re.compile(
    r"(?:^|\n)\s*(?:(\w+)\s*=\s*|def\s+(\w+)\(\)[^\n]*:\s*\n\s*return\s+)Path\(__file__\)\.resolve\(\)\.parents\[(\d+)\]\s*(?:\n|$)"
)
_SEGMENTS = re.compile(r"\"([^\"]+)\"")


def _is_repository_root(source: Path, depth: int) -> bool:
    parents = source.resolve().parents
    return depth < len(parents) and parents[depth] == ROOT


def _top_level_names_read_by_the_api() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for source in sorted(API_APP.rglob("*.py")):
        text = source.read_text(encoding="utf-8")
        relative = str(source.relative_to(ROOT))
        for match in _DIRECT.finditer(text):
            if _is_repository_root(source, int(match.group(1))):
                first = _SEGMENTS.findall(match.group(2))[0].split("/")[0]
                found.setdefault(first, set()).add(relative)
        for match in _ROOT_NAME.finditer(text):
            name = match.group(1) or match.group(2)
            if not _is_repository_root(source, int(match.group(3))):
                continue
            use = re.compile(re.escape(name) + r"(?:\(\))?\s*/\s*\"([^\"]+)\"")
            for used in use.finditer(text):
                found.setdefault(used.group(1).split("/")[0], set()).add(relative)
    return found


def test_the_scan_finds_the_folders_the_api_is_known_to_read() -> None:
    # A check on the scan itself, so that it cannot quietly find nothing.
    names = _top_level_names_read_by_the_api()
    for expected in ("simulation_catalog", "docs", "packages", "infra", "VERSION", "TERMS.md"):
        assert expected in names, f"{expected} not found by the scan: {sorted(names)}"


def _copied_into_workspace() -> set[str]:
    copied: set[str] = set()
    for line in DOCKERFILE.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] != "COPY" or any(part.startswith("--from") for part in parts):
            continue
        *sources, target = parts[1:]
        for source in sources:
            if target.rstrip("/") == "/workspace":
                copied.add(source)
            elif target.startswith("/workspace/"):
                copied.add(target.removeprefix("/workspace/"))
    return copied


def _integrity_cover() -> set[str]:
    stage = DOCKERFILE.split("FROM api-base AS integrity", 1)[1].split("\nFROM ", 1)[0]
    return set(re.findall(r"--(?:tree|file)\s+(\S+)", stage))


def test_every_top_level_folder_the_api_reads_is_copied_into_the_image_and_listed() -> None:
    copied = _copied_into_workspace()
    cover = _integrity_cover()
    for name, readers in sorted(_top_level_names_read_by_the_api().items()):
        if name in NOT_SHIPPED:
            continue
        shipped = {path for path in copied if path == name or path.startswith(name + "/")}
        assert shipped, f"{name} is read by {sorted(readers)} but infra/Dockerfile.api does not copy it into /workspace"
        for path in shipped:
            assert path in cover, f"/workspace/{path} is copied but not in the integrity stage's --tree/--file list"


def test_the_simulation_catalog_ships_in_the_api_image() -> None:
    assert "COPY simulation_catalog /workspace/simulation_catalog" in DOCKERFILE
    assert "simulation_catalog" in _integrity_cover()
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert not any(line.strip().strip("/") in {"simulation_catalog", "simulation_catalog/**"} for line in dockerignore)
