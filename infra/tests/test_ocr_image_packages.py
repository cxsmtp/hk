"""Text in images: the api image installs the tesseract OCR engine and its language data, each pinned to a version,
runs it on one thread, and the appliance (built from the api image) refuses an api image without it. Without the
binary, pytesseract finds nothing and every screenshot or scanned PDF is content that could not be checked."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
API = (ROOT / "infra/Dockerfile.api").read_text(encoding="utf-8")
APPLIANCE = (ROOT / "infra/Dockerfile.appliance").read_text(encoding="utf-8")
#: The languages the Gulf, India, Europe and US markets need at least (osd: orientation and script).
REQUIRED_LANGUAGES = {"eng", "osd", "ara", "hin", "urd", "fra", "deu", "spa"}


def _installed(dockerfile: str) -> dict[str, str]:
    """Every package an ``apt-get install`` installs (over continued lines), with the version it is pinned to."""

    packages: dict[str, str] = {}
    for block in re.findall(r"apt-get install -y --no-install-recommends ((?:[^&]|\\\n)+?)(?:&&|\n(?!\s))", dockerfile):
        for token in block.replace("\\\n", " ").split():
            name, _, version = token.partition("=")
            packages[name] = version
    return packages


def test_the_api_image_installs_tesseract_and_its_languages_each_pinned() -> None:
    packages = _installed(API)
    assert "postgresql-client-17" in packages, "the parser missed the runtime apt-get install"
    assert packages.get("tesseract-ocr"), packages
    assert packages.get("libtesseract5") == packages["tesseract-ocr"], "the engine and its library move together"
    languages = {name.removeprefix("tesseract-ocr-"): version for name, version in packages.items() if name.startswith("tesseract-ocr-")}
    assert REQUIRED_LANGUAGES <= set(languages), REQUIRED_LANGUAGES - set(languages)
    assert len(set(languages.values())) == 1, f"the language packs come from one source package: {languages}"
    for name, version in packages.items():
        assert version, f"{name} has no version (pin it, as postgresql-client-17 is)"


def test_the_api_image_checks_the_engine_and_runs_it_on_one_thread() -> None:
    assert "tesseract --version" in API
    assert re.search(r"^ENV OMP_THREAD_LIMIT=1$", API, re.MULTILINE)
    # The runtime stages, not only the builder, carry it.
    runtime = API.split(" AS api-base", 1)[1]
    assert "tesseract-ocr=" in runtime and "OMP_THREAD_LIMIT=1" in runtime


def test_the_appliance_refuses_an_api_image_without_ocr() -> None:
    base = APPLIANCE.split("FROM api AS base", 1)[1].split("\nFROM ", 1)[0]
    assert "tesseract --version" in base
    assert "grep -qx ara" in base
    assert 'test "$OMP_THREAD_LIMIT" = 1' in base
