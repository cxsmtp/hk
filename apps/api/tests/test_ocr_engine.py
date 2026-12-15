"""Text in images and scanned PDFs (app/services/ocr_engine.py): real OCR when the tesseract binary is installed (the
api image has it), and the same paths with the engine mocked, which always run. Every image and PDF is made here, at
run time, with Pillow / PyMuPDF; the card number is the standard test number and the keys are fake."""

from __future__ import annotations

import base64
import io
import shutil
import struct
import zipfile
import zlib

import pytest
from PIL import Image, ImageDraw, ImageFont

from app.core.config import settings
from app.services import ocr_engine
from app.services.file_text_extraction import extract_file_text
from app.services.ocr_engine import EngineStatus
from app.services.sensitive_data_detection_service import (
    detect_sensitive_data,
    file_content_unverified,
    file_content_unverified_reason,
)

TEST_CARD = "4111 1111 1111 1111"
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
HAS_TESSERACT = shutil.which("tesseract") is not None
real_ocr = pytest.mark.skipif(not HAS_TESSERACT, reason="the tesseract binary is not installed here (the api image has it)")
FONT_PATHS = ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf")


def _font(size: int) -> ImageFont.ImageFont:
    for path in FONT_PATHS:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def _image(lines: list[str], *, size: int = 18, width: int = 900, mode: str = "RGB") -> Image.Image:
    font = _font(size)
    step = int(size * 1.7)
    image = Image.new(mode, (width, 24 + step * len(lines)), "white")
    draw = ImageDraw.Draw(image)
    for index, line in enumerate(lines):
        draw.text((12, 12 + index * step), line, fill="black", font=font)
    return image


def _encode(image: Image.Image, fmt: str, **options) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, fmt, **options)
    return buffer.getvalue()


def _scanned_pdf(*images: Image.Image) -> bytes:
    """A PDF whose pages are only pictures (what a scanner makes): no text layer."""

    first, *rest = [image.convert("RGB") for image in images]
    return _encode(first, "PDF", resolution=100, save_all=bool(rest), append_images=rest)


def _text_pdf(text: str) -> bytes:
    import pymupdf as fitz  # type: ignore

    document = fitz.open()
    page = document.new_page()
    page.insert_text((72, 72), text)
    return document.tobytes()


def _scan(name: str, mime: str, data: bytes) -> dict:
    return detect_sensitive_data(
        file_meta=[{"name": name, "mime_type": mime, "content_b64": base64.b64encode(data).decode("ascii")}],
        source="browser",
        destination="chatgpt.com",
    )


def _types(result: dict) -> set[str]:
    return {str(row["entity_type"]) for row in result["entities"]}


CUSTOMER_LINES = [
    "Customer record - ACME Bank",
    f"Card number: {TEST_CARD}  expiry 12/29",
    f"aws_access_key_id = {FAKE_AWS_KEY}",
]


@pytest.fixture(autouse=True)
def _fresh_engine_status():
    ocr_engine._status_cache = None
    yield
    ocr_engine._status_cache = None


@pytest.fixture
def engine_available(monkeypatch):
    """The engine as the api image has it, whatever is installed here; pytesseract's calls are mocked per test."""

    status = EngineStatus(True, version="5.5.0", languages=("ara", "eng", "hin", "osd"))
    monkeypatch.setattr(ocr_engine, "engine_status", lambda **_: status)
    return status


@pytest.fixture
def engine_missing(monkeypatch):
    monkeypatch.setattr(ocr_engine.shutil, "which", lambda _name: None)


@pytest.fixture
def mocked_tesseract(monkeypatch, engine_available):
    import pytesseract  # type: ignore

    calls: list[dict] = []

    def image_to_string(image, lang="eng", config="", timeout=0, **_):
        calls.append({"size": image.size, "mode": image.mode, "lang": lang, "timeout": timeout})
        return "Card number: " + TEST_CARD + "\n"

    def image_to_osd(*_args, **_kwargs):
        raise pytesseract.TesseractError(1, "Too few characters. Skipping this page")

    monkeypatch.setattr(pytesseract, "image_to_string", image_to_string)
    monkeypatch.setattr(pytesseract, "image_to_osd", image_to_osd)
    return calls


# ---- with the engine mocked: always run ------------------------------------------------------------------------------


def test_an_image_is_read_by_ocr_and_its_card_number_detected(mocked_tesseract) -> None:
    png = _encode(_image(CUSTOMER_LINES), "PNG")
    extraction = extract_file_text("customer.png", "image/png", png)
    assert extraction.complete and TEST_CARD in extraction.text
    assert extraction.details["engine"] == "tesseract" and extraction.details["languages"] == "eng+ara"
    # Grey, and enlarged two times (18 px text: lines about 20 px tall).
    assert mocked_tesseract[0]["mode"] == "L"
    assert mocked_tesseract[0]["size"][0] == 1800
    assert 0 < mocked_tesseract[0]["timeout"] <= settings.ocr_time_budget_seconds

    result = _scan("customer.png", "image/png", png)
    assert result["contains_sensitive"] is True and "credit_card" in _types(result)
    assert not file_content_unverified(result)
    assert result["ocr"]["details"][0]["ocr"]["engine"] == "tesseract"


@pytest.mark.parametrize(("size", "factor"), [(8, 3), (9, 3), (14, 2), (18, 2), (30, 1)])
def test_small_text_is_enlarged_by_how_tall_its_lines_are(size, factor) -> None:
    image = _image(CUSTOMER_LINES, size=size, width=40 * size)
    assert ocr_engine.prepare(image).size == (image.width * factor, image.height * factor)


def test_large_or_blank_images_are_not_enlarged_past_the_limits() -> None:
    assert ocr_engine.prepare(Image.new("RGB", (2400, 1600), "white")).size == (2400, 1600)
    assert ocr_engine.prepare(Image.new("RGB", (800, 600), "white")).size == (1600, 1200)  # no lines: two times
    huge = ocr_engine.prepare(Image.new("L", (6000, 4000), 255))
    assert huge.size[0] * huge.size[1] <= ocr_engine.MAX_WORK_PIXELS
    assert ocr_engine.prepare(_image(["x"], size=9), enlarge=False).size == _image(["x"], size=9).size


@pytest.mark.parametrize(
    ("name", "fmt", "mime", "options"),
    [
        ("photo.jpg", "JPEG", "image/jpeg", {}),
        ("shot.webp", "WEBP", "image/webp", {}),
        ("scan.tiff", "TIFF", "image/tiff", {}),
        ("shot.bmp", "BMP", "image/bmp", {}),
        ("clip.gif", "GIF", "image/gif", {}),
    ],
)
def test_every_common_image_format_is_read(mocked_tesseract, name, fmt, mime, options) -> None:
    data = _encode(_image(CUSTOMER_LINES), fmt, **options)
    extraction = extract_file_text(name, mime, data)
    assert extraction.kind == "image" and extraction.complete, extraction.notes
    assert TEST_CARD in extraction.text


def test_a_multi_page_tiff_is_read_page_by_page(mocked_tesseract) -> None:
    pages = [_image([f"Page {index}"]) for index in range(3)]
    data = _encode(pages[0], "TIFF", save_all=True, append_images=pages[1:])
    extraction = extract_file_text("fax.tiff", "image/tiff", data)
    assert extraction.complete and len(mocked_tesseract) == 3


def test_a_transparent_png_is_read_on_white(mocked_tesseract) -> None:
    image = _image(["Secret"], mode="RGBA")
    image.putalpha(Image.new("L", image.size, 0))  # fully transparent: black text would vanish on black
    extract_file_text("logo.png", "image/png", _encode(image, "PNG"))
    assert mocked_tesseract[0]["mode"] == "L"


def test_a_scanned_pdf_is_rendered_and_read_page_by_page(mocked_tesseract) -> None:
    pdf = _scanned_pdf(_image(CUSTOMER_LINES), _image(["Page two"]))
    extraction = extract_file_text("scan.pdf", "application/pdf", pdf)
    assert extraction.complete, extraction.notes
    assert extraction.details["pages"] == 2 and TEST_CARD in extraction.text
    # Rendered at about 200 dpi, not enlarged again.
    assert all(call["mode"] == "L" for call in mocked_tesseract)

    result = _scan("scan.pdf", "application/pdf", pdf)
    assert "credit_card" in _types(result) and not file_content_unverified(result)


def test_a_pdf_with_a_text_layer_is_not_sent_to_ocr(mocked_tesseract) -> None:
    extraction = extract_file_text("report.pdf", "application/pdf", _text_pdf(f"Invoice card {TEST_CARD}"))
    assert extraction.complete and TEST_CARD in extraction.text
    assert mocked_tesseract == [] and extraction.details == {}


def test_only_the_first_pages_of_a_long_scan_are_read(mocked_tesseract, monkeypatch) -> None:
    monkeypatch.setattr(settings, "ocr_pdf_max_pages", 2, raising=False)
    pdf = _scanned_pdf(*[_image([f"Page {index}"]) for index in range(4)])
    extraction = extract_file_text("long.pdf", "application/pdf", pdf)
    assert len(mocked_tesseract) == 2
    assert not extraction.complete and "ocr_page_limit" in extraction.notes
    assert TEST_CARD in extraction.text  # what was read is still checked

    result = _scan("long.pdf", "application/pdf", pdf)
    assert "credit_card" in _types(result)
    assert file_content_unverified(result) and file_content_unverified_reason(result) == "ocr_page_limit"


def test_a_scanned_pdf_inside_a_zip_is_not_read_by_ocr(mocked_tesseract) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("scan.pdf", _scanned_pdf(_image(CUSTOMER_LINES)))
    extraction = extract_file_text("bundle.zip", "application/zip", buffer.getvalue())
    assert mocked_tesseract == [] and not extraction.complete
    assert any("ocr_not_run_in_archive" in note for note in extraction.notes)


def test_without_the_engine_an_image_is_unverified_with_the_reason(engine_missing) -> None:
    assert ocr_engine.status_view() == {
        "available": False,
        "label": "unavailable",
        "engine": "tesseract",
        "version": "",
        "languages": [],
        "reason": "tesseract_not_installed",
    }
    png = _encode(_image(CUSTOMER_LINES), "PNG")
    extraction = extract_file_text("customer.png", "image/png", png)
    assert not extraction.complete and extraction.notes == ["ocr_unavailable"] and extraction.text == ""

    result = _scan("customer.png", "image/png", png)
    detail = result["ocr"]["details"][0]
    assert detail["error"] == "ocr_unavailable" and detail["unverified"] is True and detail["reason"] == "ocr_unavailable"
    assert file_content_unverified(result) and file_content_unverified_reason(result) == "ocr_unavailable"


def test_without_the_engine_a_scanned_pdf_is_unverified_but_a_text_pdf_is_read(engine_missing) -> None:
    scanned = extract_file_text("scan.pdf", "application/pdf", _scanned_pdf(_image(CUSTOMER_LINES)))
    assert not scanned.complete and "ocr_unavailable" in scanned.notes
    text = extract_file_text("report.pdf", "application/pdf", _text_pdf(f"card {TEST_CARD}"))
    assert text.complete and TEST_CARD in text.text


def test_ocr_that_runs_out_of_time_is_unverified(engine_available, monkeypatch) -> None:
    import pytesseract  # type: ignore

    def too_slow(*_args, **_kwargs):
        raise RuntimeError("Tesseract process timeout")

    monkeypatch.setattr(pytesseract, "image_to_string", too_slow)
    monkeypatch.setattr(pytesseract, "image_to_osd", too_slow)
    png = _encode(_image(CUSTOMER_LINES), "PNG")
    extraction = extract_file_text("customer.png", "image/png", png)
    assert extraction.notes == ["ocr_timeout"]
    result = _scan("customer.png", "image/png", png)
    assert file_content_unverified_reason(result) == "ocr_timeout"


def test_ocr_waits_for_a_free_slot_only_within_its_budget(mocked_tesseract, monkeypatch) -> None:
    monkeypatch.setattr(settings, "ocr_max_concurrent", 1, raising=False)
    slots = ocr_engine._slots_for_now()
    assert slots.acquire(timeout=1)
    try:
        extraction = ocr_engine.image_text(_encode(_image(["busy"]), "PNG"), budget=ocr_engine.Budget(0.6))
    finally:
        slots.release()
    assert extraction.notes == ["ocr_busy"] and mocked_tesseract == []


def _png_header_only(width: int, height: int) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(b"\x00")) + chunk(b"IEND", b"")


def test_a_decompression_bomb_is_refused_before_it_is_decoded(mocked_tesseract) -> None:
    bomb = _png_header_only(30_000, 30_000)  # 900 million pixels in a few dozen bytes
    extraction = extract_file_text("bomb.png", "image/png", bomb)
    assert extraction.notes == ["image_too_large"] and mocked_tesseract == []


def test_damaged_and_unknown_images_are_unverified(mocked_tesseract) -> None:
    assert extract_file_text("broken.png", "image/png", b"\x89PNG\r\n\x1a\nnot really").notes[0] in {"unreadable_image", "unsupported_image_format"}
    heic = extract_file_text("IMG_0001.heic", "image/heic", b"\x00\x00\x00\x18ftypheic" + b"\x00" * 64)
    assert not heic.complete and heic.notes[0] in {"unsupported_image_format", "unreadable_image"}


def test_auto_languages_add_the_script_tesseract_recognises(engine_available, monkeypatch) -> None:
    import pytesseract  # type: ignore

    seen: list[str] = []
    monkeypatch.setattr(pytesseract, "image_to_osd", lambda *_a, **_k: {"rotate": 0, "orientation_conf": 5.0, "script": "Devanagari", "script_conf": 3.0})
    monkeypatch.setattr(pytesseract, "image_to_string", lambda _image, lang="", **_k: seen.append(lang) or "नमस्ते")
    ocr_engine.image_text(_encode(_image(["text"]), "PNG"))
    assert seen == ["eng+ara+hin"]

    monkeypatch.setattr(settings, "ocr_languages", "eng+fra+xxx", raising=False)
    seen.clear()
    ocr_engine.image_text(_encode(_image(["text"]), "PNG"))
    assert seen == ["eng"]  # only installed languages; fra is not in this mocked engine


def test_a_rotated_scan_is_turned_the_right_way_up(engine_available, monkeypatch) -> None:
    import pytesseract  # type: ignore

    sizes: list[tuple[int, int]] = []
    monkeypatch.setattr(pytesseract, "image_to_osd", lambda *_a, **_k: {"rotate": 90, "orientation_conf": 9.0, "script": "Latin", "script_conf": 4.0})
    monkeypatch.setattr(pytesseract, "image_to_string", lambda image, **_k: sizes.append(image.size) or "ok")
    ocr_engine.image_text(_encode(_image(["a line"], width=600), "PNG"))
    width, height = sizes[0]
    assert height > width


def test_ocr_can_be_switched_off(monkeypatch) -> None:
    monkeypatch.setattr(settings, "ocr_enabled", False, raising=False)
    assert ocr_engine.engine_status(refresh=True).reason == "disabled"
    assert ocr_engine.status_view()["label"] == "unavailable"


# ---- real OCR: only where the tesseract binary is installed -----------------------------------------------------------


@real_ocr
def test_real_ocr_reads_a_screenshot_of_a_card_and_a_key() -> None:
    status = ocr_engine.engine_status(refresh=True)
    assert status.available, status
    png = _encode(_image(CUSTOMER_LINES, size=16), "PNG")
    extraction = extract_file_text("customer.png", "image/png", png)
    assert extraction.complete, extraction.notes
    digits = "".join(ch for ch in extraction.text if ch.isdigit())
    assert "4111111111111111" in digits
    assert FAKE_AWS_KEY in extraction.text.replace(" ", "")

    result = _scan("customer.png", "image/png", png)
    assert result["contains_sensitive"] is True
    assert "credit_card" in _types(result)


@real_ocr
def test_real_ocr_reads_small_text_after_enlarging_it() -> None:
    png = _encode(_image([f"Card {TEST_CARD}"], size=9, width=260), "PNG")
    extraction = extract_file_text("tiny.png", "image/png", png)
    assert "4111111111111111" in "".join(ch for ch in extraction.text if ch.isdigit())


@real_ocr
def test_real_ocr_reads_arabic() -> None:
    if "ara" not in ocr_engine.engine_status(refresh=True).languages:
        pytest.skip("Arabic language data is not installed here (the api image has it)")
    png = _encode(_image(["رقم البطاقة " + TEST_CARD, "اسم العميل محمد أحمد"], size=26), "PNG")
    extraction = extract_file_text("arabic.png", "image/png", png)
    assert extraction.complete, extraction.notes
    assert "البطاقة" in extraction.text and "محمد" in extraction.text
    assert "4111111111111111" in "".join(ch for ch in extraction.text if ch.isdigit())


@real_ocr
def test_real_ocr_reads_a_scanned_pdf() -> None:
    pdf = _scanned_pdf(_image(CUSTOMER_LINES, size=16))
    extraction = extract_file_text("scan.pdf", "application/pdf", pdf)
    assert extraction.complete, extraction.notes
    assert extraction.details["pages"] == 1
    result = _scan("scan.pdf", "application/pdf", pdf)
    assert "credit_card" in _types(result) and not file_content_unverified(result)


@real_ocr
def test_real_ocr_of_an_image_without_text_is_unverified() -> None:
    blank = _encode(Image.new("RGB", (400, 300), "white"), "PNG")
    result = _scan("blank.png", "image/png", blank)
    assert file_content_unverified(result) and file_content_unverified_reason(result) == "ocr_no_text"


def test_health_says_whether_text_in_images_can_be_read(monkeypatch) -> None:
    from app.main import _detection_health

    monkeypatch.setattr(ocr_engine, "engine_status", lambda **_: EngineStatus(False, reason="tesseract_not_installed"))
    health = _detection_health()
    assert health["ocr_available"] is False and health["ocr_unavailable_reason"] == "tesseract_not_installed"
    monkeypatch.setattr(ocr_engine, "engine_status", lambda **_: EngineStatus(True, "5.5.0", ("eng",)))
    health = _detection_health()
    assert health["ocr_available"] is True and "ocr_unavailable_reason" not in health
