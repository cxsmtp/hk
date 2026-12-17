"""Text in images and scanned PDFs (OCR), for the content checks (app/services/file_text_extraction.py).

The engine is the tesseract binary of the api image (infra/Dockerfile.api), run through pytesseract: one process per
image, on one thread (OMP_THREAD_LIMIT=1), killed when the file's time budget runs out. Nothing is written to disk
but tesseract's own temporary files, which pytesseract removes.

Images (PNG, JPEG, WebP, TIFF, BMP, GIF's first frame, HEIC when pillow-heif is installed): decoded with Pillow after
a size check (a decompression bomb is refused before it is decoded), turned the right way up (EXIF, then tesseract's
orientation check), grey, contrast stretched, and small screenshots enlarged two or three times (text under about
10 px is misread otherwise).

PDFs: the text layer of each page is read (PyMuPDF); a page with images and no text (a scan) is rendered at about
200 dpi and read by OCR, up to the first ``ocr_pdf_max_pages`` such pages.

Each result says whether the whole file was read. When the engine is missing, the budget runs out, or the limits
stop it, the file is content that could not be checked (``Extraction.complete`` is false) with the reason in its
notes: ``ocr_unavailable``, ``ocr_timeout``, ``ocr_busy``, ``ocr_page_limit``, ``image_too_large``,
``unreadable_image``, ``unsupported_image_format``. The caller then applies the unknown-content action (a
justification in Block and Mask mode).
"""

from __future__ import annotations

import io
import logging
import os
import shutil
import threading
import time
from dataclasses import dataclass
from typing import Any

from app.core.config import settings
from app.services.file_text_extraction import Extraction

# One thread per tesseract process: its OpenMP threads fight each other on a busy server (10-100x slower). The image
# sets it too (infra/Dockerfile.api); this covers a server started without it. pytesseract passes the environment on.
os.environ.setdefault("OMP_THREAD_LIMIT", "1")

log = logging.getLogger("hawk.ocr")

#: An image larger than this is not decoded (a decompression bomb: a small file that expands to gigabytes).
MAX_SOURCE_PIXELS = 40_000_000
#: What one OCR run is given at most, after enlarging or rendering (larger is scaled down).
MAX_WORK_PIXELS = 16_000_000
#: Images whose longest side is under this may be enlarged (screenshots and crops of small text: 8-12 px text is
#: misread at its own size), by how tall their lines of text are: under 12 px three times, under 24 px two times.
UPSCALE_BELOW_PX = 2000
#: A PDF page with fewer characters than this in its text layer and an image on it is a scan.
MIN_PAGE_TEXT_CHARS = 16
#: All the pages of one PDF rendered for OCR, in pixels.
MAX_PDF_TOTAL_PIXELS = 160_000_000
#: Frames of a multi-page TIFF read at most (a fax or a scanner's output).
MAX_TIFF_FRAMES = 20
#: tesseract's orientation and script check is given this long at most.
OSD_SECONDS = 2.0
#: How long the engine check (``engine_status``) is trusted.
STATUS_TTL_SECONDS = 300.0

#: In "auto": always read with these, when installed (Hawk AI's markets: English everywhere, Arabic in the Gulf).
AUTO_BASE_LANGUAGES = ("eng", "ara")
#: In "auto": the script tesseract's orientation check names -> the language data that reads it.
SCRIPT_LANGUAGES = {
    "Arabic": ("ara", "fas", "urd"),
    "Devanagari": ("hin", "mar"),
    "Bengali": ("ben",),
    "Gujarati": ("guj",),
    "Tamil": ("tam",),
    "Telugu": ("tel",),
    "Malayalam": ("mal",),
}

#: Why a file could not be read completely (Extraction.notes), in the words the evidence uses.
NOTE_UNAVAILABLE = "ocr_unavailable"
NOTE_TIMEOUT = "ocr_timeout"
NOTE_BUSY = "ocr_busy"
NOTE_PAGE_LIMIT = "ocr_page_limit"
NOTE_NOT_RUN_IN_ARCHIVE = "ocr_not_run_in_archive"
NOTE_TOO_LARGE = "image_too_large"
NOTE_UNREADABLE = "unreadable_image"
NOTE_UNSUPPORTED = "unsupported_image_format"
OCR_NOTES = (
    NOTE_UNAVAILABLE, NOTE_TIMEOUT, NOTE_BUSY, NOTE_PAGE_LIMIT, NOTE_NOT_RUN_IN_ARCHIVE, NOTE_TOO_LARGE,
    NOTE_UNREADABLE, NOTE_UNSUPPORTED,
)


# ---- the engine ------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class EngineStatus:
    available: bool
    version: str = ""
    languages: tuple[str, ...] = ()
    #: Why it is unavailable: disabled, tesseract_not_installed, pytesseract_missing, no_language_data, engine_error.
    reason: str = ""

    def view(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "label": "available" if self.available else "unavailable",
            "engine": "tesseract",
            "version": self.version,
            "languages": list(self.languages),
            "reason": self.reason,
        }


_status_lock = threading.Lock()
_status_cache: tuple[float, EngineStatus] | None = None


def _probe() -> EngineStatus:
    if not bool(getattr(settings, "ocr_enabled", True)):
        return EngineStatus(False, reason="disabled")
    binary = shutil.which("tesseract")
    if not binary:
        return EngineStatus(False, reason="tesseract_not_installed")
    try:
        import pytesseract  # type: ignore
    except Exception:  # noqa: BLE001 - the package is in requirements; a broken install is reported, not raised
        return EngineStatus(False, reason="pytesseract_missing")
    pytesseract.pytesseract.tesseract_cmd = binary
    try:
        version = str(pytesseract.get_tesseract_version())
        languages = tuple(sorted(str(item) for item in pytesseract.get_languages(config="") if str(item) != "snum"))
    except Exception as exc:  # noqa: BLE001 - a binary that does not start is "unavailable", with the cause
        log.warning("tesseract does not run: %s", type(exc).__name__)
        return EngineStatus(False, reason="engine_error")
    if "eng" not in languages:
        return EngineStatus(False, version=version, languages=languages, reason="no_language_data")
    return EngineStatus(True, version=version, languages=languages)


def engine_status(*, refresh: bool = False) -> EngineStatus:
    """Whether OCR can run here: the tesseract binary, its version and language data (checked every 5 minutes)."""

    global _status_cache
    with _status_lock:
        now = time.monotonic()
        if refresh or _status_cache is None or now - _status_cache[0] > STATUS_TTL_SECONDS:
            _status_cache = (now, _probe())
        return _status_cache[1]


def status_view() -> dict[str, Any]:
    """For Settings → About and /health: "Text in images: available / unavailable", and why."""

    try:
        return engine_status().view()
    except Exception as exc:  # noqa: BLE001 - a status page must answer
        return EngineStatus(False, reason=f"engine_error:{type(exc).__name__}").view()


# ---- budget and concurrency ------------------------------------------------------------------------------------------


class _Stop(Exception):
    """Reading stopped, for the reason (an Extraction note) it carries."""

    def __init__(self, note: str) -> None:
        super().__init__(note)
        self.note = note


class Budget:
    """The time one file's OCR may take, from when it starts."""

    def __init__(self, seconds: float | None = None) -> None:
        if seconds is None:
            try:
                seconds = float(getattr(settings, "ocr_time_budget_seconds", 8.0))
            except (TypeError, ValueError):
                seconds = 8.0
        self.seconds = max(0.5, min(60.0, seconds))
        self.deadline = time.monotonic() + self.seconds

    def remaining(self) -> float:
        return self.deadline - time.monotonic()


_slots_lock = threading.Lock()
_slots: threading.BoundedSemaphore | None = None
_slots_size = 0


def _slots_for_now() -> threading.BoundedSemaphore:
    global _slots, _slots_size
    try:
        size = max(1, min(16, int(getattr(settings, "ocr_max_concurrent", 2))))
    except (TypeError, ValueError):
        size = 2
    with _slots_lock:
        if _slots is None or size != _slots_size:
            _slots, _slots_size = threading.BoundedSemaphore(size), size
        return _slots


def _languages(status: EngineStatus, image: Any, budget: Budget) -> tuple[str, Any]:
    """The tesseract languages to read this image with, and the image turned the right way up (tesseract's
    orientation and script check: it answers only when there is enough text, and the image is kept as it is then)."""

    import pytesseract  # type: ignore

    installed = set(status.languages)
    configured = str(getattr(settings, "ocr_languages", "auto") or "auto").strip()
    if configured.lower() != "auto":
        wanted = [code for code in configured.replace(",", "+").split("+") if code.strip() in installed]
        return "+".join(dict.fromkeys(code.strip() for code in wanted)) or "eng", image
    chosen = [code for code in AUTO_BASE_LANGUAGES if code in installed]
    if "osd" in installed and budget.remaining() > 1.0:
        try:
            osd = pytesseract.image_to_osd(
                image, config="--psm 0", output_type=pytesseract.Output.DICT, timeout=min(OSD_SECONDS, budget.remaining() - 0.5)
            )
            rotate = int(osd.get("rotate") or 0)
            if rotate in (90, 180, 270) and float(osd.get("orientation_conf") or 0) >= 2.0:
                image = image.rotate(-rotate, expand=True, fillcolor=255)
            if float(osd.get("script_conf") or 0) >= 1.0:
                chosen.extend(code for code in SCRIPT_LANGUAGES.get(str(osd.get("script") or ""), ())[:1] if code in installed)
        except Exception:  # noqa: BLE001 - too little text to tell, or out of time: read with the base languages
            pass
    return "+".join(dict.fromkeys(chosen)) or "eng", image


def _read(status: EngineStatus, image: Any, budget: Budget) -> tuple[str, str]:
    """One image's text (and the languages read with) within the budget, or _Stop(ocr_timeout / ocr_busy)."""

    import pytesseract  # type: ignore

    slots = _slots_for_now()
    if budget.remaining() <= 0.2:
        raise _Stop(NOTE_TIMEOUT)
    if not slots.acquire(timeout=budget.remaining()):
        raise _Stop(NOTE_BUSY)
    try:
        languages, image = _languages(status, image, budget)
        remaining = budget.remaining()
        if remaining <= 0.2:
            raise _Stop(NOTE_TIMEOUT)
        try:
            text = pytesseract.image_to_string(image, lang=languages, config="--psm 3", timeout=remaining)
        except RuntimeError as exc:  # pytesseract kills the process and raises RuntimeError on its timeout
            if "timeout" in str(exc).lower():
                raise _Stop(NOTE_TIMEOUT) from None
            raise
        return str(text or ""), languages
    finally:
        slots.release()


# ---- images ----------------------------------------------------------------------------------------------------------


def _register_heif() -> None:
    try:
        from pillow_heif import register_heif_opener  # type: ignore

        register_heif_opener()
    except Exception:  # noqa: BLE001 - optional: without it a HEIC photo is "unsupported_image_format"
        pass


def _frames(data: bytes) -> list[Any]:
    """The image's frames to read (GIF: the first; TIFF: up to MAX_TIFF_FRAMES), decoded, or _Stop. The size is checked
    from the header, before anything is decoded (Pillow's own MAX_IMAGE_PIXELS guard stops at 89 million pixels; this
    one at MAX_SOURCE_PIXELS, and without changing Pillow's global setting for the rest of the API)."""

    from PIL import Image, ImageOps  # type: ignore

    _register_heif()
    try:
        image = Image.open(io.BytesIO(data))
    except Image.DecompressionBombError:
        raise _Stop(NOTE_TOO_LARGE) from None
    except Image.UnidentifiedImageError:
        raise _Stop(NOTE_UNSUPPORTED) from None
    except Exception:  # noqa: BLE001 - damaged file
        raise _Stop(NOTE_UNREADABLE) from None
    # The frames are copies: the source image (and its decoder) is closed however this ends.
    try:
        width, height = image.size
        if width <= 0 or height <= 0:
            raise _Stop(NOTE_UNREADABLE)
        if width * height > MAX_SOURCE_PIXELS:
            raise _Stop(NOTE_TOO_LARGE)
        count = 1
        if str(image.format or "").upper() == "TIFF":
            count = max(1, min(MAX_TIFF_FRAMES, int(getattr(image, "n_frames", 1) or 1)))
        frames: list[Any] = []
        try:
            for index in range(count):
                if index:
                    image.seek(index)
                    if image.size[0] * image.size[1] > MAX_SOURCE_PIXELS:
                        raise _Stop(NOTE_TOO_LARGE)
                frame = image.copy()
                frames.append(ImageOps.exif_transpose(frame) if index == 0 else frame)
        except _Stop:
            raise
        except Image.DecompressionBombError:
            raise _Stop(NOTE_TOO_LARGE) from None
        except Exception:  # noqa: BLE001 - truncated or damaged data: the frames read so far, or nothing
            if not frames:
                raise _Stop(NOTE_UNREADABLE) from None
        return frames
    finally:
        image.close()


def prepare(image: Any, *, enlarge: bool = True) -> Any:
    """Grey, contrast stretched, transparency on white, small images enlarged (bicubic, 2-3x), large ones scaled down."""

    from PIL import Image, ImageOps  # type: ignore

    if image.mode in ("RGBA", "LA", "PA") or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        background = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        background.alpha_composite(rgba)
        image = background
    grey = image.convert("L")
    grey = ImageOps.autocontrast(grey, cutoff=1)
    width, height = grey.size
    factor = 1
    if enlarge and max(width, height) < UPSCALE_BELOW_PX:
        line = _line_height(grey)
        factor = 2 if line is None else 3 if line < 12 else 2 if line < 24 else 1
    while factor > 1 and width * height * factor * factor > MAX_WORK_PIXELS:
        factor -= 1
    if enlarge and factor > 1:
        grey = grey.resize((width * factor, height * factor), Image.Resampling.BICUBIC)
    elif width * height > MAX_WORK_PIXELS:
        scale = (MAX_WORK_PIXELS / float(width * height)) ** 0.5
        grey = grey.resize((max(1, int(width * scale)), max(1, int(height * scale))), Image.Resampling.LANCZOS)
    return grey


def _line_height(grey: Any) -> float | None:
    """The median height in pixels of the bands of rows with ink (the lines of text), or None when there are none
    (light text on dark is measured the same way)."""

    import numpy as np  # type: ignore

    ink = np.asarray(grey) < 128
    if ink.size == 0:
        return None
    if ink.mean() > 0.5:
        ink = ~ink
    rows = ink.any(axis=1).astype(np.int8)
    edges = np.diff(np.concatenate(([0], rows, [0])))
    heights = np.flatnonzero(edges == -1) - np.flatnonzero(edges == 1)
    heights = heights[(heights >= 3) & (heights <= 200)]
    return float(np.median(heights)) if heights.size else None


def _details(started: float, *, languages: str = "", pages: int = 0, status: EngineStatus | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"engine": "tesseract", "seconds": round(time.monotonic() - started, 3)}
    if status is not None and status.version:
        out["version"] = status.version
    if languages:
        out["languages"] = languages
    if pages:
        out["pages"] = pages
    return out


def image_text(data: bytes, *, budget: Budget | None = None) -> Extraction:
    """The text of an image by OCR, and whether all of it was read (see the module docstring)."""

    started = time.monotonic()
    out = Extraction(kind="image")
    status = engine_status()
    if not status.available:
        out.details = {"engine": "tesseract", "unavailable": status.reason}
        return out.incomplete(NOTE_UNAVAILABLE)
    budget = budget or Budget()
    parts: list[str] = []
    languages = ""
    try:
        for frame in _frames(data):
            text, languages = _read(status, prepare(frame), budget)
            if text.strip():
                parts.append(text.strip())
    except _Stop as stop:
        out.incomplete(stop.note)
    except Exception as exc:  # noqa: BLE001 - tesseract failed on this image: not checked, never raised
        log.warning("OCR failed: %s", type(exc).__name__)
        out.incomplete(NOTE_UNREADABLE)
    out.text = "\n\n".join(parts)
    out.details = _details(started, languages=languages, pages=len(parts), status=status)
    if not out.text.strip() and out.complete:
        out.incomplete("no_text")
    return out


# ---- PDFs ------------------------------------------------------------------------------------------------------------


def _pdf_settings() -> tuple[int, int]:
    try:
        pages = max(1, min(200, int(getattr(settings, "ocr_pdf_max_pages", 20))))
    except (TypeError, ValueError):
        pages = 20
    try:
        dpi = max(72, min(400, int(getattr(settings, "ocr_pdf_dpi", 200))))
    except (TypeError, ValueError):
        dpi = 200
    return pages, dpi


def _render(page: Any, dpi: int) -> Any:
    """A page as a grey Pillow image at ``dpi`` (less when that would pass MAX_WORK_PIXELS)."""

    import pymupdf as fitz  # type: ignore
    from PIL import Image  # type: ignore

    zoom = dpi / 72.0
    rect = page.rect
    pixels = rect.width * zoom * rect.height * zoom
    if pixels > MAX_WORK_PIXELS:
        zoom *= (MAX_WORK_PIXELS / pixels) ** 0.5
    pixmap = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), colorspace=fitz.csGRAY, alpha=False)
    return Image.frombytes("L", (pixmap.width, pixmap.height), pixmap.samples)


def pdf_text(data: bytes, *, ocr: bool = True, budget: Budget | None = None) -> Extraction:
    """The text of a PDF: each page's text layer, and OCR of the pages that are scans (see the module docstring).
    ``ocr=False`` (inside an archive) reads the text layers only; a scanned page then makes it incomplete."""

    started = time.monotonic()
    out = Extraction(kind="pdf")
    try:
        import pymupdf as fitz  # type: ignore

        document = fitz.open(stream=data, filetype="pdf")
    except Exception:  # noqa: BLE001 - not a PDF PyMuPDF opens: the text layer through pypdf, no OCR
        from app.services.sensitive_data_detection_service import _extract_text_with_pdf_libs

        out.text = _extract_text_with_pdf_libs(data)
        if not out.text.strip():
            out.incomplete("no_text")
        return out
    max_pages, dpi = _pdf_settings()
    status: EngineStatus | None = None
    budget = budget or Budget()
    parts: list[str] = []
    ocr_pages = 0
    rendered_pixels = 0
    languages = ""
    stopped = ""
    with document:
        if document.needs_pass:
            return out.incomplete("encrypted")
        for page in document:
            try:
                text = page.get_text("text") or ""
                scanned = len(text.strip()) < MIN_PAGE_TEXT_CHARS and bool(page.get_images(full=False))
            except Exception:  # noqa: BLE001 - one damaged page
                out.incomplete("damaged_page")
                continue
            if not scanned:
                if text.strip():
                    parts.append(text)
                continue
            if text.strip():
                parts.append(text)
            if stopped:
                continue
            if not ocr:
                out.incomplete(NOTE_NOT_RUN_IN_ARCHIVE)
                stopped = NOTE_NOT_RUN_IN_ARCHIVE
                continue
            if status is None:
                status = engine_status()
            if not status.available:
                out.incomplete(NOTE_UNAVAILABLE)
                stopped = NOTE_UNAVAILABLE
                continue
            if ocr_pages >= max_pages or rendered_pixels >= MAX_PDF_TOTAL_PIXELS:
                out.incomplete(NOTE_PAGE_LIMIT)
                stopped = NOTE_PAGE_LIMIT
                continue
            try:
                image = _render(page, dpi)
                rendered_pixels += image.size[0] * image.size[1]
                found, languages = _read(status, prepare(image, enlarge=False), budget)
                ocr_pages += 1
                if found.strip():
                    parts.append(found)
            except _Stop as stop:
                out.incomplete(stop.note)
                stopped = stop.note
            except Exception as exc:  # noqa: BLE001 - this page could not be rendered or read
                log.warning("OCR of a PDF page failed: %s", type(exc).__name__)
                out.incomplete(NOTE_UNREADABLE)
    out.text = "\n".join(parts)
    if ocr_pages or (status is not None and not status.available):
        out.details = _details(started, languages=languages, pages=ocr_pages, status=status)
    if not out.text.strip() and out.complete:
        out.incomplete("no_text")
    return out
