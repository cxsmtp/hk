"""The text of files sent to the content checks, and whether all of it could be read.

``extract_file_text`` reads text files, PDF and images (app/services/ocr_engine.py: each PDF page's text layer, OCR
of scanned pages and of images), Office (.docx / .pptx / .xlsx), OpenDocument (.odt / .ods / .odp), RTF, legacy
Office (.doc / .ppt through olefile, .xls through xlrd) and ZIP archives (their text-like, Office, OpenDocument, RTF and
PDF entries, and archives inside them). It never writes to disk.

Each result says whether the file was read *completely*: an encrypted file or entry, an archive entry of a type
nothing here reads, an archive over its limits (entries, total uncompressed size, nesting depth), or text past the
read limit makes it incomplete, and the caller counts the file as content that could not be checked (the policy's
unknown-content action applies: a justification in Block and Mask mode).
"""

from __future__ import annotations

import html
import io
import re
import struct
import zipfile
from dataclasses import dataclass, field

#: Text read from one file at most (over all of an archive's entries).
MAX_TEXT_CHARS = 4_000_000
#: ZIP archives: entries looked at, total uncompressed bytes read (a ZIP bomb stops here), one entry's size, and how
#: deep archives inside archives are opened (1: an archive inside the upload is opened, one inside that is not).
ZIP_MAX_ENTRIES = 1_000
ZIP_MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
ZIP_MAX_ENTRY_BYTES = 16 * 1024 * 1024
ZIP_MAX_DEPTH = 1
#: An entry that claims to expand more than this many times over is not read (a ZIP bomb).
ZIP_MAX_COMPRESSION_RATIO = 200
#: Uncompressed XML read from one Office or OpenDocument file at most.
OFFICE_MAX_XML_BYTES = 40 * 1024 * 1024
#: Legacy Office (OLE) streams read at most.
OLE_MAX_STREAM_BYTES = 32 * 1024 * 1024

TEXT_EXTENSIONS = frozenset(
    {
        "txt", "text", "md", "markdown", "rst", "csv", "tsv", "log", "json", "jsonl", "ndjson", "ipynb", "xml", "yaml",
        "yml", "toml", "ini", "cfg", "conf", "config", "properties", "env", "pem", "key", "crt", "cer", "pub", "csr",
        "sql", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "java", "go", "rb", "php", "cs", "sh", "bash", "zsh", "ps1",
        "bat", "cmd", "tf", "tfvars", "hcl", "c", "h", "cc", "cpp", "hpp", "rs", "kt", "kts", "swift", "scala", "r", "pl",
        "lua", "dart", "vue", "svelte", "html", "htm", "css", "scss", "graphql", "gql", "proto", "gradle", "mk",
        "htaccess", "npmrc", "pypirc", "netrc", "pgpass", "gitconfig", "editorconfig", "svg", "eml", "vcf", "ics", "srt",
        "vtt", "tex", "bib", "diff", "patch",
    }
)
TEXT_FILE_NAMES = frozenset({"dockerfile", "makefile", "jenkinsfile", "procfile", "gemfile", "rakefile", "vagrantfile"})
_TEXT_MIME = re.compile(
    r"^(?:text/.+|(?:application|text)/(?:json|xml|yaml|x-yaml|csv|javascript|ecmascript|x-javascript|x-sh|"
    r"x-shellscript|x-python|sql|x-sql|toml|x-pem-file|x-httpd-php|x-ipynb\+json|x-ndjson|jsonl)|.+\+(?:json|xml|yaml))$"
)

_OOXML_PARTS = {
    "docx": re.compile(r"^word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$", re.I),
    "pptx": re.compile(r"^ppt/(?:slides/slide\d+|notesSlides/notesSlide\d+)\.xml$", re.I),
    "xlsx": re.compile(r"^xl/(?:sharedStrings|worksheets/sheet\d+)\.xml$", re.I),
}
_ODF_PARTS = re.compile(r"^(?:content|styles)\.xml$")


@dataclass
class Extraction:
    text: str = ""
    complete: bool = True
    #: Why it is incomplete (encrypted, unsupported entry, limit reached...), for the evidence.
    notes: list[str] = field(default_factory=list)
    kind: str = ""
    #: How it was read, for the evidence (OCR: engine, version, languages, pages, seconds).
    details: dict = field(default_factory=dict)

    def incomplete(self, note: str) -> "Extraction":
        self.complete = False
        if note not in self.notes and len(self.notes) < 20:
            self.notes.append(note)
        return self


def _extension(name: str) -> str:
    base = re.split(r"[\\/]", str(name or "").lower())[-1]
    if base.startswith(".env") or base.endswith(".env"):
        return "env"
    if "." not in base:
        return base if base in TEXT_FILE_NAMES else ""
    return base.rsplit(".", 1)[1]


def file_kind(name: str | None, mime: str | None, data: bytes = b"") -> str:
    """text / pdf / image / docx / pptx / xlsx / odf / rtf / doc / xls / ppt / zip, or "" when nothing here reads it."""

    ext = _extension(name or "")
    mime_l = str(mime or "").split(";")[0].strip().lower()
    if ext == "pdf" or "pdf" in mime_l:
        return "pdf"
    if ext in {"png", "jpg", "jpeg", "bmp", "tif", "tiff", "webp", "gif", "heic", "heif"} or mime_l.startswith("image/") and ext != "svg":
        return "image"
    if ext in {"docx", "docm", "dotx"} or "wordprocessingml" in mime_l:
        return "docx"
    if ext in {"pptx", "pptm", "ppsx"} or "presentationml" in mime_l:
        return "pptx"
    if ext in {"xlsx", "xlsm", "xltx"} or "spreadsheetml" in mime_l:
        return "xlsx"
    if ext in {"odt", "ods", "odp", "ott", "ots", "otp"} or "opendocument" in mime_l:
        return "odf"
    if ext == "rtf" or "rtf" in mime_l or data[:5] == b"{\\rtf":
        return "rtf"
    if ext in {"doc", "dot"} or mime_l == "application/msword":
        return "doc"
    if ext in {"xls", "xlt"} or mime_l == "application/vnd.ms-excel":
        return "xls"
    if ext in {"ppt", "pps", "pot"} or mime_l == "application/vnd.ms-powerpoint":
        return "ppt"
    if ext == "zip" or mime_l in {"application/zip", "application/x-zip-compressed", "application/x-zip"}:
        return "zip"
    if ext in TEXT_EXTENSIONS or ext in TEXT_FILE_NAMES or _TEXT_MIME.match(mime_l):
        return "text"
    return ""


def is_text_like(name: str | None, mime: str | None) -> bool:
    return file_kind(name, mime) == "text"


# ---- text ------------------------------------------------------------------------------------------------------------


def decode_text(data: bytes) -> Extraction:
    """A text file's text (UTF-8, UTF-16 with a byte-order mark, else Latin-1); incomplete when it is really binary."""

    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", errors="replace")
    elif b"\x00" in data[:8192]:
        return Extraction(kind="text").incomplete("binary_content")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
    sample = text[:8192]
    control = sum(1 for ch in sample if (ord(ch) < 9 or 13 < ord(ch) < 32) or ch == "\ufffd")
    if sample and control / len(sample) > 0.02:
        return Extraction(kind="text").incomplete("binary_content")
    return Extraction(text=text, kind="text")


# ---- XML (Office, OpenDocument) --------------------------------------------------------------------------------------


def _xml_text(xml: str) -> str:
    xml = re.sub(r"</(?:w:p|a:p|row|si|text:p|text:h|table:table-row|text:list-item)>", "\n", xml)
    xml = re.sub(r"<(?:w:tab|w:br|text:tab|text:line-break|text:s)\b[^>]*/?>", " ", xml)
    text = re.sub(r"<[^>]+>", " ", xml)
    text = html.unescape(text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _zip_parts_text(data: bytes, pattern: re.Pattern[str], kind: str) -> Extraction:
    out = Extraction(kind=kind)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception:  # noqa: BLE001 - not a ZIP: nothing read
        return out.incomplete("unreadable_archive")
    parts: list[str] = []
    budget = OFFICE_MAX_XML_BYTES
    with archive:
        for info in sorted(archive.infolist(), key=lambda item: item.filename):
            if not pattern.match(info.filename):
                continue
            if info.flag_bits & 0x1:
                out.incomplete("encrypted")
                continue
            if info.file_size > budget:
                out.incomplete("xml_limit")
                continue
            try:
                raw = archive.read(info)
            except Exception:  # noqa: BLE001 - a damaged part
                out.incomplete("damaged_part")
                continue
            budget -= len(raw)
            parts.append(_xml_text(raw.decode("utf-8", errors="ignore")))
    out.text = "\n".join(part for part in parts if part)
    if not parts and "EncryptedPackage" in str(data[:4096]):
        out.incomplete("encrypted")
    return out


def office_zip_text(data: bytes, kind: str) -> Extraction:
    """A Word / PowerPoint / Excel file's text (its XML parts)."""

    pattern = _OOXML_PARTS.get(kind)
    if pattern is None:
        return Extraction(kind=kind).incomplete("unsupported")
    if data[:4] == b"\xd0\xcf\x11\xe0":
        # An encrypted OOXML file is an OLE container holding an EncryptedPackage stream.
        return Extraction(kind=kind).incomplete("encrypted")
    return _zip_parts_text(data, pattern, kind)


def opendocument_text(data: bytes) -> Extraction:
    """An OpenDocument text / spreadsheet / presentation's text (content.xml and styles.xml: headers, footers)."""

    out = _zip_parts_text(data, _ODF_PARTS, "odf")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            manifest = archive.read("META-INF/manifest.xml").decode("utf-8", errors="ignore")
        if "encryption-data" in manifest:
            out.incomplete("encrypted")
    except Exception:  # noqa: BLE001 - no manifest: nothing more to tell
        pass
    return out


# ---- RTF -------------------------------------------------------------------------------------------------------------

#: Destinations whose content is not document text (font and colour tables, pictures, embedded objects' data...).
_RTF_SKIP_DESTINATIONS = frozenset(
    {
        "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "objdata", "themedata", "colorschememapping",
        "datastore", "latentstyles", "listtable", "listoverridetable", "rsidtbl", "generator", "xmlnstbl", "mmathPr",
        "filetbl", "revtbl",
    }
)
_RTF_TOKEN = re.compile(r"\\([a-zA-Z]+)(-?\d+)? ?|\\'([0-9a-fA-F]{2})|\\([^a-zA-Z])|([{}])|([^\\{}\r\n]+)|[\r\n]+")


def rtf_text(data: bytes) -> Extraction:
    """An RTF document's text: groups, control words, \\'hh and \\uN escapes; tables, pictures and fonts skipped."""

    source = data.decode("latin-1")
    out: list[str] = []
    stack: list[tuple[bool, int]] = []
    skip = False
    uc = 1
    pending_skip = 0
    encoding = "cp1252"
    for match in _RTF_TOKEN.finditer(source):
        word, arg, hexcode, symbol, brace, plain = match.groups()
        if brace == "{":
            stack.append((skip, uc))
            continue
        if brace == "}":
            if stack:
                skip, uc = stack.pop()
            continue
        if word is not None:
            if pending_skip and word != "u":
                pending_skip = 0
            if word in _RTF_SKIP_DESTINATIONS:
                skip = True
            elif word == "ansicpg" and arg:
                encoding = f"cp{arg}"
            elif word == "uc" and arg:
                uc = int(arg)
            elif skip:
                continue
            elif word in {"par", "line", "row", "sect", "page"}:
                out.append("\n")
            elif word in {"tab", "cell"}:
                out.append("\t")
            elif word == "u" and arg:
                code = int(arg)
                out.append(chr(code + 65536 if code < 0 else code))
                pending_skip = uc
            continue
        if symbol is not None:
            if symbol == "*":
                skip = True
            elif not skip and symbol in "\\{}":
                out.append(symbol)
            elif not skip and symbol == "~":
                out.append(" ")
            continue
        if hexcode is not None:
            if pending_skip:
                pending_skip -= 1
                continue
            if not skip:
                try:
                    out.append(bytes([int(hexcode, 16)]).decode(encoding, errors="replace"))
                except LookupError:
                    out.append(bytes([int(hexcode, 16)]).decode("cp1252", errors="replace"))
            continue
        if plain is not None:
            if pending_skip:
                plain = plain[pending_skip:]
                pending_skip = 0
            if not skip:
                out.append(plain)
    text = re.sub(r"[ \t]+\n", "\n", "".join(out))
    return Extraction(text=text.strip(), kind="rtf")


# ---- legacy Office (OLE compound files) ------------------------------------------------------------------------------


def _ole(data: bytes):
    try:
        import olefile  # type: ignore
    except Exception:  # noqa: BLE001 - not installed: the file is content that could not be checked
        return None
    try:
        if not olefile.isOleFile(io.BytesIO(data)):
            return None
        return olefile.OleFileIO(io.BytesIO(data))
    except Exception:  # noqa: BLE001 - a damaged container
        return None


def _ole_stream(ole, name: str) -> bytes | None:
    try:
        if not ole.exists(name):
            return None
        if ole.get_size(name) > OLE_MAX_STREAM_BYTES:
            return None
        return ole.openstream(name).read()
    except Exception:  # noqa: BLE001
        return None


def doc_text(data: bytes) -> Extraction:
    """A Word 97-2003 document's text through its piece table (FIB -> CLX -> PlcPcd), as [MS-DOC] describes."""

    out = Extraction(kind="doc")
    ole = _ole(data)
    if ole is None:
        return out.incomplete("unreadable_container")
    with ole:
        word = _ole_stream(ole, "WordDocument")
        if not word or len(word) < 0x200 or struct.unpack_from("<H", word, 0)[0] != 0xA5EC:
            return out.incomplete("unreadable_document")
        flags = struct.unpack_from("<H", word, 0x0A)[0]
        if flags & 0x0100:
            return out.incomplete("encrypted")
        table = _ole_stream(ole, "1Table" if flags & 0x0200 else "0Table")
        # FIB: FibBase (32 bytes), csw + FibRgW, cslw + FibRgLw, cbRgFcLcb + FibRgFcLcb; fcClx / lcbClx is pair 33.
        csw = struct.unpack_from("<H", word, 32)[0]
        cslw = struct.unpack_from("<H", word, 34 + 2 * csw)[0]
        rg_fc_lcb = 34 + 2 * csw + 2 + 4 * cslw + 2
        if rg_fc_lcb + 34 * 8 > len(word):
            return out.incomplete("unreadable_document")
        fc_clx, lcb_clx = struct.unpack_from("<II", word, rg_fc_lcb + 33 * 8)
        if not table or lcb_clx == 0 or fc_clx + lcb_clx > len(table):
            return out.incomplete("unreadable_document")
        clx = table[fc_clx : fc_clx + lcb_clx]
        pos = 0
        while pos < len(clx) and clx[pos] == 0x01:  # Prc: property modifiers, skipped
            pos += 3 + struct.unpack_from("<H", clx, pos + 1)[0]
        if pos >= len(clx) or clx[pos] != 0x02:
            return out.incomplete("unreadable_document")
        lcb = struct.unpack_from("<I", clx, pos + 1)[0]
        plc = clx[pos + 5 : pos + 5 + lcb]
        count = (len(plc) - 4) // 12
        if count <= 0:
            return out
        cps = struct.unpack_from(f"<{count + 1}I", plc, 0)
        parts: list[str] = []
        total = 0
        for index in range(count):
            fc = struct.unpack_from("<I", plc, 4 * (count + 1) + 8 * index + 2)[0]
            chars = max(0, cps[index + 1] - cps[index])
            if fc & 0x40000000:
                start = (fc & 0x3FFFFFFF) // 2
                piece = word[start : start + chars].decode("cp1252", errors="replace")
            else:
                piece = word[fc : fc + 2 * chars].decode("utf-16-le", errors="replace")
            parts.append(piece)
            total += len(piece)
            if total > MAX_TEXT_CHARS:
                out.incomplete("text_limit")
                break
        text = "".join(parts)
        # Field codes, cell and paragraph marks: plain separators.
        text = re.sub(r"[\x13\x14\x15]", " ", text).replace("\r", "\n").replace("\x07", "\t").replace("\x0b", "\n")
        out.text = text.strip()
    return out


_PPT_TEXT_ATOMS = {0x0FA0: "utf-16-le", 0x0FA8: "latin-1", 0x0FBA: "utf-16-le"}  # TextChars, TextBytes, CString


def ppt_text(data: bytes) -> Extraction:
    """A PowerPoint 97-2003 file's text: the text atoms of its "PowerPoint Document" record stream."""

    out = Extraction(kind="ppt")
    ole = _ole(data)
    if ole is None:
        return out.incomplete("unreadable_container")
    with ole:
        if ole.exists("EncryptedSummary"):
            return out.incomplete("encrypted")
        stream = _ole_stream(ole, "PowerPoint Document")
    if not stream:
        return out.incomplete("unreadable_document")
    parts: list[str] = []
    pos = 0
    total = 0
    while pos + 8 <= len(stream):
        ver_instance, rec_type, rec_len = struct.unpack_from("<HHI", stream, pos)
        pos += 8
        if (ver_instance & 0x000F) == 0x000F:
            continue  # a container: its records follow
        if rec_type in _PPT_TEXT_ATOMS and pos + rec_len <= len(stream):
            piece = stream[pos : pos + rec_len].decode(_PPT_TEXT_ATOMS[rec_type], errors="replace")
            parts.append(piece.replace("\r", "\n").replace("\x0b", "\n"))
            total += len(piece)
            if total > MAX_TEXT_CHARS:
                out.incomplete("text_limit")
                break
        pos += rec_len
    out.text = "\n".join(part.strip() for part in parts if part.strip())
    return out


def xls_text(data: bytes) -> Extraction:
    """An Excel 97-2003 workbook's cell text, through xlrd."""

    out = Extraction(kind="xls")
    try:
        import xlrd  # type: ignore
    except Exception:  # noqa: BLE001 - not installed
        return out.incomplete("reader_unavailable")
    try:
        book = xlrd.open_workbook(file_contents=data, on_demand=True, logfile=io.StringIO())
    except Exception as exc:  # noqa: BLE001 - encrypted or damaged
        return out.incomplete("encrypted" if "encrypt" in str(exc).lower() else "unreadable_document")
    rows: list[str] = []
    total = 0
    try:
        for sheet_index in range(book.nsheets):
            sheet = book.sheet_by_index(sheet_index)
            rows.append(str(sheet.name))
            for row_index in range(sheet.nrows):
                row = "\t".join(str(value) for value in sheet.row_values(row_index) if str(value) != "")
                if row:
                    rows.append(row)
                    total += len(row)
                if total > MAX_TEXT_CHARS:
                    out.incomplete("text_limit")
                    break
            book.unload_sheet(sheet_index)
            if not out.complete:
                break
    except Exception:  # noqa: BLE001 - a damaged sheet
        out.incomplete("unreadable_document")
    finally:
        book.release_resources()
    out.text = "\n".join(rows)
    return out


# ---- ZIP archives ----------------------------------------------------------------------------------------------------


def zip_text(data: bytes, *, depth: int = 0) -> Extraction:
    """The text of an archive's entries that can be read; anything else in it makes the result incomplete."""

    out = Extraction(kind="zip")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception:  # noqa: BLE001
        return out.incomplete("unreadable_archive")
    parts: list[str] = []
    total_bytes = 0
    total_chars = 0
    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > ZIP_MAX_ENTRIES:
            out.incomplete("too_many_entries")
            infos = infos[:ZIP_MAX_ENTRIES]
        for info in infos:
            name = info.filename
            if info.flag_bits & 0x1:
                out.incomplete("encrypted_entry")
                continue
            kind = file_kind(name, None)
            if kind in {"", "image"}:
                out.incomplete(f"unsupported_entry:{_extension(name) or 'none'}")
                continue
            if kind == "zip" and depth >= ZIP_MAX_DEPTH:
                out.incomplete("nesting_limit")
                continue
            ratio = info.file_size / max(1, info.compress_size)
            if (
                info.file_size > ZIP_MAX_ENTRY_BYTES
                or total_bytes + info.file_size > ZIP_MAX_TOTAL_UNCOMPRESSED_BYTES
                or (info.file_size > 1024 * 1024 and ratio > ZIP_MAX_COMPRESSION_RATIO)
            ):
                out.incomplete("size_limit")
                continue
            try:
                with archive.open(info) as handle:
                    raw = handle.read(ZIP_MAX_ENTRY_BYTES + 1)
            except Exception:  # noqa: BLE001 - damaged or unsupported compression
                out.incomplete("damaged_entry")
                continue
            if len(raw) > ZIP_MAX_ENTRY_BYTES:
                out.incomplete("size_limit")
                continue
            total_bytes += len(raw)
            inner = extract_file_text(name, None, raw, depth=depth + 1)
            if not inner.complete:
                out.incomplete(f"entry:{name[-80:]}:{inner.notes[0] if inner.notes else 'unreadable'}")
            if inner.text:
                parts.append(f"{name}\n{inner.text}")
                total_chars += len(inner.text)
            if total_chars > MAX_TEXT_CHARS:
                out.incomplete("text_limit")
                break
    out.text = "\n\n".join(parts)
    return out


# ---- dispatch --------------------------------------------------------------------------------------------------------


def extract_file_text(name: str | None, mime: str | None, data: bytes, *, depth: int = 0) -> Extraction:
    """The text of one file and whether all of it was read (see the module docstring)."""

    kind = file_kind(name, mime, data)
    if kind == "text":
        out = decode_text(data)
    elif kind in _OOXML_PARTS:
        out = office_zip_text(data, kind)
    elif kind == "odf":
        out = opendocument_text(data)
    elif kind == "rtf":
        out = rtf_text(data)
    elif kind == "doc":
        out = doc_text(data)
    elif kind == "ppt":
        out = ppt_text(data)
    elif kind == "xls":
        out = xls_text(data)
    elif kind == "zip":
        out = zip_text(data, depth=depth)
    elif kind == "pdf":
        from app.services.ocr_engine import pdf_text

        # Inside an archive the text layers are read, not scans (one file's OCR budget is not spent per entry).
        out = pdf_text(data, ocr=depth == 0)
    elif kind == "image":
        from app.services.ocr_engine import image_text

        out = image_text(data)
    else:
        return Extraction(kind="").incomplete("unsupported_file_type")
    if len(out.text) > MAX_TEXT_CHARS:
        out.text = out.text[:MAX_TEXT_CHARS]
        out.incomplete("text_limit")
    return out
