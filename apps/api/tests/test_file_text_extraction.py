"""Large and unusual files are checked, or counted as content that could not be checked.

Server side: ZIP archives (with limits on entries, uncompressed size and nesting), legacy .doc / .xls / .ppt, OpenDocument
and RTF are read; every text is checked in full (no longer only the first 60,000 characters of a request); a text the
client cut off without scanning the rest, or a file only partly read, is reported as unverified.
"""

from __future__ import annotations

import base64
import gzip
import io
import zipfile
from pathlib import Path

import pytest

from app.services import file_text_extraction as fte
from app.services.sensitive_data_detection_service import detect_sensitive_data, file_content_unverified
from test_protection_modes import _file_check, _owner, _set_mode, test_env  # noqa: F401 - test_env is a fixture

CARD = "4111 1111 1111 1111"
FIXTURES = Path(__file__).parent / "fixtures" / "legacy_documents"


def _zip(entries: dict[str, bytes], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _docx(text: str) -> bytes:
    return _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": f"<w:document><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>".encode()})


def _odt(text: str) -> bytes:
    content = f'<office:document-content><office:body><office:text><text:p>{text}</text:p></office:text></office:body></office:document-content>'
    return _zip({"mimetype": b"application/vnd.oasis.opendocument.text", "content.xml": content.encode(), "META-INF/manifest.xml": b"<manifest/>"})


# ---- kinds -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,mime",
    [
        (".env", ""), ("prod.env", "application/octet-stream"), ("id_rsa.pem", ""), ("server.key", ""), ("values.yaml", ""),
        ("values.yml", ""), ("config.json", ""), ("dump.sql", ""), ("app.ts", ""), ("app.js", ""), ("app.py", ""),
        ("Main.java", ""), ("main.go", ""), ("app.rb", ""), ("index.php", ""), ("Program.cs", ""), ("run.sh", ""),
        ("analysis.ipynb", ""), ("main.tf", ""), ("settings.ini", ""), ("nginx.conf", ""), ("app.properties", ""),
        ("server.log", ""), ("export.csv", ""), ("export.tsv", ""), ("README.md", ""), ("notes.txt", ""),
        ("anything", "text/plain"), ("data", "application/json"),
    ],
)
def test_text_like_files_by_name_or_type(name: str, mime: str) -> None:
    assert fte.is_text_like(name, mime)


def test_other_kinds() -> None:
    assert fte.file_kind("a.zip", None) == "zip"
    assert fte.file_kind("a.doc", None) == "doc"
    assert fte.file_kind("a.xls", None) == "xls"
    assert fte.file_kind("a.ppt", None) == "ppt"
    assert fte.file_kind("a.odt", None) == fte.file_kind("a.ods", None) == fte.file_kind("a.odp", None) == "odf"
    assert fte.file_kind("a.rtf", None) == "rtf"
    assert fte.file_kind("tool.exe", "application/octet-stream") == ""


# ---- formats ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("ext", ["doc", "xls", "ppt", "rtf"])
def test_legacy_office_and_rtf_text(ext: str) -> None:
    data = gzip.decompress((FIXTURES / f"legacy.{ext}.gz").read_bytes())
    result = fte.extract_file_text(f"legacy.{ext}", None, data)
    assert result.complete, result.notes
    assert CARD in result.text
    assert "jane.doe@acme-customer.example" in result.text


def test_opendocument_text() -> None:
    result = fte.extract_file_text("notes.odt", None, _odt(f"Card {CARD} &amp; more"))
    assert result.complete and f"Card {CARD} & more" in result.text


def test_rtf_unicode_and_hex_escapes() -> None:
    rtf = rb"{\rtf1\ansi\ansicpg1252{\fonttbl{\f0 Arial;}}{\*\generator Hidden;}Caf\'e9 \u8364? card 4111\~1111 1111 1111\par next}"
    result = fte.rtf_text(rtf)
    assert "Café €" in result.text and "Arial" not in result.text and "Hidden" not in result.text
    assert "4111 1111 1111 1111" in result.text


def test_broken_legacy_files_are_incomplete() -> None:
    assert not fte.extract_file_text("x.doc", None, b"not an OLE file").complete
    assert not fte.extract_file_text("x.xls", None, b"not a workbook").complete
    assert not fte.extract_file_text("x.ppt", None, b"\xd0\xcf\x11\xe0broken").complete
    # An encrypted .docx is an OLE container, not a ZIP.
    assert fte.extract_file_text("x.docx", None, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64).notes == ["encrypted"]


# ---- ZIP -------------------------------------------------------------------------------------------------------------


def test_zip_reads_text_office_and_nested_archives() -> None:
    # A made-up key, assembled at run time so secret scanners don't report the test itself.
    fake_key = "sk_" + "live_" + "abcdefghijklmnop1234"
    inner = _zip({"deep/secrets.env": f"STRIPE_KEY={fake_key}\n".encode()})
    archive = _zip(
        {
            "export/customers.csv": f"name,card\nJane,{CARD}\n".encode(),
            "export/report.docx": _docx("Contract for jane.doe@acme-customer.example"),
            "export/notes.odt": _odt("Board notes"),
            "export/inner.zip": inner,
            "export/": b"",
        }
    )
    result = fte.extract_file_text("export.zip", "application/zip", archive)
    assert result.complete, result.notes
    assert CARD in result.text
    assert "jane.doe@acme-customer.example" in result.text
    assert fake_key in result.text
    assert "Board notes" in result.text


def test_zip_with_unreadable_or_nested_too_deep_entries_is_incomplete() -> None:
    picture = _zip({"photo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 32, "readme.txt": b"hello"})
    result = fte.extract_file_text("a.zip", None, picture)
    assert not result.complete and "hello" in result.text
    assert any("unsupported_entry:png" in note for note in result.notes)

    deepest = _zip({"x.txt": b"deep"})
    two_levels = _zip({"level1.zip": _zip({"level2.zip": deepest})})
    nested = fte.extract_file_text("a.zip", None, two_levels)
    assert not nested.complete
    assert any("nesting_limit" in note for note in nested.notes)


def test_zip_limits_stop_bombs(monkeypatch) -> None:
    # One entry that expands far beyond its size: not read.
    bomb = _zip({"zeros.txt": b"0" * (ZIP_ENTRY := 2 * 1024 * 1024)})
    assert len(bomb) < ZIP_ENTRY // 100
    result = fte.extract_file_text("bomb.zip", None, bomb)
    assert not result.complete and "size_limit" in result.notes

    # Total uncompressed size and entry count.
    monkeypatch.setattr(fte, "ZIP_MAX_TOTAL_UNCOMPRESSED_BYTES", 10_000)
    many = _zip({f"part{i}.txt": b"a b c d " * 500 for i in range(5)})
    assert "size_limit" in fte.extract_file_text("many.zip", None, many).notes
    monkeypatch.setattr(fte, "ZIP_MAX_ENTRIES", 3)
    assert "too_many_entries" in fte.extract_file_text("many.zip", None, _zip({f"{i}.txt": b"x" for i in range(5)})).notes


def test_zip_with_an_encrypted_entry_is_incomplete() -> None:
    data = bytearray(_zip({"secret.txt": b"hidden"}, compression=zipfile.ZIP_STORED))
    # Set the "encrypted" flag on the local and central headers.
    for signature, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        index = data.find(signature)
        data[index + flag_offset] |= 0x01
    result = fte.extract_file_text("enc.zip", None, bytes(data))
    assert not result.complete and "encrypted_entry" in result.notes


# ---- the detection service -------------------------------------------------------------------------------------------


def test_the_whole_text_is_checked_not_only_the_first_60000_characters() -> None:
    text = "lorem ipsum dolor sit amet " * 12_000 + f"card {CARD} end"
    assert len(text) > 300_000
    result = detect_sensitive_data(file_meta=[{"name": "big.txt", "text_preview": text}])
    assert result["contains_sensitive"] is True
    assert any(row.get("entity_type") == "credit_card" for row in result["entities"])
    assert file_content_unverified(result) is False


def test_cut_off_text_without_a_local_scan_is_unverified() -> None:
    cut = detect_sensitive_data(file_meta=[{"name": "big.txt", "text_preview": "hello world", "text_preview_truncated": True}])
    assert file_content_unverified(cut) is True
    scanned = detect_sensitive_data(
        file_meta=[{"name": "big.txt", "text_preview": "hello world", "text_preview_truncated": True, "local_scan": {"complete": True}}]
    )
    assert file_content_unverified(scanned) is False


def test_archive_bytes_are_read_by_the_server() -> None:
    archive = _zip({"customers.csv": f"name,card\nJane,{CARD}\n".encode()})
    result = detect_sensitive_data(
        file_meta=[{"name": "export.zip", "mime_type": "application/zip", "content_b64": base64.b64encode(archive).decode()}]
    )
    assert result["contains_sensitive"] is True
    assert file_content_unverified(result) is False

    with_image = _zip({"customers.csv": b"name\nJane\n", "scan.jpg": b"\xff\xd8\xff" + b"\x00" * 16})
    partial = detect_sensitive_data(
        file_meta=[{"name": "export.zip", "content_b64": base64.b64encode(with_image).decode()}]
    )
    assert file_content_unverified(partial) is True


def test_upload_checks_report_unknown_content(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "files-unknown@example.com")
    _set_mode(client, headers, "block")

    cut = _file_check(client, headers, {"name": "dump.sql", "type": "", "size": 900_000, "text_preview": "select 1", "text_preview_truncated": True})
    assert cut["content_unverified"] is True

    archive = _zip({"customers.csv": f"name,card\nJane,{CARD}\n".encode()})
    zipped = _file_check(client, headers, {"name": "export.zip", "type": "application/zip", "size": len(archive), "content": archive})
    assert zipped["decision"] in {"block", "require_justification"}, zipped

    legacy = gzip.decompress((FIXTURES / "legacy.xls.gz").read_bytes())
    workbook = _file_check(client, headers, {"name": "q3.xls", "type": "application/vnd.ms-excel", "size": len(legacy), "content": legacy})
    assert workbook["decision"] in {"block", "require_justification"}, workbook
    assert not workbook.get("content_unverified")
