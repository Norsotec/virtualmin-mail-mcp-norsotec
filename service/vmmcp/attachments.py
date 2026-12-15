"""Find attachments in a message and turn them into something the model can read.

Supported formats:

- text: plain text, CSV, HTML (converted), calendar files, JSON, XML
- PDF (text layer via ``pypdf``; scanned PDFs without a text layer have none)
- Office Open XML: DOCX and XLSX; OpenDocument: ODT and ODS
- attached emails (``message/rfc822``, ``.eml``): headers and text body
- images (PNG, JPEG, GIF, WEBP): returned as an image, so the model can look at them

Attachments are untrusted, possibly hostile files. The extractors only read
what they need, cap every size they touch (compressed and uncompressed), and
never execute or render anything. ZIP-based formats are checked against
decompression bombs before a single member is read.
"""

from __future__ import annotations

import email
import email.policy
import io
import re
import zipfile
from email.message import EmailMessage, Message
from xml.etree.ElementTree import Element, ParseError

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

# Largest attachment we process at all, in bytes.
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
# Largest image handed to the model as an image.
MAX_IMAGE_BYTES = 5 * 1024 * 1024
# Total uncompressed size we are willing to read from a ZIP container (DOCX, XLSX, ...).
MAX_UNZIPPED_BYTES = 50 * 1024 * 1024
# PDF pages we extract text from.
MAX_PDF_PAGES = 100

IMAGE_TYPES = {"image/png": "png", "image/jpeg": "jpeg", "image/gif": "gif", "image/webp": "webp"}

TEXT_TYPES = {"text/plain", "text/csv", "text/calendar", "text/x-vcard", "text/vcard", "text/markdown",
              "application/json", "application/xml", "text/xml", "application/ics"}

# Extension fallbacks for attachments sent as application/octet-stream.
EXTENSION_TYPES = {
    ".pdf": "application/pdf", ".txt": "text/plain", ".csv": "text/csv", ".ics": "text/calendar",
    ".htm": "text/html", ".html": "text/html", ".json": "application/json", ".xml": "application/xml",
    ".md": "text/markdown", ".eml": "message/rfc822",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
}


class AttachmentError(Exception):
    """The attachment cannot be read (too big, unsupported, broken)."""


# --- locating attachments -------------------------------------------------------

def find_attachments(msg: Message) -> list[Message]:
    """All attachment parts of a message, in a stable order.

    The index of a part in this list is what the tools call ``index``.
    Unlike ``EmailMessage.iter_attachments()`` this also finds attachments in
    nested multiparts (common with Outlook and Apple Mail). An attached email
    counts as one attachment; its own attachments are not listed separately.
    The text and HTML parts that make up the body are skipped.
    """
    body_parts: set[int] = set()
    if isinstance(msg, EmailMessage):
        for kind in (("plain",), ("html",)):
            part = msg.get_body(preferencelist=kind)
            if part is not None:
                body_parts.add(id(part))

    found: list[Message] = []

    def walk(part: Message) -> None:
        ctype = part.get_content_type()
        disposition = part.get_content_disposition()
        if ctype == "message/rfc822":
            found.append(part)
            return
        if part.is_multipart():
            for sub in part.get_payload():
                walk(sub)
            return
        if id(part) in body_parts:
            return
        if disposition == "attachment" or part.get_filename() or (
                disposition == "inline" and not ctype.startswith("text/")):
            found.append(part)

    walk(msg)
    return found


def attachment_bytes(part: Message) -> bytes:
    """Decoded content of an attachment part (an attached email as its raw source)."""
    if part.get_content_type() == "message/rfc822":
        inner = part.get_payload()
        inner = inner[0] if isinstance(inner, list) and inner else inner
        if isinstance(inner, Message):
            return inner.as_bytes(policy=email.policy.SMTP)
        return b""
    return part.get_payload(decode=True) or b""


def attachment_name(part: Message, index: int) -> str:
    """File name of an attachment, or a made-up one if it has none."""
    name = part.get_filename()
    if name:
        return str(name)
    if part.get_content_type() == "message/rfc822":
        inner = part.get_payload()
        inner = inner[0] if isinstance(inner, list) and inner else inner
        subject = str(inner.get("Subject") or "").strip() if isinstance(inner, Message) else ""
        return (subject[:60] or f"message-{index}") + ".eml"
    return f"attachment-{index}"


def effective_type(part: Message, name: str) -> str:
    """Content type, guessed from the file name when the sender said octet-stream."""
    ctype = part.get_content_type()
    if ctype in ("application/octet-stream", "application/x-download", "application/download", "binary/octet-stream"):
        ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
        return EXTENSION_TYPES.get(ext, ctype)
    return ctype


def describe(msg: Message) -> list[dict]:
    """Index, name, type and size of every attachment (no content)."""
    out = []
    for i, part in enumerate(find_attachments(msg)):
        name = attachment_name(part, i)
        data = attachment_bytes(part)
        ctype = effective_type(part, name)
        out.append({"index": i, "filename": name, "type": ctype, "size": len(data),
                    "readable": readable(ctype)})
    return out


def readable(ctype: str) -> bool:
    """True if ``extract`` can do something useful with this type."""
    return (ctype in TEXT_TYPES or ctype == "text/html" or ctype in IMAGE_TYPES or ctype in EXTRACTORS
            or ctype == "message/rfc822")


# --- text extraction ------------------------------------------------------------

def _decode_text(data: bytes, charset: str | None) -> str:
    for cs in filter(None, (charset, "utf-8", "cp1252")):
        try:
            return data.decode(cs)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("latin-1")


def _pdf_text(data: bytes) -> str:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError as ex:  # pragma: no cover - dependency is declared
        raise AttachmentError("PDF support is not installed (pypdf)") from ex
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                reader.decrypt("")  # many "protected" PDFs only restrict printing/copying
            except Exception as ex:  # noqa: BLE001 - pypdf raises various types here
                raise AttachmentError("PDF is password protected") from ex
        pages = []
        for number, page in enumerate(reader.pages[:MAX_PDF_PAGES], start=1):
            text = (page.extract_text() or "").strip()
            if text:
                pages.append(f"--- page {number} ---\n{text}")
        if len(reader.pages) > MAX_PDF_PAGES:
            pages.append(f"--- only the first {MAX_PDF_PAGES} of {len(reader.pages)} pages were read ---")
    except AttachmentError:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError, IndexError, AttributeError) as ex:
        raise AttachmentError(f"PDF could not be read: {type(ex).__name__}") from ex
    if not pages:
        return "(This PDF has no text layer - probably a scan. Ask the owner to open it.)"
    return "\n\n".join(pages)


def _open_zip(data: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as ex:
        raise AttachmentError("File is damaged (not a valid ZIP container)") from ex
    if sum(info.file_size for info in zf.infolist()) > MAX_UNZIPPED_BYTES:
        raise AttachmentError("File expands to more than 50 MB - not read")
    return zf


def _xml(zf: zipfile.ZipFile, name: str) -> Element | None:
    try:
        raw = zf.read(name)
    except KeyError:
        return None
    # Office files never need DTDs or entities; defusedxml refuses them, which
    # rules out entity-expansion and external-entity tricks.
    try:
        return SafeET.fromstring(raw, forbid_dtd=True)
    except DefusedXmlException as ex:
        raise AttachmentError("File contains an XML DTD or entities - not read") from ex
    except ParseError as ex:
        raise AttachmentError("File is damaged (XML error)") from ex


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _docx_text(data: bytes) -> str:
    root = _xml(_open_zip(data), "word/document.xml")
    if root is None:
        raise AttachmentError("Not a Word document")
    paragraphs = []
    for p in root.iter():
        if _local(p.tag) != "p":
            continue
        parts = []
        for node in p.iter():
            tag = _local(node.tag)
            if tag == "t" and node.text:
                parts.append(node.text)
            elif tag == "tab":
                parts.append("\t")
            elif tag in ("br", "cr"):
                parts.append("\n")
        paragraphs.append("".join(parts))
    return "\n".join(paragraphs).strip()


def _col_index(ref: str) -> int:
    """'C7' -> 2 (zero-based column of a cell reference)."""
    n = 0
    for ch in re.match(r"[A-Z]*", ref).group(0):
        n = n * 26 + ord(ch) - 64
    return max(n - 1, 0)


def _xlsx_text(data: bytes) -> str:
    zf = _open_zip(data)
    shared: list[str] = []
    sst = _xml(zf, "xl/sharedStrings.xml")
    if sst is not None:
        for si in sst:
            shared.append("".join(t.text or "" for t in si.iter() if _local(t.tag) == "t"))
    names: list[str] = []
    wb = _xml(zf, "xl/workbook.xml")
    if wb is not None:
        names = [s.get("name", "") for s in wb.iter() if _local(s.tag) == "sheet"]
    sheet_files = sorted((n for n in zf.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)),
                         key=lambda n: int(re.search(r"(\d+)", n.rsplit("/", 1)[1]).group(1)))
    out = []
    for i, name in enumerate(sheet_files):
        root = _xml(zf, name)
        title = names[i] if i < len(names) else f"Sheet {i + 1}"
        rows = []
        for row in (r for r in root.iter() if _local(r.tag) == "row"):
            cells: dict[int, str] = {}
            for c in (c for c in row if _local(c.tag) == "c"):
                kind, value = c.get("t"), None
                for child in c:
                    if _local(child.tag) == "v":
                        value = child.text
                    elif _local(child.tag) == "is":
                        value = "".join(t.text or "" for t in child.iter() if _local(t.tag) == "t")
                if value is None:
                    continue
                if kind == "s":
                    try:
                        value = shared[int(value)]
                    except (ValueError, IndexError):
                        value = ""
                cells[_col_index(c.get("r", "A"))] = value
            if cells:
                rows.append("\t".join(cells.get(i, "") for i in range(max(cells) + 1)))
        out.append(f"--- sheet: {title} ---\n" + "\n".join(rows))
    return "\n\n".join(out).strip()


def _odf_text(data: bytes) -> str:
    root = _xml(_open_zip(data), "content.xml")
    if root is None:
        raise AttachmentError("Not an OpenDocument file")
    lines = []
    for node in root.iter():
        tag = _local(node.tag)
        if tag in ("p", "h"):
            lines.append("".join(node.itertext()))
        elif tag == "table-row":
            cells = [" ".join(c.itertext()) for c in node if _local(c.tag) == "table-cell"]
            if any(cells):
                lines.append("\t".join(cells))
    return "\n".join(lines).strip()


EXTRACTORS = {
    "application/pdf": _pdf_text,
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": _docx_text,
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": _xlsx_text,
    "application/vnd.oasis.opendocument.text": _odf_text,
    "application/vnd.oasis.opendocument.spreadsheet": _odf_text,
}


def extract(part: Message, name: str, html_to_text) -> tuple[str, object]:
    """Read one attachment.

    Returns ``("text", str)`` or ``("image", (bytes, format))``.
    ``html_to_text`` is passed in to avoid an import cycle with ``mail``.

    Raises:
        AttachmentError: too big, unsupported or unreadable.
    """
    data = attachment_bytes(part)
    if len(data) > MAX_ATTACHMENT_BYTES:
        raise AttachmentError(f"Attachment is {len(data) // 1048576} MB, more than the "
                              f"{MAX_ATTACHMENT_BYTES // 1048576} MB this server reads")
    ctype = effective_type(part, name)

    if ctype in IMAGE_TYPES:
        if len(data) > MAX_IMAGE_BYTES:
            raise AttachmentError("Image is larger than 5 MB - not returned")
        return "image", (data, IMAGE_TYPES[ctype])
    if ctype == "message/rfc822":
        inner = email.message_from_bytes(data, policy=email.policy.default)
        body = inner.get_body(preferencelist=("plain", "html"))
        text = ""
        if body is not None:
            try:
                text = body.get_content()
            except (LookupError, ValueError):
                text = _decode_text(body.get_payload(decode=True) or b"", None)
            if body.get_content_type() == "text/html":
                text = html_to_text(text)
        head = "\n".join(f"{h}: {inner.get(h)}" for h in ("From", "To", "Cc", "Date", "Subject") if inner.get(h))
        files = [a["filename"] for a in describe(inner)]
        tail = ("\n\n[attachments: " + ", ".join(files) + "]") if files else ""
        return "text", f"{head}\n\n{text}{tail}"
    if ctype == "text/html":
        return "text", html_to_text(_decode_text(data, part.get_content_charset()))
    if ctype in TEXT_TYPES or ctype.startswith("text/"):
        return "text", _decode_text(data, part.get_content_charset())
    extractor = EXTRACTORS.get(ctype)
    if extractor is None:
        raise AttachmentError(f"Cannot read attachments of type {ctype}")
    return "text", extractor(data)
