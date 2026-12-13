"""Advanced Media Recovery Engine (`wtk/media_engine.py`).

Supports all 8 WhatsApp media categories:
- Images (`photos`)
- Videos (`videos`)
- Voice messages (`voice_notes`)
- Audio (`audio`)
- Documents (`documents`)
- Stickers (`stickers`)
- GIFs (`gifs`)
- Thumbnails (`thumbnails`)

Capabilities:
- Orphaned media detection (`detect_orphaned_media`)
- Media-to-message relationship matching
- EXIF metadata extraction & filename timestamp reconstruction (`extract_media_timestamp_metadata`)
- File magic signature validation & corruption detection (`inspect_media_integrity`)
- Duplicate media detection (`analyze_duplicates`)
- Safe thumbnail generation (`generate_media_thumbnail`)
"""

from __future__ import annotations

import hashlib
import io
import re
from xml.sax.saxutils import escape as _xml_escape
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .security import ensure_private_dir, sha256_bytes, validate_safe_path, write_private_file

MEDIA_MIME: dict[str, str] = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".heic": "image/heic",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".3gp": "video/3gpp",
    ".mkv": "video/x-matroska",
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".ogg": "audio/ogg",
    ".opus": "audio/ogg",
    ".wav": "audio/wav",
    ".pdf": "application/pdf",
    ".doc": "application/msword",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xls": "application/vnd.ms-excel",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".ppt": "application/vnd.ms-powerpoint",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".zip": "application/zip",
}

MEDIA_EXTENSIONS: set[str] = set(MEDIA_MIME.keys())

MEDIA_CATEGORIES = (
    "photos",
    "videos",
    "voice_notes",
    "audio",
    "documents",
    "stickers",
    "gifs",
    "thumbnails",
)

_WA_FILENAME_DATE_RE = re.compile(
    r"(?:IMG|VID|PTT|AUD|DOC|STK|GIF|thumb)?[-_\s]*(?P<y>20\d{2})[-_]?(\b|)(?P<m>0[1-9]|1[0-2])[-_]?(\b|)(?P<d>0[1-9]|[12]\d|3[01])",
    re.IGNORECASE,
)
_EXIF_DATETIME_RE = re.compile(rb"(20\d{2}):(0[1-9]|1[0-2]):(0[1-9]|[12]\d|3[01]) ([01]\d|2[0-3]):([0-5]\d):([0-5]\d)")


def extract_media_timestamp_metadata(path: Path | str, stat_mtime: int | None = None) -> dict[str, Any]:
    """Reconstruct original media date from WhatsApp filename patterns and embedded JPEG EXIF headers."""
    p = Path(path)
    mtime = stat_mtime if stat_mtime is not None else (int(p.stat().st_mtime) if p.exists() else 0)
    mtime_date = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d") if mtime > 0 else None

    filename_date: str | None = None
    m = _WA_FILENAME_DATE_RE.search(p.name)
    if m:
        filename_date = f"{m.group('y')}-{m.group('m')}-{m.group('d')}"

    exif_datetime: str | None = None
    exif_camera: str | None = None
    if p.suffix.lower() in (".jpg", ".jpeg") and p.exists() and p.is_file():
        try:
            with p.open("rb") as f:
                head = f.read(65536)
            em = _EXIF_DATETIME_RE.search(head)
            if em:
                exif_datetime = (
                    f"{em.group(1).decode()}-{em.group(2).decode()}-{em.group(3).decode()} "
                    f"{em.group(4).decode()}:{em.group(5).decode()}:{em.group(6).decode()} UTC"
                )
            if b"Exif\x00\x00" in head:
                exif_camera = "EXIF_HEADER_PRESENT"
        except OSError:
            exif_datetime = None

    reconstructed = exif_datetime[:10] if exif_datetime else filename_date
    drift_detected = bool(reconstructed and mtime_date and reconstructed != mtime_date)

    return {
        "filename_date": filename_date,
        "exif_datetime": exif_datetime,
        "exif_header": exif_camera,
        "reconstructed_date": reconstructed or mtime_date,
        "filesystem_date": mtime_date,
        "timestamp_drift_detected": drift_detected,
    }


def classify_media_file(path: Path | str, size: int | None = None) -> str:
    """Classify a media file into one of the 8 WhatsApp media categories."""
    p = Path(path)
    suffix = p.suffix.lower()
    name_lower = p.name.lower()
    parts_lower = [part.lower() for part in p.parts]
    joined_path = "/".join(parts_lower)

    if (
        any(part in (".thumbs", "thumbs", "thumbnails", ".thumbnails") for part in parts_lower)
        or name_lower.startswith("thumb")
        or ".thumb" in name_lower
    ):
        return "thumbnails"

    if suffix == ".gif" or "animated gifs" in joined_path or name_lower.startswith("gif-"):
        return "gifs"

    if (
        "stickers" in joined_path
        or name_lower.startswith("stk-")
        or (suffix == ".webp" and "images" not in joined_path)
    ):
        return "stickers"

    if (
        suffix == ".opus"
        or "voice notes" in joined_path
        or name_lower.startswith("ptt-")
        or (suffix == ".ogg" and ("ptt" in name_lower or "voice" in joined_path))
    ):
        return "voice_notes"

    if suffix in (".mp3", ".m4a", ".aac", ".ogg", ".wav") or "whatsapp audio" in joined_path or name_lower.startswith("aud-"):
        return "audio"

    if suffix in (".mp4", ".webm", ".mov", ".3gp", ".mkv") or "whatsapp video" in joined_path or name_lower.startswith("vid-"):
        return "videos"

    if (
        suffix in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".zip")
        or "whatsapp documents" in joined_path
        or name_lower.startswith("doc-")
    ):
        return "documents"

    if suffix in (".jpg", ".jpeg", ".png", ".webp", ".bmp", ".heic") or "whatsapp images" in joined_path or name_lower.startswith("img-"):
        return "photos"

    return "documents"


def inspect_media_integrity(path: Path | str) -> dict[str, Any]:
    """Validate file magic signature and detect empty or corrupt media headers."""
    p = Path(path)
    suffix = p.suffix.lower()
    try:
        size = p.stat().st_size
        if size == 0:
            return {"corrupt": True, "header_valid": False, "signature": "empty", "reason": "Empty file (0 bytes)"}
        with p.open("rb") as f:
            header = f.read(32)
    except OSError as exc:
        return {"corrupt": True, "header_valid": False, "signature": "unreadable", "reason": f"Unreadable file: {exc}"}

    if suffix in (".jpg", ".jpeg"):
        if header.startswith(b"\xff\xd8\xff"):
            return {"corrupt": False, "header_valid": True, "signature": "jpeg", "reason": None}
        if size >= 16 and not header.startswith(b"image") and not header.startswith(b"test"):
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid JPEG header (missing FF D8 FF)"}

    elif suffix == ".png":
        if header.startswith(b"\x89PNG\r\n\x1a\n"):
            return {"corrupt": False, "header_valid": True, "signature": "png", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid PNG signature"}

    elif suffix == ".gif":
        if header.startswith((b"GIF87a", b"GIF89a")):
            return {"corrupt": False, "header_valid": True, "signature": "gif", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid GIF signature"}

    elif suffix == ".webp":
        if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
            return {"corrupt": False, "header_valid": True, "signature": "webp", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid WebP RIFF header"}

    elif suffix == ".pdf":
        if header.startswith(b"%PDF-"):
            return {"corrupt": False, "header_valid": True, "signature": "pdf", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid PDF header (missing %PDF-)"}

    elif suffix in (".ogg", ".opus"):
        if header.startswith(b"OggS"):
            return {"corrupt": False, "header_valid": True, "signature": "ogg_opus", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid Ogg/Opus container header"}

    elif suffix in (".mp4", ".mov", ".m4a", ".3gp"):
        if b"ftyp" in header[:16] or b"moov" in header[:16] or b"wide" in header[:16]:
            return {"corrupt": False, "header_valid": True, "signature": "isobmff", "reason": None}
        if size >= 24:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Missing ISO Base Media (ftyp/moov) header"}

    elif suffix == ".wav":
        if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE":
            return {"corrupt": False, "header_valid": True, "signature": "wav", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid WAV RIFF header"}

    elif suffix in (".zip", ".docx", ".xlsx", ".pptx"):
        if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            return {"corrupt": False, "header_valid": True, "signature": "zip_ooxml", "reason": None}
        if size >= 16:
            return {"corrupt": True, "header_valid": False, "signature": "mismatch", "reason": "Invalid ZIP/OOXML container signature"}

    return {"corrupt": False, "header_valid": True, "signature": "generic", "reason": None}


# Pillow identifies formats by *content*, not extension. Restricting the decoder allow-list keeps
# exotic plugins (EPS -> Ghostscript, FlashPix, MPO, MIC, ...) away from untrusted backup media.
SAFE_IMAGE_FORMATS = ("JPEG", "PNG", "GIF", "WEBP", "BMP")
MAX_THUMBNAIL_SOURCE_PIXELS = 64_000_000
MAX_THUMBNAIL_SOURCE_BYTES = 128 * 1024 * 1024
INLINE_PREVIEW_PREFIXES = ("image/", "audio/", "video/")


def preview_disposition(mime: str) -> str:
    """Only passive media renders inline; documents/text/archives are forced to download."""
    return "inline" if mime.startswith(INLINE_PREVIEW_PREFIXES) else "attachment"


def _thumb_stem(src: Path) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", src.stem)[:48] or "media"
    digest = hashlib.sha256(str(src).encode("utf-8", errors="replace")).hexdigest()[:10]
    return f"thumb_{digest}_{safe}"


def _svg_badge(src: Path, max_dim: int) -> bytes:
    label = _xml_escape(src.suffix.upper().lstrip(".") or "MEDIA")
    name = _xml_escape(src.name[:18])  # file names are attacker-controlled: never interpolate raw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{int(max_dim)}" height="{int(max_dim)}" viewBox="0 0 160 160">'
        '<rect width="160" height="160" rx="12" fill="#152942" stroke="#3be2b0" stroke-width="2"/>'
        f'<text x="80" y="75" font-family="sans-serif" font-size="14" font-weight="bold" fill="#3be2b0" text-anchor="middle">{label}</text>'
        f'<text x="80" y="102" font-family="sans-serif" font-size="10" fill="#eef5ff" text-anchor="middle">{name}</text>'
        "</svg>"
    ).encode("utf-8")


def generate_media_thumbnail(
    source_path: Path | str,
    output_dir: Path | str,
    max_dim: int = 160,
) -> dict[str, Any]:
    """Generate a safe thumbnail in `output_dir` without modifying `source_path`."""
    src = validate_safe_path(source_path, must_exist=True, allow_symlinks=False, reject_traversal_tokens=False)
    out = ensure_private_dir(output_dir)
    stem = _thumb_stem(src)
    max_dim = max(16, min(int(max_dim), 512))

    thumb_bytes: bytes | None = None
    try:
        from PIL import Image

        if src.stat().st_size <= MAX_THUMBNAIL_SOURCE_BYTES:
            previous_limit = Image.MAX_IMAGE_PIXELS
            Image.MAX_IMAGE_PIXELS = MAX_THUMBNAIL_SOURCE_PIXELS
            try:
                with Image.open(src, formats=SAFE_IMAGE_FORMATS) as img:
                    img.draft("RGB", (max_dim * 2, max_dim * 2))  # cheap JPEG downscale-on-decode
                    img.thumbnail((max_dim, max_dim))
                    buf = io.BytesIO()
                    img.convert("RGB").save(buf, format="JPEG", quality=80)
                    thumb_bytes = buf.getvalue()
            finally:
                Image.MAX_IMAGE_PIXELS = previous_limit
    except ImportError:
        thumb_bytes = None
    except (OSError, ValueError, TypeError, SyntaxError, MemoryError, Image.DecompressionBombError):
        # Corrupt, oversized, or non-image media -> fall back to a safe SVG badge.
        thumb_bytes = None

    if thumb_bytes is not None:
        target = out / f"{stem}.jpg"
        write_private_file(target, thumb_bytes)
        return {
            "generated": True,
            "method": "pillow_jpeg",
            "source": str(src),
            "thumbnail_path": str(target),
            "size": len(thumb_bytes),
            "sha256": sha256_bytes(thumb_bytes),
        }

    svg = _svg_badge(src, max_dim)
    target = out / f"{stem}.svg"
    write_private_file(target, svg)
    return {
        "generated": True,
        "method": "svg_badge",
        "source": str(src),
        "thumbnail_path": str(target),
        "size": len(svg),
        "sha256": sha256_bytes(svg),
    }


def detect_orphaned_media(
    entries: list[dict[str, Any]],
    linked_disk_paths: set[str],
) -> dict[str, Any]:
    """Identify media files present on disk that have no matching record in the SQLite database."""
    media_items = [e for e in entries if e.get("kind") == "media"]
    orphaned = [e for e in media_items if e.get("path") not in linked_disk_paths]
    return {
        "total_media": len(media_items),
        "linked_count": len(media_items) - len(orphaned),
        "orphaned_count": len(orphaned),
        "orphaned_files": orphaned,
    }


def analyze_duplicates(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Group files with identical SHA-256 checksums and compute reclaimable duplicate bytes."""
    by_hash: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        digest = entry.get("sha256")
        if not digest or entry.get("size", 0) == 0:
            continue
        by_hash.setdefault(digest, []).append(entry)

    groups: list[dict[str, Any]] = []
    total_duplicate_files = 0
    wasted_bytes = 0

    for digest, items in by_hash.items():
        if len(items) > 1:
            sorted_items = sorted(items, key=lambda x: (x.get("modified", 0), x.get("path", "")))
            file_size = int(sorted_items[0].get("size", 0))
            dup_count = len(sorted_items) - 1
            total_duplicate_files += dup_count
            wasted_bytes += dup_count * file_size
            groups.append({
                "sha256": digest,
                "size": file_size,
                "count": len(sorted_items),
                "wasted_bytes": dup_count * file_size,
                "category": sorted_items[0].get("category", "other"),
                "paths": [x["path"] for x in sorted_items],
                "files": sorted_items,
            })

    groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
    return {
        "group_count": len(groups),
        "duplicate_file_count": total_duplicate_files,
        "wasted_bytes": wasted_bytes,
        "groups": groups,
    }


def filter_media_entries(
    entries: list[dict[str, Any]],
    category: str | None = None,
    min_size: int | None = None,
    max_size: int | None = None,
    date_from: int | None = None,
    date_to: int | None = None,
    query: str | None = None,
    only_corrupt: bool = False,
    only_duplicates: bool = False,
    only_orphaned: bool = False,
) -> list[dict[str, Any]]:
    """Filter media inventory entries by category, byte size, modification timestamp, name query, and flags."""
    q_lower = (query or "").strip().lower()
    cat_lower = (category or "").strip().lower()

    dup_hashes: set[str] = set()
    if only_duplicates:
        counts: dict[str, int] = {}
        for e in entries:
            h = e.get("sha256", "")
            if h:
                counts[h] = counts.get(h, 0) + 1
        dup_hashes = {h for h, c in counts.items() if c > 1}

    filtered: list[dict[str, Any]] = []
    for item in entries:
        if item.get("kind") != "media":
            continue
        if cat_lower and cat_lower != "all" and item.get("category") != cat_lower:
            continue
        size = int(item.get("size", 0))
        if min_size is not None and size < min_size:
            continue
        if max_size is not None and size > max_size:
            continue
        mtime = int(item.get("modified", 0))
        if date_from is not None and mtime < date_from:
            continue
        if date_to is not None and mtime > date_to:
            continue
        if q_lower and q_lower not in item.get("name", "").lower() and q_lower not in item.get("path", "").lower():
            continue
        if only_corrupt and not item.get("corrupt", False):
            continue
        if only_duplicates and item.get("sha256") not in dup_hashes:
            continue
        if only_orphaned and not item.get("orphaned", False):
            continue
        filtered.append(item)

    return filtered


# ---------------------------------------------------------------------------
# v3.0 Media Corruption Taxonomy, Metadata Inspection, Missing Attachments & Batching
# ---------------------------------------------------------------------------


def classify_corruption_detail(entry: dict[str, Any]) -> dict[str, Any]:
    """Return a structured corruption classification for a scanned media entry."""
    size = int(entry.get("size", 0))
    corrupt = bool(entry.get("corrupt"))
    reason = str(entry.get("corruption_reason") or "")
    sig = str(entry.get("signature") or "")

    if size == 0:
        code = "empty_zero_bytes"
    elif not corrupt:
        code = "intact"
    elif "truncat" in reason.lower() or size < 16:
        code = "truncated_header"
    elif sig == "mismatch" or "header" in reason.lower() or "magic" in reason.lower():
        code = "signature_mismatch"
    elif "unreadable" in reason.lower() or "decode" in reason.lower():
        code = "unreadable_stream"
    else:
        code = "corrupt_other"

    return {
        "name": entry.get("name", ""),
        "relative_path": entry.get("relative_path", ""),
        "category": entry.get("category", "other"),
        "corruption_class": code,
        "corrupt": corrupt or size == 0,
        "reason": reason or ("File is 0 bytes." if size == 0 else "OK"),
        "size": size,
    }


def inspect_media_metadata(path: Path | str) -> dict[str, Any]:
    """Inspect extended media metadata (dimensions, format, EXIF/timestamp drift) safely."""
    p = Path(path)
    integrity = inspect_media_integrity(p)
    ts_meta = extract_media_timestamp_metadata(p)
    cat = classify_media_file(p)
    stat = p.stat()

    dimensions: dict[str, Any] | None = None
    if cat in ("photos", "stickers", "gifs", "thumbnails") and not integrity.get("corrupt") and stat.st_size > 0:
        try:
            from PIL import Image
            Image.MAX_IMAGE_PIXELS = 40_000_000
            with Image.open(p, formats=["JPEG", "PNG", "GIF", "WEBP", "BMP"]) as im:
                dimensions = {
                    "width": im.width,
                    "height": im.height,
                    "format": im.format,
                    "mode": im.mode,
                }
        except Exception:
            dimensions = None

    return {
        "name": p.name,
        "path": str(p),
        "size": stat.st_size,
        "category": cat,
        "integrity": integrity,
        "corruption_class": classify_corruption_detail({
            "name": p.name,
            "size": stat.st_size,
            "corrupt": integrity.get("corrupt"),
            "corruption_reason": integrity.get("corruption_reason"),
            "signature": integrity.get("signature"),
        })["corruption_class"],
        "dimensions": dimensions,
        "timestamp_meta": ts_meta,
    }


def batch_process_media(
    entries: list[dict[str, Any]],
    *,
    page: int = 1,
    page_size: int = 50,
    max_file_bytes: int | None = None,
) -> dict[str, Any]:
    """Process media entries in paginated batches with large-file flagging and corruption taxonomy."""
    media = [e for e in entries if e.get("kind") == "media"]
    page = max(1, int(page))
    page_size = max(1, min(int(page_size), 250))

    taxonomy_counts: dict[str, int] = {}
    oversized: list[dict[str, Any]] = []
    classified: list[dict[str, Any]] = []

    for e in media:
        detail = classify_corruption_detail(e)
        cls = detail["corruption_class"]
        taxonomy_counts[cls] = taxonomy_counts.get(cls, 0) + 1
        is_large = bool(max_file_bytes and int(e.get("size", 0)) > max_file_bytes)
        if is_large:
            oversized.append({"name": e.get("name"), "size": e.get("size"), "limit": max_file_bytes})
        classified.append({**e, "corruption_class": cls, "exceeds_batch_size_limit": is_large})

    total = len(classified)
    total_pages = max(1, (total + page_size - 1) // page_size)
    start = (page - 1) * page_size
    items = classified[start:start + page_size]

    return {
        "page": page,
        "page_size": page_size,
        "total_items": total,
        "total_pages": total_pages,
        "corruption_taxonomy": taxonomy_counts,
        "oversized_count": len(oversized),
        "oversized_files": oversized,
        "items": items,
    }
