"""Offline dependency floor check (`wtk/depcheck.py`).

`pip-audit` (run in CI) remains the authoritative, network-backed scanner. This module adds a fast,
offline sanity check that the *installed* runtime packages are at or above the first releases that
contain fixes for the advisories reviewed in `docs/SECURITY-AUDIT-2026-12.md`, and that nobody has
re-introduced an upper version cap that would keep a patched release out.

The floors below are intentionally conservative minimums, not "latest" versions.
"""

from __future__ import annotations

import re
from importlib import metadata
from typing import Any

# package (normalised) -> (minimum safe version, why)
MIN_SAFE_VERSIONS: dict[str, tuple[str, str]] = {
    "fastapi": ("0.137.2", "Allows Starlette >= 1.3 (fixes CVE-2026-48710, CVE-2026-54282, CVE-2026-48818)."),
    "starlette": (
        "1.3.1",
        "Host/path validation in request.url (CVE-2026-48710, CVE-2026-54282), StaticFiles SSRF on Windows "
        "(CVE-2026-48818), form limits (CVE-2026-54283), method routing (CVE-2026-48817).",
    ),
    "uvicorn": ("0.49.0", "Current maintained release line; pulls a patched h11."),
    "h11": ("0.16.0", "Malformed chunked-encoding body acceptance / request smuggling (CVE-2025-43859)."),
    "reportlab": (
        "5.1.3",
        "Pickle deserialisation via reportlab.lib.fontfinder, rl_safe_eval memory exhaustion, weak default "
        "PDF encryption strength (5.1.3 security release, 2026-12-01).",
    ),
    "cryptography": (
        "50.0.0",
        "Bundled-OpenSSL advisory GHSA-537c-gmf6-5ccf (< 48.0.1), CVE-2026-69249 (< 49), CVE-2026-69247 (< 50).",
    ),
    "pillow": (
        "13.0.0",
        "41 advisories fixed in 13.0.0 incl. JPEG decoder buffer overflow, EPS/Ghostscript argument injection "
        "(CVE-2026-112900), decompression-bomb bypasses. Requires Python >= 3.11.",
    ),
}

_VERSION_RE = re.compile(r"^\s*v?(\d+(?:\.\d+)*)(.*)$")
_PRERELEASE_RE = re.compile(r"^[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview|dev)\d*", re.IGNORECASE)


def parse_version(raw: str) -> tuple[tuple[int, ...], int]:
    """Parse a PEP 440-ish version into ``(release_tuple, is_final)`` for ordering.

    ``is_final`` is 0 for pre/dev releases so that ``13.0.0rc1 < 13.0.0``. Only what this check
    needs is implemented; unknown suffixes (``.post1``, ``+local``) are treated as final.
    """
    match = _VERSION_RE.match(raw or "")
    if not match:
        raise ValueError(f"Unparseable version: {raw!r}")
    release = tuple(int(part) for part in match.group(1).split("."))
    suffix = match.group(2)
    is_final = 0 if _PRERELEASE_RE.match(suffix) else 1
    return release, is_final


def version_at_least(installed: str, minimum: str) -> bool:
    """True when ``installed >= minimum`` (release segments padded with zeros)."""
    a_rel, a_final = parse_version(installed)
    b_rel, b_final = parse_version(minimum)
    width = max(len(a_rel), len(b_rel))
    a_pad = a_rel + (0,) * (width - len(a_rel))
    b_pad = b_rel + (0,) * (width - len(b_rel))
    return (a_pad, a_final) >= (b_pad, b_final)


def check_installed(
    floors: dict[str, tuple[str, str]] | None = None,
    version_lookup: Any = None,
) -> dict[str, Any]:
    """Compare installed distributions against ``floors``.

    ``version_lookup`` exists for tests; it takes a distribution name and returns a version string or
    raises ``metadata.PackageNotFoundError``.
    """
    table = floors if floors is not None else MIN_SAFE_VERSIONS
    lookup = version_lookup or metadata.version
    results: list[dict[str, Any]] = []
    for name, (minimum, why) in sorted(table.items()):
        try:
            installed = lookup(name)
        except metadata.PackageNotFoundError:
            results.append({"package": name, "status": "not_installed", "minimum_safe": minimum, "reason": why})
            continue
        try:
            ok = version_at_least(installed, minimum)
        except ValueError:
            results.append(
                {"package": name, "status": "unknown", "installed": installed, "minimum_safe": minimum, "reason": why}
            )
            continue
        results.append(
            {
                "package": name,
                "status": "ok" if ok else "below_minimum_safe_version",
                "installed": installed,
                "minimum_safe": minimum,
                "reason": why,
            }
        )
    vulnerable = [r for r in results if r["status"] == "below_minimum_safe_version"]
    return {
        "status": "vulnerable" if vulnerable else "ok",
        "vulnerable_count": len(vulnerable),
        "not_installed": [r["package"] for r in results if r["status"] == "not_installed"],
        "packages": results,
        "note": "Offline floor check only. CI runs pip-audit for the full advisory database.",
    }


def check_requirement_caps(requirement_lines: list[str]) -> list[dict[str, str]]:
    """Flag requirements whose upper cap sits *below* the minimum safe version (the v2.0 root cause).

    Example: ``cryptography>=42,<45`` can never resolve to a version >= 50.0.0.
    """
    findings: list[dict[str, str]] = []
    for raw in requirement_lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name_match = re.match(r"^([A-Za-z0-9_.-]+)", line)
        if not name_match:
            continue
        name = name_match.group(1).lower().replace("_", "-")
        floor = MIN_SAFE_VERSIONS.get(name)
        if floor is None:
            continue
        cap_match = re.search(r"<\s*=?\s*([0-9][0-9A-Za-z.]*)", line)
        if cap_match:
            try:
                cap_is_above_floor = version_at_least(cap_match.group(1), floor[0]) and cap_match.group(1) != floor[0]
            except ValueError:
                continue
            if not cap_is_above_floor:
                findings.append(
                    {
                        "package": name,
                        "severity": "high",
                        "detail": f"'{line}' caps below the minimum safe version {floor[0]}; patched releases cannot be installed.",
                    }
                )
    return findings
