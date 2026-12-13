"""Enterprise Security, Local Authentication, CSRF Protection, Encrypted Temp Storage & Audit Logging (`wtk/security.py`).

Implements:
- SHA-256 and SHA-512 cryptographic file and memory hashing
- Strict path traversal and symlink chain validation
- Configurable file size limits for safe parsing and export
- Read-only SQLite connection enforcement (`mode=ro&immutable=1` + `PRAGMA query_only=ON`)
- Local session authentication with token expiration and CSRF protection
- Ephemeral encrypted temporary file storage with automatic secure zero-wipe cleanup
- Secret-free operational audit logging (redacting keys, tokens, passwords, and message text)
- Dependency vulnerability and pinning audit (see also `wtk/depcheck.py`)
- Host / Origin allow-listing (DNS-rebinding and cross-site request defence) and bind-address policy
- CSV formula-injection neutralisation, bounded decompression, and owner-only file creation
"""

from __future__ import annotations

import atexit
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_SAFE_PARSE_BYTES = 256 * 1024 * 1024  # 256 MB default ceiling for in-memory parsing
_REDACT_PATTERNS = re.compile(r"(key|token|password|secret|authorization|text|message|body)", re.IGNORECASE)


def sha256_file(path: Path | str, chunk_size: int = 1024 * 1024) -> str:
    """Calculate the SHA-256 hex digest of a file using fixed-size chunks."""
    file_path = Path(path)
    digest = hashlib.sha256()
    with file_path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha512_file(path: Path | str, chunk_size: int = 1024 * 1024) -> str:
    """Calculate the SHA-512 hex digest of a file using fixed-size chunks."""
    file_path = Path(path)
    digest = hashlib.sha512()
    with file_path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dual_checksum_file(path: Path | str, chunk_size: int = 1024 * 1024) -> dict[str, str]:
    """Compute both SHA-256 and SHA-512 digests in a single file pass."""
    file_path = Path(path)
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    with file_path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            h256.update(chunk)
            h512.update(chunk)
    return {"sha256": h256.hexdigest(), "sha512": h512.hexdigest()}


def sha256_bytes(data: bytes) -> str:
    """Calculate the SHA-256 hex digest of in-memory bytes."""
    return hashlib.sha256(data).hexdigest()


def sha512_bytes(data: bytes) -> str:
    """Calculate the SHA-512 hex digest of in-memory bytes."""
    return hashlib.sha512(data).hexdigest()


def is_within(path: Path | str, root: Path | str) -> bool:
    """Return True only if resolved `path` is strictly inside or equal to resolved `root`."""
    try:
        resolved_path = Path(path).resolve()
        resolved_root = Path(root).resolve()
        resolved_path.relative_to(resolved_root)
        return True
    except (ValueError, OSError, RuntimeError):
        return False


def has_symlink_in_chain(path: Path | str, stop_at: Path | str | None = None) -> bool:
    """Check whether `path` (and any ancestor up to `stop_at`, when provided) is a symbolic link."""
    try:
        current = Path(path)
        if current.is_symlink():
            return True
        if stop_at is None:
            return False
        stop_resolved = Path(stop_at).resolve()
        visited: set[Path] = set()
        while True:
            if current in visited:
                return True
            visited.add(current)
            if current.is_symlink():
                return True
            try:
                if current.resolve() == stop_resolved:
                    break
            except OSError:
                return True
            parent = current.parent
            if parent == current:
                break
            current = parent
        return False
    except OSError:
        return True


def validate_safe_path(
    raw_path: str | Path,
    allowed_root: Path | str | None = None,
    must_exist: bool = True,
    allow_symlinks: bool = False,
    reject_traversal_tokens: bool = True,
    max_file_size: int | None = None,
) -> Path:
    """Validate a filesystem path against traversal, null bytes, symlinks, and size limits."""
    if raw_path is None:
        raise ValueError("Path cannot be None")
    raw_str = str(raw_path).strip()
    if not raw_str:
        raise ValueError("Path cannot be empty")
    if "\x00" in raw_str or "\r" in raw_str or "\n" in raw_str:
        raise ValueError("Path contains invalid control characters")

    if reject_traversal_tokens:
        parts = Path(raw_str).parts
        if ".." in parts:
            raise ValueError("Path traversal ('..') is not permitted")

    expanded = Path(raw_str).expanduser()

    if not allow_symlinks:
        if expanded.is_symlink() or has_symlink_in_chain(expanded, stop_at=allowed_root):
            raise ValueError("Symbolic links are not permitted for security reasons")

    try:
        resolved = expanded.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Unable to resolve path safely: {exc}") from exc

    if allowed_root is not None:
        root_resolved = Path(allowed_root).expanduser().resolve()
        if not is_within(resolved, root_resolved):
            raise ValueError("Path escapes the authorized root directory")

    if must_exist and not resolved.exists():
        raise ValueError(f"Path does not exist: {resolved}")

    if max_file_size is not None and resolved.exists() and resolved.is_file():
        actual_size = resolved.stat().st_size
        if actual_size > max_file_size:
            raise ValueError(f"File size ({actual_size} B) exceeds maximum limit ({max_file_size} B)")

    return resolved


def open_sqlite_readonly(path: Path | str, timeout: float = 3.0) -> sqlite3.Connection:
    """Open a SQLite database strictly in read-only, immutable mode (`mode=ro&immutable=1`)."""
    safe_path = validate_safe_path(path, must_exist=True, allow_symlinks=False, reject_traversal_tokens=False)
    if not safe_path.is_file():
        raise ValueError("Database path must be a regular file")
    uri = safe_path.as_uri() + "?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    # The database is untrusted input: never evaluate application-defined SQL functions referenced
    # from its schema (views, triggers, CHECK/DEFAULT expressions).
    conn.execute("PRAGMA trusted_schema = OFF;")
    # SQLITE_DBCONFIG_DEFENSIVE (Python 3.12+) additionally blocks writes to shadow tables and
    # other pragmas that can deliberately corrupt the file.
    set_config = getattr(conn, "setconfig", None)
    defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
    if set_config is not None and defensive is not None:
        try:
            set_config(defensive, True)
        except (sqlite3.Error, ValueError):
            pass
    return conn


def sanitize_search_query(query: str | None, max_length: int = 200) -> str:
    """Sanitize user search input to prevent control characters or excessive length."""
    if not query or not isinstance(query, str):
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", query).strip()
    return cleaned[:max_length]


# --------------------------------------------------------------------------------------------------
# Network exposure policy: Host / Origin allow-listing and bind-address validation
# --------------------------------------------------------------------------------------------------
DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_HOSTNAME_RE = re.compile(r"^[a-z0-9_.-]+$")
_PORT_RE = re.compile(r"^\d{1,5}$")


def normalize_host(host_header: str | None) -> str | None:
    """Return the lower-cased hostname from a ``Host`` header, or ``None`` when it is malformed.

    Rejects userinfo, paths, whitespace, bare IPv6 and bad ports so that a forged header cannot be
    smuggled past the allow-list (the class of bug behind Starlette CVE-2026-48710 / CVE-2026-54282).
    """
    if not isinstance(host_header, str) or not host_header or len(host_header) > 255:
        return None
    value = host_header.strip().lower()
    if not value or any(ch in value for ch in " \t\r\n/\\@?#"):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        host, rest = value[1:end], value[end + 1 :]
        if rest and not (rest.startswith(":") and _PORT_RE.match(rest[1:])):
            return None
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return None
        return host
    if value.count(":") > 1:
        return None
    host, _, port = value.partition(":")
    if port and not _PORT_RE.match(port):
        return None
    host = host.rstrip(".")
    if not host or not _HOSTNAME_RE.match(host):
        return None
    return host


def parse_allowed_hosts(extra: str | None = None, bind_host: str | None = None) -> set[str]:
    """Build the Host allow-list: loopback names + ``WRE_ALLOWED_HOSTS``-style extras + a concrete bind host."""
    hosts: set[str] = set(DEFAULT_ALLOWED_HOSTS)
    for item in (extra or "").split(","):
        norm = normalize_host(item.strip())
        if norm:
            hosts.add(norm)
    if bind_host:
        norm = normalize_host(bind_host.strip())
        if norm and norm not in ("0.0.0.0", "::"):  # nosec B104 - not a bind
            hosts.add(norm)
    return hosts


def is_allowed_host(host_header: str | None, allowed_hosts: set[str] | frozenset[str]) -> bool:
    """True when the request ``Host`` header names an allow-listed hostname (defeats DNS rebinding)."""
    host = normalize_host(host_header)
    return host is not None and host in allowed_hosts


def is_same_origin(origin: str | None, host_header: str | None, extra_origins: set[str] | frozenset[str] = frozenset()) -> bool:
    """Strict CSRF check for browser requests.

    * No ``Origin`` header -> non-browser client (curl, tests): allowed.
    * ``Origin: null`` (sandboxed frame, ``file://``, ``data:``) -> rejected.
    * Otherwise the Origin's authority must equal the request's ``Host`` (same origin, including port)
      or be listed explicitly in ``extra_origins``.
    """
    if origin is None:
        return True
    if not isinstance(origin, str) or origin.strip().lower() == "null":
        return False
    try:
        parts = urlsplit(origin.strip())
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.netloc or parts.username or parts.password:
        return False
    netloc = parts.netloc.lower()
    if netloc in {o.lower() for o in extra_origins}:
        return True
    return isinstance(host_header, str) and netloc == host_header.strip().lower()


def validate_bind_host(host: str, allow_remote: bool = False) -> str:
    """Return ``host`` if it is loopback (or ``allow_remote`` is set); otherwise refuse to bind.

    The dashboard can scan, decrypt and export local files. Binding it to a routable interface
    without authentication hands that capability to the network, so it must be an explicit choice.
    """
    candidate = (host or "").strip()
    if not candidate:
        raise ValueError("Bind host cannot be empty")
    if candidate.lower() == "localhost":
        return candidate
    try:
        ip = ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None and ip.is_loopback:
        return candidate
    if allow_remote:
        return candidate
    raise ValueError(
        f"Refusing to bind to non-loopback address '{candidate}'. The dashboard exposes local forensic data; "
        "pass --allow-remote to accept network exposure (this forces token authentication)."
    )


def generate_access_token() -> str:
    """Random bootstrap token used to authenticate the operator when remote access is enabled."""
    return secrets.token_urlsafe(24)


# --------------------------------------------------------------------------------------------------
# Output / input hygiene helpers
# --------------------------------------------------------------------------------------------------
_NUMERIC_RE = re.compile(r"^[+-]?\d+(?:[.,]\d+)?$")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralise spreadsheet formula injection (CWE-1236) in an exported CSV cell.

    Chat text, sender names and file names come from untrusted backups. A value beginning with
    ``= + - @`` (or a tab/CR) is executed as a formula by Excel / LibreOffice / Sheets, so such text
    is prefixed with a single quote, per the OWASP recommendation. Pure numbers are left untouched.
    The original, unmodified record (and its SHA-256) stays available in the JSON export.
    """
    if value is None:
        return ""
    if isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    probe = text.lstrip(" \u00a0")
    if probe and probe[0] in ("=", "+", "-", "@", "\t", "\r", "\n") and not _NUMERIC_RE.match(text.strip()):
        return "'" + text
    return text


def bounded_zlib_decompress(data: bytes, max_output: int) -> bytes:
    """Decompress zlib data but refuse to expand beyond ``max_output`` bytes (decompression-bomb guard)."""
    if max_output <= 0:
        raise ValueError("max_output must be positive")
    inflater = zlib.decompressobj()
    out = inflater.decompress(data, max_output + 1)
    if len(out) > max_output:
        raise ValueError(f"Decompressed payload exceeds the safe size limit ({max_output} bytes)")
    out += inflater.flush()
    if len(out) > max_output:
        raise ValueError(f"Decompressed payload exceeds the safe size limit ({max_output} bytes)")
    if not inflater.eof:
        raise zlib.error("Incomplete or truncated zlib stream")
    return out


def write_private_file(path: Path | str, data: bytes | str, *, exclusive: bool = False) -> Path:
    """Write ``data`` to ``path`` with owner-only permissions, never following a symlink at the final component.

    Reports, decrypted databases and exports contain personal conversations and full file paths, so
    they must not inherit a permissive umask. ``exclusive=True`` refuses to touch an existing path.
    """
    target = Path(path)
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    flags |= os.O_EXCL if exclusive else os.O_TRUNC
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except BaseException:
        if exclusive:
            target.unlink(missing_ok=True)
        raise
    try:
        os.chmod(target, 0o600)
    except OSError:  # pragma: no cover - e.g. unsupported filesystem
        pass
    return target


def ensure_private_dir(path: Path | str) -> Path:
    """Create a directory (and parents) and tighten it to ``0700`` when this user owns it."""
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        if not hasattr(os, "getuid") or directory.stat().st_uid == os.getuid():
            os.chmod(directory, 0o700)
    except OSError:  # pragma: no cover
        pass
    return directory


MIN_SIGNING_KEY_BYTES = 16


def normalize_signing_key(signing_key: str | bytes | None) -> bytes | None:
    """Return HMAC key bytes, ``None`` when unsigned, or raise when the key is too short to be meaningful."""
    if not signing_key:
        return None
    key_bytes = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
    if len(key_bytes) < MIN_SIGNING_KEY_BYTES:
        raise ValueError(f"Signing key must be at least {MIN_SIGNING_KEY_BYTES} bytes long")
    return key_bytes


_FORBIDDEN_EXPORT_ROOTS = tuple(
    Path(p) for p in ("/etc", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/usr")
)
_FORBIDDEN_HOME_SUBDIRS = (".ssh", ".gnupg", ".aws", ".kube", ".config/autostart")


def validate_export_destination(destination: Path | str, source_root: Path | str) -> Path:
    """Validate an export target directory: not inside the source tree, not a symlink, not a sensitive location."""
    raw = Path(destination).expanduser()
    if "\x00" in str(raw):
        raise ValueError("Export destination contains invalid characters")
    if raw.is_symlink():
        raise ValueError("Export destination cannot be a symbolic link")
    dest = raw.resolve()
    root = Path(source_root).expanduser().resolve()
    if dest == root or is_within(dest, root):
        raise ValueError("Export destination must be outside the scanned source directory")
    for forbidden in _FORBIDDEN_EXPORT_ROOTS:
        if dest == forbidden or is_within(dest, forbidden):
            raise ValueError(f"Export destination inside protected system location '{forbidden}' is not permitted")
    home = Path.home()
    for sub in _FORBIDDEN_HOME_SUBDIRS:
        guarded = home / sub
        if dest == guarded or is_within(dest, guarded):
            raise ValueError(f"Export destination inside sensitive location '{guarded}' is not permitted")
    app_root = Path(__file__).resolve().parent.parent
    for part in ("wtk", "web"):
        guarded_app = app_root / part
        if dest == guarded_app or is_within(dest, guarded_app):
            raise ValueError("Export destination cannot be inside the application's own source tree")
    return dest


SESSION_TTL_MIN = 60
SESSION_TTL_MAX = 24 * 3600
MAX_ACTIVE_SESSIONS = 64
_LABEL_STRIP_RE = re.compile(r"[^\w .:@-]")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


class LocalSessionManager:
    """Local authentication sessions with expiry, CSRF tokens, and a policy that cannot be silently downgraded.

    Hardening over v2.0:
    - CSRF validation **fails closed**: when ``require_csrf`` is set a missing token is rejected
      (v2.0 skipped the check entirely if the header was absent).
    - Session and CSRF tokens are stored only as SHA-256 digests.
    - TTL is clamped to ``[min_ttl, max_ttl]`` and the number of live sessions is capped, so the
      session endpoint cannot be used to mint never-expiring tokens or exhaust memory.
    - An optional *bootstrap secret* gates session creation when enforcement is on, and ``locked``
      prevents the policy from being relaxed at runtime (used for ``--allow-remote``).
    """

    def __init__(
        self,
        ttl_seconds: int = 3600,
        enforce_by_default: bool = False,
        *,
        min_ttl: int = SESSION_TTL_MIN,
        max_ttl: int = SESSION_TTL_MAX,
        max_sessions: int = MAX_ACTIVE_SESSIONS,
    ) -> None:
        self.min_ttl = int(min_ttl)
        self.max_ttl = int(max_ttl)
        self.max_sessions = int(max_sessions)
        self.ttl_seconds = self._clamp_ttl(ttl_seconds)
        self.enforce_auth = bool(enforce_by_default)
        self.locked = False
        self._bootstrap_digest: str | None = None
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self.default_session = self.create_session(label="loopback-default")

    # -- configuration -------------------------------------------------------------------------
    def _clamp_ttl(self, ttl: Any) -> int:
        try:
            value = int(ttl)
        except (TypeError, ValueError):
            value = SESSION_TTL_MIN * 60
        return max(self.min_ttl, min(self.max_ttl, value))

    def configure_remote(self, bootstrap_secret: str) -> None:
        """Force authentication on, require ``bootstrap_secret`` to mint sessions, and lock the policy."""
        if not isinstance(bootstrap_secret, str) or len(bootstrap_secret) < 16:
            raise ValueError("Bootstrap access token must be at least 16 characters")
        with self._lock:
            self._bootstrap_digest = _digest(bootstrap_secret)
            self.enforce_auth = True
            self.locked = True

    def verify_bootstrap(self, secret: str | None) -> bool:
        if not secret or self._bootstrap_digest is None or not isinstance(secret, str):
            return False
        return hmac.compare_digest(self._bootstrap_digest, _digest(secret))

    # -- sessions ------------------------------------------------------------------------------
    def _prune_locked(self) -> None:
        now = time.time()
        for key in [k for k, rec in self._sessions.items() if now > rec["expires_at"]]:
            self._sessions.pop(key, None)

    def create_session(self, label: str = "local-operator", ttl_seconds: int | None = None) -> dict[str, Any]:
        """Issue a new local session token and CSRF token with a bounded expiration."""
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_hex(16)
        now = time.time()
        ttl = self._clamp_ttl(ttl_seconds if ttl_seconds is not None else self.ttl_seconds)
        clean_label = _LABEL_STRIP_RE.sub("", str(label))[:40] or "local-operator"
        record = {
            "token": token,
            "csrf_token": csrf_token,
            "label": clean_label,
            "created_at": int(now),
            "expires_at": int(now + ttl),
        }
        with self._lock:
            self._prune_locked()
            while len(self._sessions) >= self.max_sessions:
                oldest = min(self._sessions, key=lambda k: self._sessions[k]["created_at"])
                self._sessions.pop(oldest, None)
            self._sessions[_digest(token)] = {
                "csrf_hash": _digest(csrf_token),
                "label": clean_label,
                "created_at": record["created_at"],
                "expires_at": record["expires_at"],
            }
        return record

    def verify_request(
        self,
        token: str | None = None,
        csrf_token: str | None = None,
        require_csrf: bool = False,
    ) -> bool:
        """Verify session token validity, expiration, and (fail-closed) CSRF token."""
        if token is None:
            return not self.enforce_auth
        if not isinstance(token, str) or not token or len(token) > 256:
            return False
        with self._lock:
            session = self._sessions.get(_digest(token))
            if session is None:
                return False
            if time.time() > session["expires_at"]:
                self._sessions.pop(_digest(token), None)
                return False
            if require_csrf:
                if not isinstance(csrf_token, str) or not csrf_token or len(csrf_token) > 256:
                    return False
                if not hmac.compare_digest(session["csrf_hash"], _digest(csrf_token)):
                    return False
            return True

    def revoke_session(self, token: str) -> bool:
        with self._lock:
            return self._sessions.pop(_digest(token), None) is not None

    def active_session_count(self) -> int:
        with self._lock:
            self._prune_locked()
            return len(self._sessions)

    # -- policy --------------------------------------------------------------------------------
    def authorize_session_creation(
        self,
        token: str | None = None,
        csrf_token: str | None = None,
        bootstrap_secret: str | None = None,
    ) -> bool:
        """Decide whether the caller may mint a new session under the current policy."""
        if not self.enforce_auth:
            return True
        if self.verify_bootstrap(bootstrap_secret):
            return True
        return token is not None and self.verify_request(token, csrf_token, require_csrf=True)

    def set_enforcement(
        self,
        enable: bool,
        token: str | None = None,
        csrf_token: str | None = None,
    ) -> bool:
        """Change the enforcement policy. Tightening is always allowed; relaxing needs a valid session."""
        with self._lock:
            if enable:
                self.enforce_auth = True
                return True
            if not self.enforce_auth:
                return True
            if self.locked:
                return False
            if token is not None and self.verify_request(token, csrf_token, require_csrf=True):
                self.enforce_auth = False
                return True
            return False


class EncryptedTempStore:
    """Encrypts temporary sensitive data at rest (AES-256-GCM) and overwrites/deletes it on cleanup.

    v2.0 used a hand-rolled HMAC/XOR stream cipher; this version uses a vetted AEAD primitive.
    Files are created by ``tempfile.mkstemp`` (owner-only ``0600``) and only files created by this
    store instance can be read back.
    """

    _MAGIC = b"WRE2"
    _AAD = b"wre-temp-store-v2"

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self._tracked_files: set[Path] = set()
        self._lock = threading.Lock()
        atexit.register(self.cleanup_all)

    def _aead(self) -> Any:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:  # pragma: no cover - cryptography is a hard dependency
            raise RuntimeError("The 'cryptography' package is required for EncryptedTempStore") from exc
        return AESGCM(self._key)

    def write_encrypted_temp(self, plaintext: bytes, suffix: str = ".enc") -> Path:
        """Encrypt ``plaintext`` with an ephemeral key and store it in an owner-only temporary file."""
        nonce = secrets.token_bytes(12)
        blob = self._MAGIC + nonce + self._aead().encrypt(nonce, bytes(plaintext), self._AAD)
        safe_suffix = re.sub(r"[^A-Za-z0-9._-]", "", suffix)[:16] or ".enc"
        fd, raw_path = tempfile.mkstemp(prefix="wre_tmp_", suffix=safe_suffix)
        path = Path(raw_path)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(blob)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        with self._lock:
            self._tracked_files.add(path)
        return path

    def read_encrypted_temp(self, path: Path | str) -> bytes:
        """Authenticate and decrypt a temporary file created by this store."""
        p = Path(path)
        with self._lock:
            tracked = p in self._tracked_files
        if not tracked:
            raise ValueError("Path was not created by this temporary store")
        payload = p.read_bytes()
        if len(payload) < len(self._MAGIC) + 12 + 16 or not payload.startswith(self._MAGIC):
            raise ValueError("Corrupt encrypted temporary file")
        nonce = payload[len(self._MAGIC) : len(self._MAGIC) + 12]
        ciphertext = payload[len(self._MAGIC) + 12 :]
        try:
            return self._aead().decrypt(nonce, ciphertext, self._AAD)
        except Exception as exc:  # cryptography.exceptions.InvalidTag
            raise ValueError("Encrypted temporary file integrity check failed") from exc

    def secure_remove(self, path: Path | str) -> None:
        """Best-effort overwrite of the whole file with zeros before unlinking (not a guarantee on SSD/journaled FS)."""
        p = Path(path)
        try:
            if p.exists() and p.is_file() and not p.is_symlink():
                remaining = p.stat().st_size
                with p.open("r+b") as handle:
                    zeros = b"\x00" * (1024 * 1024)
                    while remaining > 0:
                        step = min(remaining, len(zeros))
                        handle.write(zeros[:step])
                        remaining -= step
                    handle.flush()
                    os.fsync(handle.fileno())
                p.unlink(missing_ok=True)
        except OSError:
            p.unlink(missing_ok=True)
        with self._lock:
            self._tracked_files.discard(p)

    def cleanup_all(self) -> int:
        """Clean up all tracked temporary files."""
        with self._lock:
            files = list(self._tracked_files)
        for p in files:
            self.secure_remove(p)
        return len(files)


class AuditLogger:
    """Secret-free operational audit logger."""

    def __init__(self, max_entries: int = 500) -> None:
        self.max_entries = max_entries
        self._events: list[dict[str, Any]] = []

    def log(self, action: str, status: str = "ok", details: dict[str, Any] | None = None) -> dict[str, Any]:
        safe_details: dict[str, Any] = {}
        for k, v in (details or {}).items():
            if _REDACT_PATTERNS.search(str(k)):
                safe_details[k] = "[REDACTED]"
            elif isinstance(v, (int, float, bool)):
                safe_details[k] = v
            else:
                s_val = str(v)
                if len(s_val) == 64 and all(c in "0123456789abcdefABCDEF" for c in s_val) and "sha" not in k.lower():
                    safe_details[k] = "[REDACTED_HEX]"
                else:
                    safe_details[k] = s_val[:120]

        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "action": action[:60],
            "status": status[:30],
            "details": safe_details,
        }
        self._events.append(entry)
        if len(self._events) > self.max_entries:
            self._events = self._events[-self.max_entries :]
        return entry

    def get_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(reversed(self._events[-limit:]))


SESSION_MANAGER = LocalSessionManager()
TEMP_STORE = EncryptedTempStore()
AUDIT_LOG = AuditLogger()


def audit_dependencies(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Inspect dependency configuration and runtime privacy posture."""
    if repo_root is None:
        repo_root = Path(__file__).resolve().parent.parent
    root = Path(repo_root)
    req_file = root / "requirements.txt"
    findings: list[dict[str, str]] = []
    dependencies: list[dict[str, Any]] = []

    if req_file.exists() and req_file.is_file():
        for raw_line in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-r"):
                continue
            has_upper_bound = "<" in line or "==" in line
            has_lower_bound = ">=" in line or "==" in line
            pkg_name = re.split(r"[><=~!]", line)[0].strip()
            status = "pinned_range" if (has_lower_bound and has_upper_bound) else "unbounded"
            if status == "unbounded":
                findings.append({
                    "package": pkg_name,
                    "severity": "low",
                    "detail": f"Dependency '{line}' lacks an upper version bound.",
                })
            dependencies.append({
                "specification": line,
                "package": pkg_name,
                "bounded": has_lower_bound and has_upper_bound,
            })

    from .depcheck import check_installed, check_requirement_caps

    req_lines = req_file.read_text(encoding="utf-8", errors="replace").splitlines() if req_file.is_file() else []
    findings.extend(check_requirement_caps(req_lines))
    installed = check_installed()
    for item in installed["packages"]:
        if item["status"] == "below_minimum_safe_version":
            findings.append({
                "package": item["package"],
                "severity": "high",
                "detail": f"Installed {item['installed']} is below minimum safe {item['minimum_safe']}: {item['reason']}",
            })

    return {
        "status": "secure" if not findings else "warnings",
        "installed_check": installed,
        "local_only_processing": True,
        "loopback_only_default": True,
        "telemetry_enabled": False,
        "cloud_upload_enabled": False,
        "read_only_source_scanning": True,
        "symlink_protection_enabled": True,
        "path_traversal_protection_enabled": True,
        "encrypted_temp_storage_enabled": True,
        "secret_free_audit_logging": True,
        "auth_enforced": SESSION_MANAGER.enforce_auth,
        "encryption_bypass_prohibited": True,
        "dependencies_checked": len(dependencies),
        "dependencies": dependencies,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# v3.0 Safe Archive Extraction & Optional Encrypted Export Bundles
# ---------------------------------------------------------------------------

import zipfile  # noqa: E402

MAX_ARCHIVE_FILES = 2000
MAX_ARCHIVE_TOTAL_BYTES = 256 * 1024 * 1024  # 256 MiB
MAX_ARCHIVE_COMPRESSION_RATIO = 100.0
ENCRYPTED_BUNDLE_MAGIC = b"WRE3ENC\x01"
PBKDF2_ITERATIONS = 200_000


def safe_extract_zip(
    zip_path: Path | str,
    dest_dir: Path | str,
    *,
    max_files: int = MAX_ARCHIVE_FILES,
    max_total_bytes: int = MAX_ARCHIVE_TOTAL_BYTES,
    max_ratio: float = MAX_ARCHIVE_COMPRESSION_RATIO,
) -> dict[str, Any]:
    """Safely extract a ZIP archive with Zip-Slip, symlink, file-count, and zip-bomb protections."""
    src = validate_safe_path(zip_path, must_exist=True, allow_symlinks=False, reject_traversal_tokens=False)
    dest = validate_safe_path(dest_dir, must_exist=False, allow_symlinks=False, reject_traversal_tokens=False)
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()

    extracted: list[str] = []
    skipped: list[dict[str, str]] = []
    total_bytes = 0

    with zipfile.ZipFile(src, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ValueError(f"Archive contains {len(infos)} entries, exceeding safe limit ({max_files}).")

        for info in infos:
            name = info.filename
            if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
                raise ValueError(f"Unsafe archive member path (Zip-Slip rejected): {name}")

            # Reject symlinks encoded in Unix external_attr (0o120000)
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                skipped.append({"member": name, "reason": "symlink_rejected"})
                continue

            if info.is_dir():
                target_dir = (dest_resolved / name).resolve()
                if not is_within(target_dir, dest_resolved):
                    raise ValueError(f"Unsafe directory path outside destination: {name}")
                target_dir.mkdir(parents=True, exist_ok=True)
                continue

            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
                raise ValueError(
                    f"Archive member '{name}' exceeds safe compression ratio ({max_ratio}:1); possible zip bomb."
                )

            target_file = (dest_resolved / name).resolve()
            if not is_within(target_file, dest_resolved):
                raise ValueError(f"Archive member escapes destination directory: {name}")

            target_file.parent.mkdir(parents=True, exist_ok=True)
            written_member = 0
            chunks: list[bytes] = []
            with zf.open(info, "r") as member_fh:
                while True:
                    chunk = member_fh.read(65536)
                    if not chunk:
                        break
                    written_member += len(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > max_total_bytes:
                        raise ValueError(
                            f"Archive uncompressed size exceeds safe limit ({max_total_bytes} bytes)."
                        )
                    chunks.append(chunk)

            write_private_file(target_file, b"".join(chunks), exclusive=True)
            extracted.append(str(target_file))

    return {
        "source": str(src),
        "destination": str(dest_resolved),
        "extracted_count": len(extracted),
        "skipped_count": len(skipped),
        "total_bytes": total_bytes,
        "extracted_files": extracted,
        "skipped": skipped,
    }


def encrypt_export_bundle(
    input_path: Path | str,
    output_path: Path | str,
    passphrase: str,
) -> dict[str, Any]:
    """Encrypt an export file/bundle using PBKDF2-HMAC-SHA256 + AES-256-GCM (owner-only output)."""
    if not passphrase or len(passphrase) < 12:
        raise ValueError("Passphrase must be at least 12 characters for encrypted export bundles.")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    src = validate_safe_path(input_path, must_exist=True, allow_symlinks=False, reject_traversal_tokens=False)
    dst = validate_safe_path(output_path, must_exist=False, allow_symlinks=False, reject_traversal_tokens=False)
    plaintext = src.read_bytes()
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    aad = ENCRYPTED_BUNDLE_MAGIC + salt + nonce
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    blob = aad + ciphertext
    write_private_file(dst, blob, exclusive=False)
    return {
        "encrypted_path": str(dst),
        "cipher": "AES-256-GCM",
        "kdf": f"PBKDF2-HMAC-SHA256 ({PBKDF2_ITERATIONS} iterations)",
        "plaintext_sha256": sha256_bytes(plaintext),
        "ciphertext_sha256": sha256_bytes(blob),
        "size": len(blob),
    }


def decrypt_export_bundle(
    encrypted_path: Path | str,
    output_path: Path | str,
    passphrase: str,
) -> dict[str, Any]:
    """Decrypt a WRE3ENC AES-256-GCM export bundle and verify authentication tag."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    src = validate_safe_path(encrypted_path, must_exist=True, allow_symlinks=False, reject_traversal_tokens=False)
    dst = validate_safe_path(output_path, must_exist=False, allow_symlinks=False, reject_traversal_tokens=False)
    blob = src.read_bytes()
    header_len = len(ENCRYPTED_BUNDLE_MAGIC) + 16 + 12
    if len(blob) < header_len + 16 or not blob.startswith(ENCRYPTED_BUNDLE_MAGIC):
        raise ValueError("Invalid encrypted bundle header.")
    salt = blob[len(ENCRYPTED_BUNDLE_MAGIC):len(ENCRYPTED_BUNDLE_MAGIC) + 16]
    nonce = blob[len(ENCRYPTED_BUNDLE_MAGIC) + 16:header_len]
    aad = blob[:header_len]
    ciphertext = blob[header_len:]
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    write_private_file(dst, plaintext, exclusive=False)
    return {
        "decrypted_path": str(dst),
        "plaintext_sha256": sha256_bytes(plaintext),
        "size": len(plaintext),
    }
