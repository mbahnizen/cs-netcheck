"""Input validation, SSRF protection, subprocess execution, rate limiting, and audit logging."""

from __future__ import annotations

import asyncio
import collections
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import socket
import threading
import time
from typing import Any
from urllib.parse import urlsplit

COMMAND_TIMEOUT_SECONDS = 10.0
CALL_TIMEOUT_SECONDS = 30.0
MAX_SECTION_BYTES = 8192
MAX_HTTP_BODY_BYTES = 2048
RATE_LIMIT_MAX_CALLS = 30
RATE_LIMIT_WINDOW_SECONDS = 60.0

ALLOWED_PORTS: frozenset[int] = frozenset(
    {21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 2083, 2087, 3306}
)

ALLOWED_DNS_TYPES: frozenset[str] = frozenset(
    {
        "A",
        "AAAA",
        "CAA",
        "CNAME",
        "DNSKEY",
        "DS",
        "HTTPS",
        "MX",
        "NAPTR",
        "NS",
        "PTR",
        "SOA",
        "SPF",
        "SRV",
        "SVCB",
        "TLSA",
        "TXT",
    }
)

_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_NAT64_V6 = ipaddress.ip_network("64:ff9b::/96")
_DISCARD_V6 = ipaddress.ip_network("100::/64")

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

_FORBIDDEN_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
_FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


class ValidationError(ValueError):
    """Raised when input fails validation or safety/SSRF policy."""


class RateLimitError(RuntimeError):
    """Raised when the per-minute call limit is exceeded."""


def validate_public_ip(raw_ip: str) -> str:
    """Validate an IPv4 or IPv6 address and refuse non-public/SSRF targets."""
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned or "%" in cleaned:
        raise ValidationError("Invalid IP address.")

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {raw_ip!r}") from exc

    _check_ip_allowed(ip)
    return str(ip)


def _check_ip_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        _check_ip_allowed(ip.ipv4_mapped)
        return

    if ip.is_loopback:
        raise ValidationError(f"Refused loopback/localhost address: {ip}")
    if ip.is_link_local:
        raise ValidationError(f"Refused link-local address: {ip}")
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_V4:
        raise ValidationError(f"Refused CGNAT address: {ip}")
    if ip.is_private:
        raise ValidationError(f"Refused private address: {ip}")
    if ip.is_reserved:
        raise ValidationError(f"Refused reserved address: {ip}")
    if ip.is_multicast:
        raise ValidationError(f"Refused multicast address: {ip}")
    if ip.is_unspecified:
        raise ValidationError(f"Refused unspecified address: {ip}")
    if isinstance(ip, ipaddress.IPv6Address) and (ip in _NAT64_V6 or ip in _DISCARD_V6):
        raise ValidationError(f"Refused reserved IPv6 address: {ip}")
    if not ip.is_global:
        raise ValidationError(f"Refused non-global address: {ip}")


def is_ip_literal(value: str) -> bool:
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _encode_label(label: str, allow_underscore: bool) -> str:
    if not label:
        raise ValidationError("Empty label in hostname.")
    if label.startswith("-"):
        raise ValidationError(f"Invalid hostname label starting with '-': {label!r}")

    if allow_underscore and label.isascii() and "_" in label:
        ascii_label = label.lower()
        if not _DNS_LABEL_RE.match(ascii_label):
            raise ValidationError(f"Invalid DNS label: {label!r}")
        return ascii_label

    try:
        ascii_label = label.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError(f"Invalid IDN label: {label!r}") from exc

    pattern = _DNS_LABEL_RE if allow_underscore else _HOST_LABEL_RE
    if not pattern.match(ascii_label):
        raise ValidationError(f"Invalid hostname label: {label!r}")
    return ascii_label


def validate_hostname(
    raw_host: str,
    *,
    allow_underscore: bool = False,
    require_dot: bool = True,
) -> str:
    """Validate and normalize a hostname (IDN -> ASCII punycode)."""
    if not isinstance(raw_host, str):
        raise ValidationError("Hostname must be a string.")
    host = raw_host.strip()
    if not host:
        raise ValidationError("Hostname cannot be empty.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise ValidationError("Hostname contains invalid whitespace or control characters.")
    if host.startswith("-"):
        raise ValidationError("Hostname cannot start with '-'.")
    if "/" in host or ":" in host or "@" in host or "\\" in host:
        raise ValidationError("Hostname contains forbidden characters.")

    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ValidationError("Hostname cannot be empty.")
    if ".." in host:
        raise ValidationError("Hostname cannot contain empty labels.")

    if is_ip_literal(host):
        raise ValidationError("Expected a domain/hostname, got an IP address.")

    raw_labels = host.split(".")
    if require_dot and len(raw_labels) < 2:
        raise ValidationError(f"Hostname must be a valid domain name: {raw_host!r}")

    labels = [_encode_label(lbl, allow_underscore=allow_underscore) for lbl in raw_labels]
    normalized = ".".join(labels)
    if len(normalized) > 253:
        raise ValidationError("Hostname exceeds 253 characters.")

    if normalized in _FORBIDDEN_HOSTNAMES or normalized.endswith(_FORBIDDEN_SUFFIXES):
        raise ValidationError(f"Refused local/internal hostname: {normalized}")

    if not allow_underscore and labels[-1].isdigit():
        raise ValidationError(f"Invalid numeric TLD in hostname: {normalized}")

    return normalized


def validate_host_or_ip(raw_target: str) -> tuple[str, bool]:
    """Validate either a public IP or a hostname. Returns (normalized_value, is_ip)."""
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValidationError("Target cannot be empty.")
    cleaned = raw_target.strip()
    if is_ip_literal(cleaned):
        return validate_public_ip(cleaned), True
    return validate_hostname(cleaned, allow_underscore=False, require_dot=True), False


def validate_dns_type(raw_type: str) -> str:
    if not isinstance(raw_type, str):
        raise ValidationError("DNS record type must be a string.")
    rtype = raw_type.strip().upper()
    if rtype not in ALLOWED_DNS_TYPES:
        raise ValidationError(
            f"Unsupported or disallowed DNS record type {raw_type!r}. "
            f"Allowed: {', '.join(sorted(ALLOWED_DNS_TYPES))}"
        )
    return rtype


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValidationError("Port must be an integer.")
    if port not in ALLOWED_PORTS:
        allowed_str = ", ".join(str(p) for p in sorted(ALLOWED_PORTS))
        raise ValidationError(f"Port {port} is not allowed. Allowed ports: {allowed_str}")
    return port


def validate_http_url(raw_url: str) -> tuple[str, str, int, bool]:
    """Validate an http/https URL. Returns (normalized_url, host_or_ip, port, is_ip)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValidationError("URL cannot be empty.")
    url = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValidationError("URL contains invalid whitespace or control characters.")

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError("URL scheme must be http or https.")
    if parts.username is not None or parts.password is not None:
        raise ValidationError("URL userinfo (username/password) is not allowed.")
    if not parts.hostname:
        raise ValidationError("URL is missing a hostname.")

    try:
        port = parts.port
    except ValueError as exc:
        raise ValidationError("URL has an invalid port.") from exc

    if port is None:
        port = 443 if scheme == "https" else 80
    elif not (1 <= port <= 65535):
        raise ValidationError("URL port out of range (1-65535).")

    host_norm, is_ip = validate_host_or_ip(parts.hostname)

    # Rebuild normalized netloc with punycode hostname
    host_display = f"[{host_norm}]" if is_ip and ":" in host_norm else host_norm
    default_port = 443 if scheme == "https" else 80
    netloc = host_display if port == default_port else f"{host_display}:{port}"
    path = parts.path or "/"
    normalized_url = f"{scheme}://{netloc}{path}"
    if parts.query:
        normalized_url += f"?{parts.query}"

    return normalized_url, host_norm, port, is_ip


async def resolve_and_verify(host: str, port: int = 80, *, is_ip: bool = False) -> tuple[str, list[str]]:
    """Resolve host and verify every resolved IP is public (no SSRF).

    Returns (preferred_ip, all_unique_ips). Prefers IPv4 when available.
    """
    if is_ip:
        ip = validate_public_ip(host)
        return ip, [ip]

    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=5.0,
        )
    except asyncio.TimeoutError as exc:
        raise ValidationError(f"DNS resolution timed out for {host}") from exc
    except socket.gaierror as exc:
        raise ValidationError(f"Could not resolve hostname {host}: {exc}") from exc

    ipv4s: list[str] = []
    ipv6s: list[str] = []
    seen: set[str] = set()

    for family, _socktype, _proto, _canonname, sockaddr in infos:
        raw_addr = sockaddr[0]
        ip_str = validate_public_ip(raw_addr)
        if ip_str in seen:
            continue
        seen.add(ip_str)
        if family == socket.AF_INET:
            ipv4s.append(ip_str)
        elif family == socket.AF_INET6:
            ipv6s.append(ip_str)

    all_ips = ipv4s + ipv6s
    if not all_ips:
        raise ValidationError(f"Hostname {host} did not resolve to any IP address.")

    preferred = ipv4s[0] if ipv4s else ipv6s[0]
    return preferred, all_ips


async def run_cmd(
    args: list[str],
    *,
    timeout: float = COMMAND_TIMEOUT_SECONDS,
    stdin_data: bytes | None = None,
    max_stdout_bytes: int | None = None,
) -> tuple[int, bytes, bytes, bool]:
    """Run a command with list args (never shell=True) and strict timeout.

    Returns (returncode, stdout_bytes, stderr_bytes, truncated_stdout).
    """
    if not args or not isinstance(args, list):
        raise ValueError("Command arguments must be a non-empty list.")

    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    truncated = False
    try:
        if max_stdout_bytes is None:
            stdout, stderr = await asyncio.wait_for(proc.communicate(input=stdin_data), timeout=timeout)
            return proc.returncode or 0, stdout, stderr, False

        # Streaming bounded read for stdout so large responses cannot exhaust memory/bandwidth
        assert proc.stdout is not None and proc.stderr is not None
        if stdin_data is not None and proc.stdin is not None:
            proc.stdin.write(stdin_data)
            await proc.stdin.drain()
            proc.stdin.close()

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        stdout_len = 0

        async def _read_stdout() -> None:
            nonlocal stdout_len, truncated
            while True:
                chunk = await proc.stdout.read(4096)  # type: ignore[union-attr]
                if not chunk:
                    break
                remaining = max_stdout_bytes - stdout_len
                if len(chunk) > remaining:
                    if remaining > 0:
                        stdout_chunks.append(chunk[:remaining])
                        stdout_len += remaining
                    truncated = True
                    try:
                        proc.terminate()
                    except ProcessLookupError:
                        pass
                    break
                stdout_chunks.append(chunk)
                stdout_len += len(chunk)

        async def _read_stderr() -> None:
            err_len = 0
            while True:
                chunk = await proc.stderr.read(4096)  # type: ignore[union-attr]
                if not chunk:
                    break
                if err_len < MAX_SECTION_BYTES:
                    stderr_chunks.append(chunk[: MAX_SECTION_BYTES - err_len])
                    err_len += len(chunk)

        async def _wait_all() -> None:
            await asyncio.gather(_read_stdout(), _read_stderr())
            await proc.wait()

        await asyncio.wait_for(_wait_all(), timeout=timeout)
        return proc.returncode or 0, b"".join(stdout_chunks), b"".join(stderr_chunks), truncated
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except Exception:
            pass
        raise TimeoutError(f"Command timed out after {timeout:.0f}s: {args[0]}")


def truncate_text(text: str, max_bytes: int = MAX_SECTION_BYTES) -> tuple[str, bool]:
    """Truncate UTF-8 text cleanly to at most max_bytes bytes."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    suffix = "\n... [truncated]"
    suffix_bytes = len(suffix.encode("utf-8"))
    budget = max(0, max_bytes - suffix_bytes)
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    return clipped + suffix, True


def cap_section(section: dict[str, Any], max_bytes: int = MAX_SECTION_BYTES) -> dict[str, Any]:
    """Ensure a serialized JSON section does not exceed max_bytes."""
    raw = json.dumps(section, ensure_ascii=False)
    if len(raw.encode("utf-8")) <= max_bytes:
        return section

    # First try trimming known verbose string fields
    trimmed = dict(section)
    for key in ("raw", "output", "body", "headers_raw"):
        if key in trimmed and isinstance(trimmed[key], str):
            trimmed[key], was_cut = truncate_text(trimmed[key], max_bytes=max_bytes // 2)
            if was_cut:
                trimmed["truncated"] = True

    raw2 = json.dumps(trimmed, ensure_ascii=False)
    if len(raw2.encode("utf-8")) <= max_bytes:
        return trimmed

    # Final safety fallback: return truncated JSON representation
    clipped, _ = truncate_text(raw2, max_bytes=max_bytes - 128)
    return {"truncated": True, "summary": clipped}


class SlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter (default: 30 calls per 60 seconds)."""

    def __init__(
        self,
        max_calls: int = RATE_LIMIT_MAX_CALLS,
        window_seconds: float = RATE_LIMIT_WINDOW_SECONDS,
    ) -> None:
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._timestamps: collections.deque[float] = collections.deque()
        self._lock = threading.Lock()

    def check_and_record(self) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            while self._timestamps and self._timestamps[0] <= cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.max_calls:
                raise RateLimitError(
                    f"Rate limit exceeded: maximum {self.max_calls} calls per "
                    f"{int(self.window_seconds)} seconds."
                )
            self._timestamps.append(now)


def create_audit_logger(log_dir: Path | None = None) -> logging.Logger:
    """Create a rotating JSONL audit logger under ~/.local/state/netcheck/."""
    target_dir = log_dir or (Path.home() / ".local" / "state" / "netcheck")
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target_dir, 0o700)
    except OSError:
        pass

    log_file = target_dir / "calls.log"
    logger = logging.getLogger("netcheck.audit")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        handler = RotatingFileHandler(
            log_file,
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


def log_tool_call(logger: logging.Logger, tool: str, arguments: dict[str, Any]) -> None:
    entry = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": tool,
        "arguments": arguments,
    }
    logger.info(json.dumps(entry, ensure_ascii=False, sort_keys=True))
