"""Host-side credential-injecting Unix domain socket HTTP proxy for Cordon."""

from __future__ import annotations

import http.client
import http.server
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import socketserver
import ssl
import tempfile
import threading
import time
import tomllib
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, unquote, urlsplit

DEFAULT_MAX_REQUESTS = 50
DEFAULT_MAX_REQUEST_BYTES = 2_097_152
DEFAULT_MAX_TOTAL_REQUEST_BYTES = 20_971_520
DEFAULT_MAX_RESPONSE_BYTES = 10_485_760
DEFAULT_MAX_TOTAL_RESPONSE_BYTES = 52_428_800
DEFAULT_UPSTREAM_TIMEOUT_SECONDS = 60.0
DEFAULT_CLIENT_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_CONCURRENT_CONNECTIONS = 16

_READ_CHUNK_BYTES = 8_192
_MAX_CHUNK_LINE_BYTES = 64
_MAX_TRAILER_LINES = 64
_MAX_AUDIT_PATH_LEN = 256
_REDACTED = b"[REDACTED]"
_REDACTED_STR = "[REDACTED]"

_ROUTE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_METHOD_RE = re.compile(r"^[A-Z]+$")
_DIGITS_ONLY_RE = re.compile(r"^[0-9]+$")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

_FORBIDDEN_METHODS: frozenset[str] = frozenset({"CONNECT", "TRACE"})
_STRIP_INBOUND_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-cordon-proxy-token",
        "x-api-key",
        "x-goog-api-key",
        "cookie",
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_STRIP_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "set-cookie",
        "location",
    }
)

_ROUTE_FIELDS: frozenset[str] = frozenset(
    {
        "name",
        "path_prefix",
        "upstream_base_url",
        "allowed_methods",
        "allowed_path_prefixes",
        "auth_env_var",
        "auth_header",
        "auth_scheme",
        "allow_private_upstream",
    }
)
_PROXY_CONFIG_FIELDS: frozenset[str] = frozenset(
    {
        "routes",
        "max_requests",
        "max_request_bytes",
        "max_total_request_bytes",
        "max_response_bytes",
        "max_total_response_bytes",
        "upstream_timeout_seconds",
        "client_timeout_seconds",
        "max_concurrent_connections",
    }
)


class ProxyError(Exception):
    """Base exception for host LLM proxy errors."""


class ProxyConfigError(ProxyError):
    """Raised when proxy configuration or required host secrets are invalid or missing."""


def _has_ctl_or_nul(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_positive_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ProxyConfigError(f"{name} must be an integer >= 1, got {value!r}")
    return value


def _validate_positive_float(name: str, value: Any) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ProxyConfigError(f"{name} must be a finite number > 0, got {value!r}")
    return float(value)


def _validate_bool(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ProxyConfigError(f"{name} must be a boolean, got {value!r}")
    return value


def _validate_route_prefix(name: str, prefix: Any, *, allow_trailing_slash: bool) -> str:
    if not isinstance(prefix, str) or not prefix:
        raise ProxyConfigError(f"{name} must be a non-empty string, got {prefix!r}")
    if _has_ctl_or_nul(prefix) or any(ch.isspace() for ch in prefix):
        raise ProxyConfigError(f"{name} contains control characters or whitespace: {prefix!r}")
    if not prefix.startswith("/"):
        raise ProxyConfigError(f"{name} must start with '/': {prefix!r}")
    if not allow_trailing_slash and (len(prefix) == 1 or prefix.endswith("/")):
        raise ProxyConfigError(
            f"{name} must be a non-root prefix without trailing '/': {prefix!r}"
        )
    if "//" in prefix or "\\" in prefix or "@" in prefix or "?" in prefix or "#" in prefix:
        raise ProxyConfigError(f"{name} contains forbidden characters: {prefix!r}")
    segments = [seg for seg in prefix.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        raise ProxyConfigError(f"{name} must not contain '.' or '..' segments: {prefix!r}")
    return prefix


def _validate_upstream_url(url: Any) -> str:
    if not isinstance(url, str) or not url:
        raise ProxyConfigError(f"upstream_base_url must be a non-empty string, got {url!r}")
    if _has_ctl_or_nul(url) or any(ch.isspace() for ch in url):
        raise ProxyConfigError(f"upstream_base_url contains invalid characters: {url!r}")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise ProxyConfigError(f"Invalid upstream_base_url {url!r}: {exc}") from exc
    if parsed.scheme not in ("http", "https"):
        raise ProxyConfigError(
            f"upstream_base_url scheme must be 'http' or 'https', got {parsed.scheme!r}"
        )
    if not parsed.hostname:
        raise ProxyConfigError(f"upstream_base_url must include a host: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ProxyConfigError("upstream_base_url must not embed credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ProxyConfigError(f"Invalid port in upstream_base_url {url!r}: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ProxyConfigError(f"upstream_base_url port out of range: {port}")
    if parsed.query or parsed.fragment or "?" in url or "#" in url:
        raise ProxyConfigError("upstream_base_url must not include query or fragment.")
    if "\\" in parsed.path:
        raise ProxyConfigError("upstream_base_url path must not contain backslashes.")
    if any(seg == ".." for seg in parsed.path.split("/")):
        raise ProxyConfigError("upstream_base_url path must not contain '..' segments.")
    return url


@dataclass(frozen=True)
class RouteRule:
    """Allowlisted upstream route prefix and host-side auth injection rule."""

    name: str
    path_prefix: str
    upstream_base_url: str
    allowed_methods: tuple[str, ...] = ("POST", "GET")
    allowed_path_prefixes: tuple[str, ...] = ()
    auth_env_var: str | None = None
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    allow_private_upstream: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _ROUTE_NAME_RE.fullmatch(self.name):
            raise ProxyConfigError(f"Invalid route name: {self.name!r}")
        norm_prefix = _validate_route_prefix(
            "path_prefix", self.path_prefix, allow_trailing_slash=False
        )
        object.__setattr__(self, "path_prefix", norm_prefix)
        object.__setattr__(
            self, "upstream_base_url", _validate_upstream_url(self.upstream_base_url)
        )

        if isinstance(self.allowed_methods, (str, bytes)) or not isinstance(
            self.allowed_methods, Sequence
        ):
            raise ProxyConfigError(
                f"allowed_methods must be a sequence of HTTP method strings, got {self.allowed_methods!r}"
            )
        methods: list[str] = []
        for method in self.allowed_methods:
            if not isinstance(method, str) or not _HTTP_METHOD_RE.fullmatch(method):
                raise ProxyConfigError(f"Invalid HTTP method in allowed_methods: {method!r}")
            if method in _FORBIDDEN_METHODS:
                raise ProxyConfigError(f"HTTP method {method!r} is forbidden in allowed_methods.")
            if method not in methods:
                methods.append(method)
        if not methods:
            raise ProxyConfigError("allowed_methods must not be empty.")
        object.__setattr__(self, "allowed_methods", tuple(methods))

        if isinstance(self.allowed_path_prefixes, (str, bytes)) or not isinstance(
            self.allowed_path_prefixes, Sequence
        ):
            raise ProxyConfigError(
                "allowed_path_prefixes must be a sequence of path prefix strings."
            )
        sub_prefixes = tuple(
            _validate_route_prefix("allowed_path_prefixes", p, allow_trailing_slash=True)
            for p in self.allowed_path_prefixes
        )
        object.__setattr__(self, "allowed_path_prefixes", sub_prefixes)

        if self.auth_env_var is not None:
            if not isinstance(self.auth_env_var, str) or not _ENV_VAR_RE.fullmatch(
                self.auth_env_var
            ):
                raise ProxyConfigError(f"Invalid auth_env_var: {self.auth_env_var!r}")

        if not isinstance(self.auth_header, str) or not _HEADER_NAME_RE.fullmatch(
            self.auth_header
        ):
            raise ProxyConfigError(f"Invalid auth_header: {self.auth_header!r}")

        if not isinstance(self.auth_scheme, str):
            raise ProxyConfigError(f"Invalid auth_scheme: {self.auth_scheme!r}")
        if self.auth_scheme != "" and not _HEADER_TOKEN_RE.fullmatch(self.auth_scheme):
            raise ProxyConfigError(f"Invalid auth_scheme token: {self.auth_scheme!r}")

        object.__setattr__(
            self,
            "allow_private_upstream",
            _validate_bool("allow_private_upstream", self.allow_private_upstream),
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RouteRule:
        if not isinstance(data, Mapping):
            raise ProxyConfigError(f"Route entry must be a table/mapping, got {type(data).__name__}")
        unknown = sorted(set(data.keys()) - _ROUTE_FIELDS)
        if unknown:
            raise ProxyConfigError(f"Unknown route configuration keys: {', '.join(unknown)}")
        missing = [k for k in ("name", "path_prefix", "upstream_base_url") if k not in data]
        if missing:
            raise ProxyConfigError(f"Route missing required keys: {', '.join(missing)}")
        return cls(**dict(data))

    def matches_subpath(self, subpath: str) -> bool:
        """Return True if normalized subpath matches allowed_path_prefixes (or none set)."""
        if not self.allowed_path_prefixes:
            return True
        for prefix in self.allowed_path_prefixes:
            if prefix.endswith("/"):
                if subpath.startswith(prefix):
                    return True
            elif subpath == prefix or subpath.startswith(prefix + "/"):
                return True
        return False


@dataclass(frozen=True)
class ProxyConfig:
    """Global configuration and per-run budget caps for HostLLMProxy."""

    routes: tuple[RouteRule, ...]
    max_requests: int = DEFAULT_MAX_REQUESTS
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES
    max_total_request_bytes: int = DEFAULT_MAX_TOTAL_REQUEST_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_total_response_bytes: int = DEFAULT_MAX_TOTAL_RESPONSE_BYTES
    upstream_timeout_seconds: float = DEFAULT_UPSTREAM_TIMEOUT_SECONDS
    client_timeout_seconds: float = DEFAULT_CLIENT_TIMEOUT_SECONDS
    max_concurrent_connections: int = DEFAULT_MAX_CONCURRENT_CONNECTIONS

    def __post_init__(self) -> None:
        if isinstance(self.routes, (str, bytes)) or not isinstance(self.routes, Sequence):
            raise ProxyConfigError("routes must be a sequence of RouteRule instances.")
        route_list: list[RouteRule] = []
        seen_names: set[str] = set()
        seen_prefixes: set[str] = set()
        for item in self.routes:
            if not isinstance(item, RouteRule):
                raise ProxyConfigError(
                    f"routes entries must be RouteRule instances, got {type(item).__name__}"
                )
            if item.name in seen_names:
                raise ProxyConfigError(f"Duplicate route name: {item.name!r}")
            if item.path_prefix in seen_prefixes:
                raise ProxyConfigError(f"Duplicate route path_prefix: {item.path_prefix!r}")
            seen_names.add(item.name)
            seen_prefixes.add(item.path_prefix)
            route_list.append(item)
        if not route_list:
            raise ProxyConfigError("ProxyConfig requires at least one route rule.")
        object.__setattr__(self, "routes", tuple(route_list))

        object.__setattr__(
            self, "max_requests", _validate_positive_int("max_requests", self.max_requests)
        )
        object.__setattr__(
            self,
            "max_request_bytes",
            _validate_positive_int("max_request_bytes", self.max_request_bytes),
        )
        object.__setattr__(
            self,
            "max_total_request_bytes",
            _validate_positive_int("max_total_request_bytes", self.max_total_request_bytes),
        )
        object.__setattr__(
            self,
            "max_response_bytes",
            _validate_positive_int("max_response_bytes", self.max_response_bytes),
        )
        object.__setattr__(
            self,
            "max_total_response_bytes",
            _validate_positive_int("max_total_response_bytes", self.max_total_response_bytes),
        )
        object.__setattr__(
            self,
            "upstream_timeout_seconds",
            _validate_positive_float("upstream_timeout_seconds", self.upstream_timeout_seconds),
        )
        object.__setattr__(
            self,
            "client_timeout_seconds",
            _validate_positive_float("client_timeout_seconds", self.client_timeout_seconds),
        )
        object.__setattr__(
            self,
            "max_concurrent_connections",
            _validate_positive_int("max_concurrent_connections", self.max_concurrent_connections),
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProxyConfig:
        if not isinstance(data, Mapping):
            raise ProxyConfigError(
                f"Proxy configuration must be a mapping, got {type(data).__name__}"
            )
        unknown = sorted(set(data.keys()) - _PROXY_CONFIG_FIELDS)
        if unknown:
            raise ProxyConfigError(f"Unknown proxy configuration keys: {', '.join(unknown)}")
        if "routes" not in data:
            raise ProxyConfigError("Proxy configuration must define 'routes'.")
        raw_routes = data["routes"]
        if isinstance(raw_routes, (str, bytes)) or not isinstance(raw_routes, Sequence):
            raise ProxyConfigError("'routes' must be a list of route tables.")
        parsed_routes = tuple(
            r if isinstance(r, RouteRule) else RouteRule.from_dict(r) for r in raw_routes
        )
        kwargs = {k: v for k, v in data.items() if k != "routes"}
        return cls(routes=parsed_routes, **kwargs)

    @classmethod
    def from_toml(cls, path: Path | str) -> ProxyConfig:
        """Load ProxyConfig from TOML (`[proxy]` + `[[routes]]` / `[[proxy.routes]]`, or top-level)."""
        toml_path = Path(path)
        try:
            with toml_path.open("rb") as fh:
                raw = tomllib.load(fh)
        except OSError as exc:
            raise ProxyConfigError(f"Failed to read proxy config {toml_path}: {exc}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise ProxyConfigError(f"Invalid TOML in proxy config {toml_path}: {exc}") from exc

        if "proxy" in raw:
            extra_top = sorted(k for k in raw.keys() if k not in ("proxy", "routes"))
            if extra_top:
                raise ProxyConfigError(
                    f"Unexpected top-level keys alongside [proxy] in {toml_path}: "
                    f"{', '.join(extra_top)}"
                )
            section = raw["proxy"]
            if not isinstance(section, dict):
                raise ProxyConfigError(f"[proxy] in {toml_path} must be a table.")
            merged = dict(section)
            if "routes" in raw and "routes" in merged:
                raise ProxyConfigError(
                    f"Specify either [[routes]] or [[proxy.routes]] in {toml_path}, not both."
                )
            if "routes" in raw:
                merged["routes"] = raw["routes"]
            return cls.from_dict(merged)

        return cls.from_dict(raw)

    def resolve_secrets(self, host_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Resolve all configured route secrets strictly on the host; fail closed if invalid."""
        env = os.environ if host_env is None else host_env
        resolved: dict[str, str] = {}
        for route in self.routes:
            if route.auth_env_var is None:
                continue
            value = env.get(route.auth_env_var)
            if value is None or value == "":
                raise ProxyConfigError(
                    f"Route {route.name!r} requires host environment variable "
                    f"{route.auth_env_var!r}, which is missing or empty."
                )
            if "\r" in value or "\n" in value or "\x00" in value:
                raise ProxyConfigError(
                    f"Host secret in {route.auth_env_var!r} for route {route.name!r} "
                    "contains forbidden control characters."
                )
            resolved[route.name] = value
        return resolved


@dataclass(frozen=True)
class ProxyAuditEvent:
    """Structured per-request metadata emitted to the optional audit callback (zero secrets/bodies)."""

    event_type: Literal["PROXY_REQUEST", "PROXY_BLOCKED", "PROXY_BUDGET_EXCEEDED"]
    route: str | None
    method: str
    path: str
    status_code: int
    request_bytes: int
    response_bytes: int
    duration_ms: int
    blocked_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "route": self.route,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "duration_ms": self.duration_ms,
            "blocked_reason": self.blocked_reason,
        }


@dataclass(frozen=True)
class ProxyHandle:
    """Active host-side proxy UDS path and ephemeral session token."""

    socket_path: Path
    token: str


AuditCallback = Callable[[ProxyAuditEvent], None]


def _build_secret_variants(secrets_map: Mapping[str, str]) -> tuple[list[str], list[bytes]]:
    """Build deduplicated longest-first raw and URL-encoded secret patterns for scrubbing."""
    str_set: set[str] = set()
    for val in secrets_map.values():
        if not val:
            continue
        str_set.add(val)
        encoded = quote(val, safe="")
        if encoded:
            str_set.add(encoded)
    str_list = sorted(str_set, key=len, reverse=True)
    byte_list = [s.encode("utf-8") for s in str_list]
    return str_list, byte_list


def _scrub_str(text: str, patterns: Sequence[str]) -> str:
    if not text or not patterns:
        return text
    out = text
    for pat in patterns:
        if pat in out:
            out = out.replace(pat, _REDACTED_STR)
    return out


class _SecretStreamScrubber:
    """Boundary-safe streaming byte scrubber that never stalls normal SSE lines."""

    def __init__(self, patterns: Sequence[bytes]) -> None:
        self._patterns: tuple[bytes, ...] = tuple(p for p in patterns if p)
        self._prefixes: frozenset[bytes] = frozenset(
            p[:k] for p in self._patterns for k in range(1, len(p))
        )
        self._max_prefix_len: int = max((len(p) - 1 for p in self._patterns), default=0)
        self._tail: bytes = b""

    def feed(self, chunk: bytes) -> bytes:
        if not chunk:
            return b""
        if not self._patterns:
            return chunk
        buf = self._tail + chunk
        self._tail = b""

        out = bytearray()
        pos = 0
        n = len(buf)
        while pos < n:
            best_idx = -1
            best_len = 0
            for pat in self._patterns:
                idx = buf.find(pat, pos)
                if idx == -1:
                    continue
                if best_idx == -1 or idx < best_idx or (idx == best_idx and len(pat) > best_len):
                    best_idx = idx
                    best_len = len(pat)
            if best_idx == -1:
                rem = buf[pos:]
                hold = 0
                limit = min(len(rem), self._max_prefix_len)
                for length in range(limit, 0, -1):
                    if rem[-length:] in self._prefixes:
                        hold = length
                        break
                if hold:
                    out.extend(rem[:-hold])
                    self._tail = rem[-hold:]
                else:
                    out.extend(rem)
                break
            out.extend(buf[pos:best_idx])
            out.extend(_REDACTED)
            pos = best_idx + best_len
        return bytes(out)

    def flush(self) -> bytes:
        tail = self._tail
        self._tail = b""
        return tail


def _sanitize_audit_path(raw_target: str, secret_strs: Sequence[str]) -> str:
    """Strip query/fragment, scrub secrets, escape control chars, and cap length."""
    path_only = raw_target.split("?", 1)[0].split("#", 1)[0]
    scrubbed = _scrub_str(path_only, secret_strs)
    escaped_chars: list[str] = []
    for ch in scrubbed:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            escaped_chars.append(f"\\x{code:02x}")
        else:
            escaped_chars.append(ch)
    result = "".join(escaped_chars)
    if len(result) > _MAX_AUDIT_PATH_LEN:
        return result[:_MAX_AUDIT_PATH_LEN]
    return result


_MAX_PERCENT_DECODE_PASSES = 2


def _validate_request_target(raw_target: str) -> tuple[str, str | None, str | None]:
    """Validate origin-form target against forwarding/traversal/authority tricks.

    Returns (path_only, query_or_none, blocked_reason_or_none).
    """
    if not raw_target:
        return "", None, "invalid_request_target"
    if _has_ctl_or_nul(raw_target) or any(ch.isspace() for ch in raw_target):
        return raw_target, None, "invalid_request_target"
    if "\\" in raw_target or "#" in raw_target:
        return raw_target, None, "invalid_request_target"

    if not raw_target.startswith("/") or raw_target.startswith("//"):
        return raw_target, None, "absolute_uri_disallowed"

    path_only, sep, raw_query = raw_target.partition("?")
    if "://" in path_only:
        return path_only, None, "absolute_uri_disallowed"
    if "@" in path_only:
        return path_only, None, "authority_confusion"

    # Reject raw traversal segments
    if any(seg in (".", "..") for seg in path_only.split("/") if seg):
        return path_only, None, "path_traversal"

    # Check raw and iteratively percent-decoded forms. Every intermediate form is
    # validated; a target that is still decodable after the final permitted pass
    # is rejected (fail closed) rather than forwarded with an unchecked remainder.
    cur = path_only
    for _ in range(_MAX_PERCENT_DECODE_PASSES):
        lower = cur.lower()
        if "%00" in lower or "%2f" in lower or "%5c" in lower:
            return path_only, None, "path_traversal"
        decoded = unquote(cur)
        if decoded == cur:
            break
        if _has_ctl_or_nul(decoded) or "\\" in decoded:
            return path_only, None, "path_traversal"
        if any(seg in (".", "..") for seg in decoded.split("/") if seg):
            return path_only, None, "path_traversal"
        cur = decoded
    else:
        if unquote(cur) != cur:
            return path_only, None, "path_traversal"

    return path_only, (raw_query if sep else None), None


def _is_ip_allowed(ip_str: str, *, allow_private: bool) -> tuple[bool, str | None]:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "invalid_upstream_ip"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_unspecified or addr.is_multicast:
        return False, "disallowed_upstream_ip"

    if allow_private:
        return True, None

    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
    ):
        return False, "private_upstream_ip"
    return True, None


def _resolve_and_pin_ip(
    hostname: str, port: int, *, allow_private: bool
) -> tuple[str | None, str | None]:
    """Resolve upstream host once, validate all returned IPs, and return the pinned IP."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None, "dns_resolution_failed"
    if not infos:
        return None, "dns_resolution_failed"

    pinned_ip: str | None = None
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        allowed, reason = _is_ip_allowed(ip_str, allow_private=allow_private)
        if not allowed:
            return None, reason or "private_upstream_ip"
        if pinned_ip is None:
            pinned_ip = ip_str
    if pinned_ip is None:
        return None, "dns_resolution_failed"
    return pinned_ip, None


def _format_host_header(scheme: str, hostname: str, explicit_port: int | None) -> str:
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if explicit_port is not None and explicit_port != default_port:
        return f"{host_part}:{explicit_port}"
    return host_part


def _join_upstream_path(base_path: str, remainder: str, raw_query: str | None) -> str:
    joined = (base_path.rstrip("/") + remainder) or "/"
    if not joined.startswith("/"):
        joined = "/" + joined
    if raw_query is not None:
        return f"{joined}?{raw_query}"
    return joined


def _open_pinned_tcp(ip_str: str, port: int, timeout: float) -> socket.socket:
    """Open TCP directly to a validated IP literal without invoking DNS again."""
    addr = ipaddress.ip_address(ip_str)
    family = socket.AF_INET6 if isinstance(addr, ipaddress.IPv6Address) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sockaddr: tuple[Any, ...] = (ip_str, port, 0, 0) if family == socket.AF_INET6 else (ip_str, port)
        sock.connect(sockaddr)
    except BaseException:
        sock.close()
        raise
    return sock


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned to a pre-resolved IP literal."""

    def __init__(self, pinned_ip: str, port: int, *, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = _open_pinned_tcp(self._pinned_ip, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-resolved IP literal while verifying TLS SNI hostname."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        *,
        server_hostname: str,
        timeout: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(pinned_ip, port=port, timeout=timeout, context=ssl_ctx)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = _open_pinned_tcp(self._pinned_ip, self.port, self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except BaseException:
            raw_sock.close()
            raise


class _BudgetTracker:
    """Thread-safe atomic per-run request and byte budget tracker."""

    def __init__(self, config: ProxyConfig) -> None:
        self._lock = threading.Lock()
        self._config = config
        self._request_count = 0
        self._total_request_bytes = 0
        self._total_response_bytes = 0

    def reserve_request(self, fixed_body_bytes: int | None) -> tuple[bool, int, str]:
        """Atomically check and reserve request slot (and fixed body bytes if known)."""
        with self._lock:
            if self._request_count >= self._config.max_requests:
                return False, 429, "max_requests_exceeded"
            if self._total_response_bytes >= self._config.max_total_response_bytes:
                return False, 429, "max_total_response_bytes_exceeded"
            if fixed_body_bytes is not None:
                if fixed_body_bytes > self._config.max_request_bytes:
                    return False, 413, "max_request_bytes_exceeded"
                if (
                    self._total_request_bytes + fixed_body_bytes
                    > self._config.max_total_request_bytes
                ):
                    return False, 429, "max_total_request_bytes_exceeded"
                self._total_request_bytes += fixed_body_bytes
            self._request_count += 1
            return True, 0, ""

    def release_request_bytes(self, amount: int) -> None:
        if amount <= 0:
            return
        with self._lock:
            self._total_request_bytes = max(0, self._total_request_bytes - amount)

    def reserve_chunked_request_bytes(
        self, chunk_size: int, current_req_bytes: int
    ) -> tuple[bool, int, str]:
        if current_req_bytes + chunk_size > self._config.max_request_bytes:
            return False, 413, "max_request_bytes_exceeded"
        with self._lock:
            if self._total_request_bytes + chunk_size > self._config.max_total_request_bytes:
                return False, 429, "max_total_request_bytes_exceeded"
            self._total_request_bytes += chunk_size
            return True, 0, ""

    def check_response_content_length(self, content_length: int) -> tuple[bool, int, str]:
        if content_length > self._config.max_response_bytes:
            return False, 413, "max_response_bytes_exceeded"
        with self._lock:
            if self._total_response_bytes + content_length > self._config.max_total_response_bytes:
                return False, 429, "max_total_response_bytes_exceeded"
            return True, 0, ""

    def consume_response_bytes(
        self, chunk_len: int, current_resp_bytes: int
    ) -> tuple[bool, int, str]:
        if current_resp_bytes + chunk_len > self._config.max_response_bytes:
            return False, 413, "max_response_bytes_exceeded"
        with self._lock:
            if self._total_response_bytes + chunk_len > self._config.max_total_response_bytes:
                return False, 429, "max_total_response_bytes_exceeded"
            self._total_response_bytes += chunk_len
            return True, 0, ""


class _CordonUnixHTTPServer(socketserver.ThreadingUnixStreamServer):
    """Threading UDS HTTP server enforcing 0o600 socket permissions and bounded concurrency."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(
        self,
        socket_path: str,
        config: ProxyConfig,
        secrets_map: Mapping[str, str],
        token: str,
        audit_callback: AuditCallback | None,
    ) -> None:
        self.config = config
        self.routes_sorted: tuple[RouteRule, ...] = tuple(
            sorted(config.routes, key=lambda r: len(r.path_prefix), reverse=True)
        )
        self.secrets_map: dict[str, str] = dict(secrets_map)
        self.secret_strs, self.secret_bytes = _build_secret_variants(self.secrets_map)
        self.token = token
        self.budget = _BudgetTracker(config)
        self._audit_callback = audit_callback
        self._conn_sem = threading.BoundedSemaphore(config.max_concurrent_connections)
        super().__init__(socket_path, _ProxyRequestHandler)

    def server_bind(self) -> None:
        super().server_bind()
        os.chmod(self.server_address, 0o600)

    def emit_audit(self, event: ProxyAuditEvent) -> None:
        if self._audit_callback is None:
            return
        try:
            self._audit_callback(event)
        except Exception:
            pass

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            body = json.dumps(
                {"error": "too many concurrent connections", "code": "max_concurrent_connections_exceeded"}
            ).encode("utf-8")
            response = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            try:
                request.settimeout(2.0)
                request.sendall(response)
                try:
                    request.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                # Drain any already-queued inbound bytes without blocking so Linux
                # AF_UNIX close() does not trigger ECONNRESET before client reads 503.
                for _ in range(4):
                    try:
                        if not request.recv(65_536, socket.MSG_DONTWAIT):
                            break
                    except OSError:
                        break
            except OSError:
                pass
            finally:
                self.close_request(request)
            self.emit_audit(
                ProxyAuditEvent(
                    event_type="PROXY_BUDGET_EXCEEDED",
                    route=None,
                    method="-",
                    path="/",
                    status_code=503,
                    request_bytes=0,
                    response_bytes=0,
                    duration_ms=0,
                    blocked_reason="max_concurrent_connections_exceeded",
                )
            )
            return

        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Suppress tracebacks on disconnected/timed-out sandbox sockets.
        return


_HTTP_REASONS: dict[int, str] = {
    400: "Bad Request",
    403: "Forbidden",
    413: "Content Too Large",
    429: "Too Many Requests",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


class _ProxyRequestHandler(http.server.BaseHTTPRequestHandler):
    """Strict validating, credential-injecting, streaming HTTP/1.1 handler."""

    protocol_version = "HTTP/1.1"
    server: _CordonUnixHTTPServer  # type: ignore[assignment]

    def setup(self) -> None:
        self.request.settimeout(self.server.config.client_timeout_seconds)
        super().setup()

    def address_string(self) -> str:
        return "unix"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        reason = _HTTP_REASONS.get(code, "Error")
        msg = _scrub_str(message or reason, self.server.secret_strs)
        body = json.dumps({"error": msg}).encode("utf-8")
        try:
            self.send_response_only(code, reason)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def _send_json_error(
        self,
        status: int,
        message: str,
        *,
        event_type: Literal["PROXY_BLOCKED", "PROXY_BUDGET_EXCEEDED"],
        route: str | None,
        method: str,
        audit_path: str,
        blocked_reason: str,
        start_monotonic: float,
        request_bytes: int = 0,
        response_bytes: int = 0,
    ) -> None:
        reason = _HTTP_REASONS.get(status, "Error")
        safe_msg = _scrub_str(message, self.server.secret_strs)
        body = json.dumps({"error": safe_msg, "code": blocked_reason}).encode("utf-8")
        try:
            self.send_response_only(status, reason)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
        except OSError:
            pass
        duration_ms = int((time.monotonic() - start_monotonic) * 1000)
        self.server.emit_audit(
            ProxyAuditEvent(
                event_type=event_type,
                route=route,
                method=method,
                path=audit_path,
                status_code=status,
                request_bytes=request_bytes,
                response_bytes=response_bytes,
                duration_ms=duration_ms,
                blocked_reason=blocked_reason,
            )
        )

    def _verify_proxy_token(self) -> bool:
        expected = self.server.token
        header_tokens = self.headers.get_all("X-Cordon-Proxy-Token")
        if header_tokens is not None:
            if len(header_tokens) != 1:
                return False
            candidate = header_tokens[0].strip()
            return bool(candidate) and secrets.compare_digest(candidate, expected)

        auth_headers = self.headers.get_all("Authorization")
        if auth_headers is None or len(auth_headers) != 1:
            return False
        raw_auth = auth_headers[0].strip()
        parts = raw_auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        candidate = parts[1].strip()
        return bool(candidate) and secrets.compare_digest(candidate, expected)

    def _parse_framing_headers(self) -> tuple[str, int | None, str | None]:
        """Validate Content-Length / Transfer-Encoding headers against smuggling.

        Returns (mode, fixed_len, error_code) where mode is 'none', 'fixed', or 'chunked'.
        """
        cl_headers = self.headers.get_all("Content-Length") or []
        te_headers = self.headers.get_all("Transfer-Encoding") or []

        if len(cl_headers) > 1:
            return "", None, "duplicate_content_length"
        if cl_headers and te_headers:
            return "", None, "conflicting_framing_headers"

        if cl_headers:
            raw_cl = cl_headers[0].strip()
            if not _DIGITS_ONLY_RE.fullmatch(raw_cl):
                return "", None, "invalid_content_length"
            return "fixed", int(raw_cl), None

        if te_headers:
            if len(te_headers) != 1 or te_headers[0].strip().lower() != "chunked":
                return "", None, "unsupported_transfer_encoding"
            return "chunked", None, None

        return "none", None, None

    def _read_fixed_body(self, length: int) -> tuple[bytes | None, str | None]:
        if length == 0:
            return b"", None
        buf = bytearray()
        remaining = length
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(remaining, _READ_CHUNK_BYTES))
            except (TimeoutError, OSError):
                return None, "incomplete_request_body"
            if not chunk:
                return None, "incomplete_request_body"
            buf.extend(chunk)
            remaining -= len(chunk)
        return bytes(buf), None

    def _read_chunked_body(self) -> tuple[bytes | None, int, str | None]:
        """Read inbound Transfer-Encoding: chunked strictly under request byte caps."""
        buf = bytearray()
        reserved = 0
        try:
            while True:
                line = self.rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
                if not line or len(line) > _MAX_CHUNK_LINE_BYTES or not line.endswith(b"\n"):
                    return None, reserved, "invalid_chunked_encoding"
                raw_size = line.rstrip(b"\r\n").split(b";", 1)[0].strip()
                try:
                    size_str = raw_size.decode("ascii")
                except UnicodeDecodeError:
                    return None, reserved, "invalid_chunked_encoding"
                if not _HEX_RE.fullmatch(size_str):
                    return None, reserved, "invalid_chunked_encoding"
                chunk_size = int(size_str, 16)
                if chunk_size == 0:
                    # Consume optional trailer lines up to terminating CRLF.
                    for _ in range(_MAX_TRAILER_LINES + 1):
                        trailer = self.rfile.readline(8_192)
                        if not trailer:
                            break
                        if trailer in (b"\r\n", b"\n"):
                            return bytes(buf), reserved, None
                    return None, reserved, "invalid_chunked_encoding"

                ok, status, code = self.server.budget.reserve_chunked_request_bytes(
                    chunk_size, len(buf)
                )
                if not ok:
                    return None, reserved, f"BUDGET:{status}:{code}"
                reserved += chunk_size

                remaining = chunk_size
                while remaining > 0:
                    part = self.rfile.read(min(remaining, _READ_CHUNK_BYTES))
                    if not part:
                        return None, reserved, "incomplete_request_body"
                    buf.extend(part)
                    remaining -= len(part)

                crlf = self.rfile.readline(4)
                if crlf not in (b"\r\n", b"\n"):
                    return None, reserved, "invalid_chunked_encoding"
        except (TimeoutError, OSError):
            return None, reserved, "incomplete_request_body"

    def _build_upstream_headers(
        self,
        route: RouteRule,
        host_header: str,
        body_len: int,
        had_body_framing: bool,
    ) -> tuple[dict[str, str] | None, str | None]:
        connection_tokens: set[str] = set()
        for conn_val in self.headers.get_all("Connection") or []:
            for token in conn_val.split(","):
                t = token.strip().lower()
                if t:
                    connection_tokens.add(t)

        auth_header_lower = route.auth_header.lower()
        out: dict[str, str] = {"Host": host_header, "Connection": "close"}
        for key, value in self.headers.items():
            lower_key = key.lower()
            if (
                lower_key in _STRIP_INBOUND_HEADERS
                or lower_key in connection_tokens
                or lower_key.startswith("proxy-")
                or lower_key == auth_header_lower
            ):
                continue
            if "\r" in key or "\n" in key or "\x00" in key:
                return None, "invalid_request_header"
            if "\r" in value or "\n" in value or "\x00" in value:
                return None, "invalid_request_header"
            out[key] = value

        secret_val = self.server.secrets_map.get(route.name)
        if secret_val is not None:
            out[route.auth_header] = f"{route.auth_scheme} {secret_val}" if route.auth_scheme else secret_val

        if body_len > 0 or had_body_framing:
            out["Content-Length"] = str(body_len)
        return out, None

    def _match_route(self, path_only: str) -> RouteRule | None:
        for route in self.server.routes_sorted:
            if path_only == route.path_prefix or path_only.startswith(route.path_prefix + "/"):
                return route
        return None

    def handle_one_request(self) -> None:
        try:
            self.raw_requestline = self.rfile.readline(65_537)
            if len(self.raw_requestline) > 65_536:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.send_error(414, "Request-URI Too Long")
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            self.close_connection = True
            self._handle_proxy_request()
        except TimeoutError:
            self.close_connection = True
        except OSError:
            self.close_connection = True

    def _handle_proxy_request(self) -> None:
        start = time.monotonic()
        method = (self.command or "").upper()
        audit_path = _sanitize_audit_path(self.path, self.server.secret_strs)

        # 1. Disallow CONNECT outright
        if method == "CONNECT":
            self._send_json_error(
                403,
                "CONNECT tunneling is not allowed.",
                event_type="PROXY_BLOCKED",
                route=None,
                method=method,
                audit_path=audit_path,
                blocked_reason="connect_disallowed",
                start_monotonic=start,
            )
            return

        # 2. Target validation (origin-form, anti-traversal, anti-authority-confusion)
        path_only, raw_query, target_err = _validate_request_target(self.path)
        audit_path = _sanitize_audit_path(path_only or self.path, self.server.secret_strs)
        if target_err is not None:
            self._send_json_error(
                403,
                "Request target rejected by proxy policy.",
                event_type="PROXY_BLOCKED",
                route=None,
                method=method,
                audit_path=audit_path,
                blocked_reason=target_err,
                start_monotonic=start,
            )
            return

        # 3. Inbound framing / smuggling validation before reading body
        framing_mode, fixed_len, framing_err = self._parse_framing_headers()
        if framing_err is not None:
            self._send_json_error(
                400,
                "Invalid or conflicting request framing headers.",
                event_type="PROXY_BLOCKED",
                route=None,
                method=method,
                audit_path=audit_path,
                blocked_reason=framing_err,
                start_monotonic=start,
            )
            return

        # 4. Ephemeral per-run token authentication
        if not self._verify_proxy_token():
            self._send_json_error(
                403,
                "Missing or invalid proxy session token.",
                event_type="PROXY_BLOCKED",
                route=None,
                method=method,
                audit_path=audit_path,
                blocked_reason="invalid_proxy_token",
                start_monotonic=start,
            )
            return

        # 5. Route, method, and sub-path allowlist enforcement
        route = self._match_route(path_only)
        if route is None:
            self._send_json_error(
                403,
                "Route is not allowlisted.",
                event_type="PROXY_BLOCKED",
                route=None,
                method=method,
                audit_path=audit_path,
                blocked_reason="route_not_allowed",
                start_monotonic=start,
            )
            return

        if method not in route.allowed_methods:
            self._send_json_error(
                403,
                f"Method {method} is not allowed for route {route.name!r}.",
                event_type="PROXY_BLOCKED",
                route=route.name,
                method=method,
                audit_path=audit_path,
                blocked_reason="method_not_allowed",
                start_monotonic=start,
            )
            return

        remainder = path_only[len(route.path_prefix) :]
        subpath = remainder or "/"
        if not route.matches_subpath(subpath):
            self._send_json_error(
                403,
                "Path is not allowlisted for this route.",
                event_type="PROXY_BLOCKED",
                route=route.name,
                method=method,
                audit_path=audit_path,
                blocked_reason="subpath_not_allowed",
                start_monotonic=start,
            )
            return

        # 6. Atomic budget reservation & bounded body read
        reserve_len = fixed_len if framing_mode == "fixed" else None
        ok, err_status, err_code = self.server.budget.reserve_request(reserve_len)
        if not ok:
            self._send_json_error(
                err_status,
                "Proxy budget limit exceeded.",
                event_type="PROXY_BUDGET_EXCEEDED",
                route=route.name,
                method=method,
                audit_path=audit_path,
                blocked_reason=err_code,
                start_monotonic=start,
            )
            return

        req_body = b""
        if framing_mode == "fixed" and fixed_len is not None:
            body_or_none, body_err = self._read_fixed_body(fixed_len)
            if body_err is not None or body_or_none is None:
                self.server.budget.release_request_bytes(fixed_len)
                self._send_json_error(
                    400,
                    "Incomplete or timed-out request body.",
                    event_type="PROXY_BLOCKED",
                    route=route.name,
                    method=method,
                    audit_path=audit_path,
                    blocked_reason=body_err or "incomplete_request_body",
                    start_monotonic=start,
                )
                return
            req_body = body_or_none
        elif framing_mode == "chunked":
            body_or_none, reserved_bytes, body_err = self._read_chunked_body()
            if body_err is not None or body_or_none is None:
                self.server.budget.release_request_bytes(reserved_bytes)
                if body_err and body_err.startswith("BUDGET:"):
                    _, status_s, bcode = body_err.split(":", 2)
                    self._send_json_error(
                        int(status_s),
                        "Proxy request byte budget exceeded.",
                        event_type="PROXY_BUDGET_EXCEEDED",
                        route=route.name,
                        method=method,
                        audit_path=audit_path,
                        blocked_reason=bcode,
                        start_monotonic=start,
                    )
                else:
                    self._send_json_error(
                        400,
                        "Invalid chunked request body.",
                        event_type="PROXY_BLOCKED",
                        route=route.name,
                        method=method,
                        audit_path=audit_path,
                        blocked_reason=body_err or "invalid_chunked_encoding",
                        start_monotonic=start,
                    )
                return
            req_body = body_or_none

        req_bytes = len(req_body)

        # 7. DNS resolution, anti-SSRF check, and IP pinning
        parsed_upstream = urlsplit(route.upstream_base_url)
        scheme = parsed_upstream.scheme
        upstream_host = parsed_upstream.hostname
        assert upstream_host is not None
        explicit_port = parsed_upstream.port
        upstream_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

        pinned_ip, ssrf_err = _resolve_and_pin_ip(
            upstream_host, upstream_port, allow_private=route.allow_private_upstream
        )
        if ssrf_err is not None or pinned_ip is None:
            status = 502 if ssrf_err == "dns_resolution_failed" else 403
            self._send_json_error(
                status,
                "Upstream address rejected by proxy policy.",
                event_type="PROXY_BLOCKED",
                route=route.name,
                method=method,
                audit_path=audit_path,
                blocked_reason=ssrf_err or "private_upstream_ip",
                start_monotonic=start,
                request_bytes=req_bytes,
            )
            return

        # 8. Sanitize inbound headers & inject host secret
        host_header = _format_host_header(scheme, upstream_host, explicit_port)
        upstream_headers, hdr_err = self._build_upstream_headers(
            route,
            host_header,
            req_bytes,
            had_body_framing=(framing_mode != "none"),
        )
        if hdr_err is not None or upstream_headers is None:
            self._send_json_error(
                400,
                "Invalid request header.",
                event_type="PROXY_BLOCKED",
                route=route.name,
                method=method,
                audit_path=audit_path,
                blocked_reason=hdr_err or "invalid_request_header",
                start_monotonic=start,
                request_bytes=req_bytes,
            )
            return

        upstream_target = _join_upstream_path(parsed_upstream.path, remainder, raw_query)

        # 9. Connect to pinned IP, never follow redirects, stream & scrub response
        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(
                pinned_ip,
                upstream_port,
                server_hostname=upstream_host,
                timeout=self.server.config.upstream_timeout_seconds,
            )
        else:
            conn = _PinnedHTTPConnection(
                pinned_ip,
                upstream_port,
                timeout=self.server.config.upstream_timeout_seconds,
            )

        resp_bytes = 0
        try:
            conn.putrequest(method, upstream_target, skip_host=True, skip_accept_encoding=True)
            for k, v in upstream_headers.items():
                conn.putheader(k, v)
            conn.endheaders(message_body=req_body if req_body else None)
            resp = conn.getresponse()

            # Block all 3xx redirects — never issue a second request.
            if 300 <= resp.status <= 399:
                self._send_json_error(
                    403,
                    "Upstream redirect blocked by proxy policy.",
                    event_type="PROXY_BLOCKED",
                    route=route.name,
                    method=method,
                    audit_path=audit_path,
                    blocked_reason="upstream_redirect_blocked",
                    start_monotonic=start,
                    request_bytes=req_bytes,
                )
                return

            # Pre-check upstream Content-Length if present.
            resp_cl_raw = resp.getheader("Content-Length")
            if resp_cl_raw is not None:
                raw_cl_s = resp_cl_raw.strip()
                if _DIGITS_ONLY_RE.fullmatch(raw_cl_s):
                    ok_cl, cl_status, cl_code = self.server.budget.check_response_content_length(
                        int(raw_cl_s)
                    )
                    if not ok_cl:
                        self._send_json_error(
                            cl_status,
                            "Upstream response exceeds proxy byte budget.",
                            event_type="PROXY_BUDGET_EXCEEDED",
                            route=route.name,
                            method=method,
                            audit_path=audit_path,
                            blocked_reason=cl_code,
                            start_monotonic=start,
                            request_bytes=req_bytes,
                        )
                        return

            # Parse hop-by-hop response headers to strip.
            resp_conn_tokens: set[str] = set()
            for conn_val in resp.msg.get_all("Connection") or []:
                for tok in conn_val.split(","):
                    t = tok.strip().lower()
                    if t:
                        resp_conn_tokens.add(t)

            safe_reason = _scrub_str(resp.reason or "", self.server.secret_strs)
            bodyless = method == "HEAD" or resp.status in (204, 304) or (100 <= resp.status < 200)

            self.send_response_only(resp.status, safe_reason)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in _STRIP_RESPONSE_HEADERS or lk in resp_conn_tokens:
                    continue
                safe_v = _scrub_str(v, self.server.secret_strs)
                self.send_header(k, safe_v)
            if not bodyless:
                self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()

            if not bodyless:
                scrubber = _SecretStreamScrubber(self.server.secret_bytes)
                reader = getattr(resp, "read1", resp.read)
                while True:
                    chunk = reader(_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    ok_chunk, _, chunk_code = self.server.budget.consume_response_bytes(
                        len(chunk), resp_bytes
                    )
                    if not ok_chunk:
                        # Abort stream without emitting final 0\r\n\r\n terminator.
                        self.close_connection = True
                        duration_ms = int((time.monotonic() - start) * 1000)
                        self.server.emit_audit(
                            ProxyAuditEvent(
                                event_type="PROXY_BUDGET_EXCEEDED",
                                route=route.name,
                                method=method,
                                path=audit_path,
                                status_code=resp.status,
                                request_bytes=req_bytes,
                                response_bytes=resp_bytes,
                                duration_ms=duration_ms,
                                blocked_reason=chunk_code,
                            )
                        )
                        return
                    resp_bytes += len(chunk)
                    scrubbed = scrubber.feed(chunk)
                    if scrubbed:
                        self.wfile.write(f"{len(scrubbed):x}\r\n".encode("ascii"))
                        self.wfile.write(scrubbed)
                        self.wfile.write(b"\r\n")
                        self.wfile.flush()

                tail = scrubber.flush()
                if tail:
                    self.wfile.write(f"{len(tail):x}\r\n".encode("ascii"))
                    self.wfile.write(tail)
                    self.wfile.write(b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

            duration_ms = int((time.monotonic() - start) * 1000)
            self.server.emit_audit(
                ProxyAuditEvent(
                    event_type="PROXY_REQUEST",
                    route=route.name,
                    method=method,
                    path=audit_path,
                    status_code=resp.status,
                    request_bytes=req_bytes,
                    response_bytes=resp_bytes,
                    duration_ms=duration_ms,
                    blocked_reason=None,
                )
            )
        except TimeoutError:
            if resp_bytes == 0:
                self._send_json_error(
                    504,
                    "Upstream request timed out.",
                    event_type="PROXY_BLOCKED",
                    route=route.name,
                    method=method,
                    audit_path=audit_path,
                    blocked_reason="upstream_timeout",
                    start_monotonic=start,
                    request_bytes=req_bytes,
                )
            else:
                self.close_connection = True
        except (http.client.HTTPException, ssl.SSLError, OSError):
            if resp_bytes == 0:
                self._send_json_error(
                    502,
                    "Upstream connection failed.",
                    event_type="PROXY_BLOCKED",
                    route=route.name,
                    method=method,
                    audit_path=audit_path,
                    blocked_reason="upstream_error",
                    start_monotonic=start,
                    request_bytes=req_bytes,
                )
            else:
                self.close_connection = True
        finally:
            try:
                conn.close()
            except OSError:
                pass


class HostLLMProxy:
    """Manages lifecycle of the per-run host-side UDS HTTP proxy and socket directory."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        audit_callback: AuditCallback | None = None,
        host_env: Mapping[str, str] | None = None,
        base_dir: Path | str | None = None,
    ) -> None:
        if not isinstance(config, ProxyConfig):
            raise ProxyConfigError("config must be a ProxyConfig instance.")
        self.config = config
        self._audit_callback = audit_callback
        self._base_dir = Path(base_dir) if base_dir is not None else None
        self._secrets_map = config.resolve_secrets(host_env)
        self._token = secrets.token_urlsafe(32)
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._server: _CordonUnixHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._handle: ProxyHandle | None = None

    @property
    def handle(self) -> ProxyHandle | None:
        return self._handle

    def start(self) -> ProxyHandle:
        if self._handle is not None:
            return self._handle
        tmpdir = tempfile.TemporaryDirectory(
            prefix="cordon-proxy-",
            dir=str(self._base_dir) if self._base_dir is not None else None,
        )
        sock_dir = Path(tmpdir.name)
        os.chmod(sock_dir, 0o700)
        sock_path = sock_dir / "proxy.sock"
        try:
            server = _CordonUnixHTTPServer(
                str(sock_path),
                self.config,
                self._secrets_map,
                self._token,
                self._audit_callback,
            )
        except BaseException:
            tmpdir.cleanup()
            raise

        thread = threading.Thread(
            target=server.serve_forever,
            name="cordon-host-proxy",
            daemon=True,
        )
        thread.start()
        self._tmpdir = tmpdir
        self._server = server
        self._thread = thread
        self._handle = ProxyHandle(socket_path=sock_path, token=self._token)
        return self._handle

    def close(self) -> None:
        server = self._server
        thread = self._thread
        tmpdir = self._tmpdir
        self._server = None
        self._thread = None
        self._tmpdir = None
        self._handle = None

        if server is not None:
            try:
                server.shutdown()
            except OSError:
                pass
            try:
                server.server_close()
            except OSError:
                pass
        if thread is not None:
            thread.join(timeout=5.0)
        if tmpdir is not None:
            try:
                tmpdir.cleanup()
            except OSError:
                pass

    def __enter__(self) -> ProxyHandle:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


@contextmanager
def run_host_proxy(
    config: ProxyConfig,
    *,
    audit_callback: AuditCallback | None = None,
    host_env: Mapping[str, str] | None = None,
    base_dir: Path | str | None = None,
) -> Iterator[ProxyHandle]:
    """Context manager running HostLLMProxy with guaranteed shutdown and cleanup."""
    proxy = HostLLMProxy(
        config,
        audit_callback=audit_callback,
        host_env=host_env,
        base_dir=base_dir,
    )
    try:
        yield proxy.start()
    finally:
        proxy.close()
