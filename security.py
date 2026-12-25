"""Target normalization and local/private/reserved IP security filtering."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

_LOCAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
    }
)
_LOCAL_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def parse_trigger_list(raw: Any) -> list[str]:
    """Normalize a list or comma/newline-separated string into unique non-empty tokens."""
    items: list[str] = []
    if isinstance(raw, list | tuple | set):
        sources = [str(item) for item in raw]
    elif isinstance(raw, str):
        sources = re.split(r"[\n,，]+", raw)
    else:
        return []

    for src in sources:
        token = src.strip()
        if token and token not in items:
            items.append(token)
    return items


def strip_ip_zone(ip_str: str) -> str:
    """Strip an IPv6 zone identifier (e.g. 'fe80::1%eth0' -> 'fe80::1')."""
    return ip_str.split("%", 1)[0].strip()


def _clean_chat_token(raw: str) -> str:
    """Strip surrounding chat quotes/brackets and trailing CJK punctuation."""
    cleaned = raw.strip().strip("\"'`<>（）【】").rstrip("，。！？；、")
    if "：" in cleaned and "://" not in cleaned and not cleaned.startswith("["):
        head, tail = cleaned.rsplit("：", 1)
        if head and tail.isascii() and tail.isdigit():
            cleaned = f"{head}:{tail}"
    return cleaned


def normalize_target(raw: str) -> str:
    """Extract and sanitize a hostname or IP address from user input (including URLs)."""
    raw_stripped = _clean_chat_token(raw)
    if not raw_stripped:
        return ""

    # Preserve bracketed IPv6 syntax with optional port, e.g. [2606:4700:4700::1111]:443
    if raw_stripped.startswith("["):
        end_idx = raw_stripped.find("]")
        if end_idx > 1:
            candidate = raw_stripped[1:end_idx].strip()
            return _validate_host_token(candidate)

    if "://" in raw_stripped:
        try:
            parsed = urlsplit(raw_stripped)
            if parsed.hostname:
                return _validate_host_token(parsed.hostname)
        except ValueError:
            return ""

    # Handle path/query pasted without scheme, e.g. example.com/path or example.com:8080/path
    if "/" in raw_stripped:
        head = raw_stripped.split("/", 1)[0]
        if ":" not in head or head.count(":") == 1:
            raw_stripped = head

    # Strip host:port when there is a single colon and right side is a numeric port
    if raw_stripped.count(":") == 1:
        host_part, port_part = raw_stripped.rsplit(":", 1)
        if host_part and port_part.isdigit():
            raw_stripped = host_part

    return _validate_host_token(raw_stripped)


def extract_host_and_port(
    raw: str,
    *,
    infer_scheme_port: bool = True,
) -> tuple[str, int | None, str | None]:
    """Extract (host, port, error) from host, host:port, [ipv6]:port, or URL input."""
    raw_stripped = _clean_chat_token(raw)
    if not raw_stripped:
        return "", None, None

    extracted_port: int | None = None

    if raw_stripped.startswith("["):
        end_idx = raw_stripped.find("]")
        if end_idx > 1:
            candidate = raw_stripped[1:end_idx].strip()
            tail = raw_stripped[end_idx + 1 :].split("/", 1)[0].strip()
            if tail:
                if not tail.startswith(":") or not (tail[1:].isascii() and tail[1:].isdigit()):
                    return "", None, f"无效的端口格式：{raw}"
                port_val = int(tail[1:])
                if not (1 <= port_val <= 65535):
                    return "", None, f"端口号超出有效范围 (1 ~ 65535)：{port_val}"
                extracted_port = port_val
            return _validate_host_token(candidate), extracted_port, None

    if "://" in raw_stripped:
        try:
            parsed = urlsplit(raw_stripped)
            if not parsed.hostname:
                return "", None, None
            port_val = parsed.port
            if port_val is not None:
                if not (1 <= port_val <= 65535):
                    return "", None, f"端口号超出有效范围 (1 ~ 65535)：{port_val}"
                extracted_port = port_val
            elif infer_scheme_port:
                scheme = (parsed.scheme or "").lower()
                if scheme == "https":
                    extracted_port = 443
                elif scheme == "http":
                    extracted_port = 80
            return _validate_host_token(parsed.hostname), extracted_port, None
        except ValueError:
            return "", None, f"无效的地址或端口：{raw}"

    if "/" in raw_stripped:
        head = raw_stripped.split("/", 1)[0]
        if ":" not in head or head.count(":") == 1:
            raw_stripped = head

    if raw_stripped.count(":") == 1:
        host_part, port_part = raw_stripped.rsplit(":", 1)
        if host_part and port_part.isdigit():
            port_val = int(port_part)
            if not (1 <= port_val <= 65535):
                return "", None, f"端口号超出有效范围 (1 ~ 65535)：{port_val}"
            return _validate_host_token(host_part), port_val, None

    return _validate_host_token(raw_stripped), None, None


def _validate_host_token(token: str) -> str:
    """Verify host token has no control chars, shell metacharacters, or leading dashes."""
    host = token.strip().strip("[]")
    if not host or len(host) > 253:
        return ""
    if host.startswith("-"):
        return ""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        return ""
    if any(ch in host for ch in ("/", "\\", "@", "?", "#", ";", "&", "|", "$", "`")):
        return ""
    if host.endswith(".") and host != ".":
        host = host[:-1]
    return host


def _is_whitelisted(
    host: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    allowed_targets: list[str],
) -> bool:
    """Return True if the host or resolved IP matches an admin-configured whitelist entry."""
    host_low = host.strip().lower().rstrip(".")
    for raw_entry in allowed_targets:
        entry = str(raw_entry or "").strip().lower().rstrip(".")
        if not entry:
            continue
        if host_low and entry == host_low:
            return True
        if ip_obj is not None:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ip_obj.version == net.version and ip_obj in net:
                    return True
            except ValueError:
                continue
    return False


def is_blocked_local_hostname(
    host: str,
    *,
    block_local_ip: bool = True,
    allowed_targets: list[str] | None = None,
) -> str | None:
    """Block well-known local hostnames before DNS lookup when local IP protection is enabled."""
    if not block_local_ip:
        return None
    low = host.strip().lower().rstrip(".")
    if _is_whitelisted(low, None, allowed_targets or []):
        return None
    if low in _LOCAL_HOSTNAMES:
        return "本地回环主机名 (localhost)"
    for suffix in _LOCAL_HOSTNAME_SUFFIXES:
        if low.endswith(suffix):
            return f"本地域名后缀 ({suffix})"
    return None


_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")


def unwrap_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP address and unwrap IPv4-mapped, NAT64, 6to4, Teredo, and IPv4-compatible IPv6."""
    ip_obj = ipaddress.ip_address(strip_ip_zone(ip_str))
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        if ip_obj.sixtofour is not None:
            return ip_obj.sixtofour
        if ip_obj.teredo is not None:
            return ip_obj.teredo[1]
        if ip_obj in _NAT64_WELL_KNOWN:
            return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        if ip_obj in _IPV4_COMPAT_NET and not ip_obj.is_unspecified and not ip_obj.is_loopback:
            return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
    return ip_obj


def classify_blocked_ip(
    ip_str: str,
    *,
    block_local_ip: bool = True,
    extra_blocked_cidrs: list[str] | None = None,
    allowed_targets: list[str] | None = None,
    original_host: str = "",
) -> str | None:
    """Return a block reason if ip_str violates local/private/reserved or custom CIDR policies."""
    try:
        ip_obj = unwrap_ip(ip_str)
    except ValueError:
        return "无效 IP 地址"

    # Explicit admin blocklist always applies first
    for raw_cidr in extra_blocked_cidrs or []:
        entry = str(raw_cidr or "").strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if ip_obj.version == net.version and ip_obj in net:
                return f"自定义禁止网段 ({net})"
        except ValueError:
            continue

    if not block_local_ip:
        return None

    if _is_whitelisted(original_host, ip_obj, allowed_targets or []):
        return None

    if ip_obj.is_loopback:
        return "回环地址 (Loopback)"
    if ip_obj.is_unspecified:
        return "未指定地址 (Unspecified)"
    if ip_obj.is_link_local:
        return "链路本地地址 (Link-Local / 云元数据网段)"
    if ip_obj.is_multicast:
        return "组播地址 (Multicast)"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return "共享地址空间 (CGNAT 100.64.0.0/10)"
    if ip_obj.is_private:
        return "私有内网地址 (Private)"
    if ip_obj.is_reserved:
        return "保留地址 (Reserved)"
    if not ip_obj.is_global:
        return "非公网/特殊保留地址 (Non-Global)"

    return None


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True if ip_str is a global public IP suitable for external lookups."""
    return classify_blocked_ip(ip_str, block_local_ip=True) is None
