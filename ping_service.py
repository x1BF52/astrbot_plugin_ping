"""Core local ping, DNS resolution, IP security filtering, geolocation, and formatting utilities."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import errno
import ipaddress
import locale
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import struct
import sys
import time
from typing import Any, Literal
from urllib.parse import urlsplit

import aiohttp

IpVersionMode = Literal["auto", "v4", "v6"]
PingBackendMode = Literal["auto", "builtin", "system"]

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

_GEO_CACHE_TTL_SECONDS = 600.0
_GEO_CACHE_MAX_SIZE = 256

_UNIX_LOSS_RE = re.compile(
    r"(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:packets?\s+)?received"
    r"(?:,\s*\+\d+\s+errors)?,\s*([\d.]+)%\s+packet\s+loss",
    re.IGNORECASE,
)
_WIN_EN_LOSS_RE = re.compile(
    r"Sent\s*=\s*(\d+)\s*,\s*Received\s*=\s*(\d+)\s*,\s*Lost\s*=\s*(\d+)\s*"
    r"\(\s*([\d.]+)%\s*loss\s*\)",
    re.IGNORECASE,
)
_WIN_ZH_LOSS_RE = re.compile(
    r"已发送\s*=\s*(\d+)\s*[,，]\s*已接收\s*=\s*(\d+)\s*[,，]\s*丢失\s*=\s*(\d+)\s*"
    r"\(\s*([\d.]+)%\s*丢失\s*\)"
)
_WIN_TW_LOSS_RE = re.compile(
    r"已傳送\s*=\s*(\d+)\s*[,，]\s*已收到\s*=\s*(\d+)\s*[,，]\s*已遺失\s*=\s*(\d+)\s*"
    r"\(\s*([\d.]+)%\s*遺失\s*\)"
)

_UNIX_RTT_RE = re.compile(
    r"(?:rtt|round-trip)\s+min/avg/max(?:/(?:mdev|stddev))?\s*=\s*"
    r"([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?\s*ms",
    re.IGNORECASE,
)
_WIN_EN_RTT_RE = re.compile(
    r"Minimum\s*=\s*([\d.]+)\s*ms\s*,\s*Maximum\s*=\s*([\d.]+)\s*ms\s*,\s*Average\s*=\s*([\d.]+)\s*ms",
    re.IGNORECASE,
)
_WIN_ZH_RTT_RE = re.compile(
    r"最短\s*=\s*([\d.]+)\s*ms\s*[,，]\s*最长\s*=\s*([\d.]+)\s*ms\s*[,，]\s*平均\s*=\s*([\d.]+)\s*ms",
    re.IGNORECASE,
)
_WIN_TW_RTT_RE = re.compile(
    r"最小值\s*=\s*([\d.]+)\s*ms\s*[,，]\s*最大值\s*=\s*([\d.]+)\s*ms\s*[,，]\s*平均\s*=\s*([\d.]+)\s*ms",
    re.IGNORECASE,
)

_PACKET_RTT_RE = re.compile(
    r"(?:time|时间|時間)\s*([=<])\s*([\d.]+)\s*ms",
    re.IGNORECASE,
)
_TTL_RE = re.compile(r"\b(?:ttl|hlim)\s*=\s*(\d+)", re.IGNORECASE)

_PERMISSION_ERR_HINTS = (
    "operation not permitted",
    "permission denied",
    "socket not permitted",
    "icmp open socket",
    "cap_net_raw",
)
_BAD_OPTION_HINTS = (
    "invalid option",
    "unrecognized option",
    "unknown option",
    "usage: ping",
    "busybox",
)
_UNREACHABLE_HINTS = (
    "network is unreachable",
    "no route to host",
    "cannot assign requested address",
    "transmit failed",
    "general failure",
    "传输失败",
    "一般故障",
    "无法访问目标主机",
    "无法访问目标网络",
)

_V4_FLAGS = frozenset({"-4", "--v4", "--ipv4", "v4", "ipv4"})
_V6_FLAGS = frozenset({"-6", "--v6", "--ipv6", "v6", "ipv6"})
_HELP_FLAGS = frozenset({"-h", "--help", "help", "帮助", "?"})
_COUNT_FLAGS = frozenset({"-c", "-n", "--count"})


@dataclass
class PingRequest:
    """Parsed user ping command parameters."""

    raw_target: str = ""
    host: str = ""
    ip_version: IpVersionMode = "auto"
    count: int = 4
    help_requested: bool = False


@dataclass
class IpGeoInfo:
    """Resolved IP geolocation and ISP metadata."""

    location: str = ""
    isp: str = ""
    asn: str = ""
    provider: str = ""

    def format_summary(self, *, use_markdown: bool = False) -> str:
        """Render a concise single-line geolocation description."""
        parts: list[str] = []
        if self.location:
            parts.append(self.location)
        net_parts: list[str] = []
        if self.isp:
            net_parts.append(self.isp)
        if self.asn and self.asn not in self.isp:
            net_parts.append(f"`{self.asn}`" if use_markdown else self.asn)
        if net_parts:
            if len(net_parts) == 2:
                parts.append(f"{net_parts[0]} ({net_parts[1]})")
            else:
                parts.append(net_parts[0])
        sep = " · " if use_markdown else " | "
        return sep.join(parts) if parts else "未知"


@dataclass
class PingResult:
    """Structured result for a local ping execution."""

    ok: bool
    status: str
    target: str
    resolved_ip: str = ""
    ip_version: str = ""
    other_ips: list[str] = field(default_factory=list)
    sent: int = 0
    received: int = 0
    lost: int = 0
    loss_pct: float = 100.0
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    mdev_ms: float | None = None
    ttl: int | None = None
    rtts_ms: list[float] = field(default_factory=list)
    geo: IpGeoInfo | None = None
    geo_failed: bool = False
    error_message: str = ""
    block_reason: str = ""


def parse_trigger_list(raw: Any) -> list[str]:
    """Normalize a list or comma/newline-separated string of command triggers."""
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


def normalize_target(raw: str) -> str:
    """Extract and sanitize a hostname or IP address from user input (including URLs)."""
    cleaned = raw.strip().strip("\"'`<>[]")
    if not cleaned:
        return ""

    # Preserve bracketed IPv6 syntax if original input had brackets with optional port
    raw_stripped = raw.strip().strip("\"'`<>")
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

    # Handle path/query pasted without scheme, e.g. example.com/path?x=1
    if "/" in raw_stripped and ":" not in raw_stripped.split("/", 1)[0]:
        raw_stripped = raw_stripped.split("/", 1)[0]
    elif "/" in raw_stripped:
        # Could be example.com:8080/path; strip path first
        head = raw_stripped.split("/", 1)[0]
        if head.count(":") == 1:
            raw_stripped = head

    # Strip host:port when there is exactly one colon and right side is a port number
    if raw_stripped.count(":") == 1:
        host_part, port_part = raw_stripped.rsplit(":", 1)
        if host_part and port_part.isdigit():
            raw_stripped = host_part

    return _validate_host_token(raw_stripped)


def _validate_host_token(token: str) -> str:
    """Verify host token has no control characters, whitespace, or leading dash."""
    host = token.strip()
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


def parse_ping_args(
    raw_args: str,
    *,
    default_count: int = 4,
    max_count: int = 10,
) -> tuple[PingRequest | None, str | None]:
    """Parse ping command arguments into a PingRequest or return an error message."""
    safe_default = max(1, min(default_count, max_count))
    text = (raw_args or "").strip()
    if not text:
        return PingRequest(count=safe_default, help_requested=True), None

    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()

    if not tokens:
        return PingRequest(count=safe_default, help_requested=True), None

    ip_version: IpVersionMode = "auto"
    count: int | None = None
    positionals: list[str] = []

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        low = tok.lower()

        if low in _HELP_FLAGS:
            return PingRequest(count=safe_default, help_requested=True), None

        if low in _V4_FLAGS:
            if ip_version == "v6":
                return None, "参数冲突：不能同时指定仅 IPv4 (-4) 和仅 IPv6 (-6)。"
            ip_version = "v4"
            idx += 1
            continue

        if low in _V6_FLAGS:
            if ip_version == "v4":
                return None, "参数冲突：不能同时指定仅 IPv4 (-4) 和仅 IPv6 (-6)。"
            ip_version = "v6"
            idx += 1
            continue

        if low in _COUNT_FLAGS:
            if idx + 1 >= len(tokens):
                return None, f"参数 `{tok}` 缺少次数数值，例如：`{tok} 4`。"
            parsed_count, err = _parse_count_value(tokens[idx + 1], max_count=max_count)
            if err:
                return None, err
            count = parsed_count
            idx += 2
            continue

        # Inline count forms: -c4, -n5, -c=4, --count=4, c=4
        inline_match = re.fullmatch(r"(?:-c|-n|--count|c)=?(\d+)", low)
        if inline_match:
            parsed_count, err = _parse_count_value(inline_match.group(1), max_count=max_count)
            if err:
                return None, err
            count = parsed_count
            idx += 1
            continue

        if tok.startswith("-"):
            return (
                None,
                f"不支持的参数：{tok}。可用参数：-4（仅 IPv4）、-6（仅 IPv6）、-c <次数>、--help。",
            )

        positionals.append(tok)
        idx += 1

    if not positionals:
        return None, "请提供要 Ping 的域名或 IP 地址，例如：/ping example.com"

    raw_target = ""
    if len(positionals) == 1:
        raw_target = positionals[0]
    elif len(positionals) == 2 and count is None:
        # Support shorthand `/ping example.com 5` or `/ping 5 example.com`
        first, second = positionals[0], positionals[1]
        if second.isdigit() and len(second) <= 4:
            parsed_count, err = _parse_count_value(second, max_count=max_count)
            if err:
                return None, err
            count = parsed_count
            raw_target = first
        elif first.isdigit() and len(first) <= 4:
            parsed_count, err = _parse_count_value(first, max_count=max_count)
            if err:
                return None, err
            count = parsed_count
            raw_target = second
        else:
            return None, f"参数过多或无法识别：{' '.join(positionals)}。请一次仅指定一个目标。"
    else:
        return None, f"参数过多：{' '.join(positionals)}。请一次仅指定一个目标。"

    host = normalize_target(raw_target)
    if not host:
        return None, f"无效的目标地址：{raw_target}"

    return (
        PingRequest(
            raw_target=raw_target,
            host=host,
            ip_version=ip_version,
            count=count if count is not None else safe_default,
            help_requested=False,
        ),
        None,
    )


def _parse_count_value(raw: str, *, max_count: int) -> tuple[int | None, str | None]:
    """Validate and convert a ping count argument."""
    try:
        value = int(raw)
    except ValueError:
        return None, f"Ping 次数必须是正整数（当前输入：{raw}）。"
    if value < 1 or value > max_count:
        return None, f"Ping 次数需在 1 ~ {max_count} 之间（当前输入：{value}）。"
    return value, None


def _is_whitelisted(
    target_host: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    allowed_targets: list[str],
) -> bool:
    """Check whether a hostname or IP matches any admin-configured whitelist entry."""
    host_low = target_host.strip().lower()
    for raw_entry in allowed_targets:
        entry = str(raw_entry or "").strip()
        if not entry:
            continue
        if host_low and entry.lower() == host_low:
            return True
        if ip_obj is not None:
            try:
                if "/" in entry:
                    if ip_obj in ipaddress.ip_network(entry, strict=False):
                        return True
                else:
                    if ip_obj == ipaddress.ip_address(entry):
                        return True
            except ValueError:
                continue
    return False


def is_blocked_local_hostname(
    host: str,
    *,
    block_local_ip: bool,
    allowed_targets: list[str] | None = None,
) -> str | None:
    """Return a block reason if the hostname itself is a known local/internal domain."""
    if not block_local_ip:
        return None
    allowed = allowed_targets or []
    if _is_whitelisted(host, None, allowed):
        return None

    low = host.strip().lower()
    if low in _LOCAL_HOSTNAMES:
        return "本地主机名 (localhost)"
    if any(low.endswith(suffix) for suffix in _LOCAL_HOSTNAME_SUFFIXES):
        return "本地/内网保留域名"
    return None


def _unwrap_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP string and unwrap IPv4-mapped IPv6 addresses to IPv4 for security checks."""
    # Strip IPv6 zone index if present before network comparisons
    base = ip_str.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(base)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def classify_blocked_ip(
    ip_str: str,
    *,
    block_local_ip: bool = True,
    extra_blocked_cidrs: list[str] | None = None,
    allowed_targets: list[str] | None = None,
    original_host: str = "",
) -> str | None:
    """Return a Chinese block reason if ip_str should be blocked, else None."""
    try:
        ip_obj = _unwrap_ip(ip_str)
    except ValueError:
        return "无效 IP 地址"

    # Extra explicit blocklist always applies first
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
    """Return True if ip_str is a global public IP suitable for external geolocation lookup."""
    return classify_blocked_ip(ip_str, block_local_ip=True) is None


def decode_process_output(raw: bytes) -> str:
    """Decode subprocess bytes cleanly across UTF-8, GBK/CP936, and platform locale."""
    if not raw:
        return ""
    encodings: list[str] = ["utf-8"]
    pref = locale.getpreferredencoding(False)
    if pref and pref.lower() not in {"utf-8", "utf8"}:
        encodings.append(pref)
    if sys.platform == "win32" and "gbk" not in {e.lower() for e in encodings}:
        encodings.append("gbk")

    for enc in encodings:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def build_ping_command(
    ip_str: str,
    *,
    is_ipv6: bool,
    count: int,
    timeout_seconds: int,
    platform_name: str | None = None,
    use_numeric_flag: bool = True,
    prefer_ping6: bool = False,
) -> list[str]:
    """Build a safe argument vector for the local system ping utility."""
    plat = platform_name or sys.platform
    safe_count = max(1, int(count))
    safe_timeout = max(1, int(timeout_seconds))

    if plat == "win32":
        ip_flag = "-6" if is_ipv6 else "-4"
        return [
            "ping",
            ip_flag,
            "-n",
            str(safe_count),
            "-w",
            str(safe_timeout * 1000),
            ip_str,
        ]

    if plat == "darwin":
        if is_ipv6:
            cmd = ["ping6"]
            if use_numeric_flag:
                cmd.append("-n")
            cmd.extend(["-c", str(safe_count), ip_str])
            return cmd
        cmd = ["ping"]
        if use_numeric_flag:
            cmd.append("-n")
        cmd.extend(["-c", str(safe_count), "-W", str(safe_timeout * 1000), ip_str])
        return cmd

    # Linux and other Unix-like systems
    if is_ipv6 and prefer_ping6:
        cmd = ["ping6"]
        if use_numeric_flag:
            cmd.append("-n")
        cmd.extend(["-c", str(safe_count), "-W", str(safe_timeout), ip_str])
        return cmd

    cmd = ["ping"]
    if use_numeric_flag:
        cmd.append("-n")
    cmd.append("-6" if is_ipv6 else "-4")
    cmd.extend(["-c", str(safe_count), "-W", str(safe_timeout), ip_str])
    return cmd


def parse_ping_output(
    stdout: str,
    stderr: str,
    *,
    sent_fallback: int,
    returncode: int | None = None,
) -> dict[str, Any]:
    """Parse cross-platform ping output into packet loss, RTT stats, TTL, and error status."""
    combined = f"{stdout}\n{stderr}".strip()
    combined_lower = combined.lower()

    if any(hint in combined_lower for hint in _PERMISSION_ERR_HINTS):
        return {
            "status": "permission_denied",
            "error_message": (
                "当前运行环境缺少 ICMP Ping 权限（常见于无 CAP_NET_RAW 权限的容器），"
                "请联系管理员调整容器权限或配置 net.ipv4.ping_group_range。"
            ),
        }

    rtts_ms: list[float] = []
    for match in _PACKET_RTT_RE.finditer(combined):
        op, val_str = match.group(1), match.group(2)
        try:
            val = float(val_str)
            if op == "<" and val == 1.0:
                val = 0.5
            rtts_ms.append(val)
        except ValueError:
            continue

    ttl: int | None = None
    ttl_match = _TTL_RE.search(combined)
    if ttl_match:
        try:
            ttl = int(ttl_match.group(1))
        except ValueError:
            ttl = None

    sent: int | None = None
    received: int | None = None
    lost: int | None = None
    loss_pct: float | None = None

    unix_loss = _UNIX_LOSS_RE.search(combined)
    if unix_loss:
        sent = int(unix_loss.group(1))
        received = int(unix_loss.group(2))
        lost = max(0, sent - received)
        loss_pct = float(unix_loss.group(3))
    else:
        for pattern in (_WIN_EN_LOSS_RE, _WIN_ZH_LOSS_RE, _WIN_TW_LOSS_RE):
            win_loss = pattern.search(combined)
            if win_loss:
                sent = int(win_loss.group(1))
                received = int(win_loss.group(2))
                lost = int(win_loss.group(3))
                loss_pct = float(win_loss.group(4))
                break

    if sent is None:
        # Check if command exited with an immediate network/routing error before sending packets
        if returncode not in (None, 0) and not rtts_ms:
            if any(hint in combined_lower for hint in _UNREACHABLE_HINTS):
                return {
                    "status": "error",
                    "error_message": f"网络不可达或路由失败：{_extract_short_error(combined)}",
                }
        sent = max(1, sent_fallback)
        received = len(rtts_ms)
        lost = max(0, sent - received)
        loss_pct = (lost / sent) * 100.0 if sent > 0 else 100.0

    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    mdev_ms: float | None = None

    unix_rtt = _UNIX_RTT_RE.search(combined)
    if unix_rtt:
        min_ms = float(unix_rtt.group(1))
        avg_ms = float(unix_rtt.group(2))
        max_ms = float(unix_rtt.group(3))
        if unix_rtt.group(4) is not None:
            mdev_ms = float(unix_rtt.group(4))
    else:
        for pattern in (_WIN_EN_RTT_RE, _WIN_ZH_RTT_RE, _WIN_TW_RTT_RE):
            win_rtt = pattern.search(combined)
            if win_rtt:
                min_ms = float(win_rtt.group(1))
                max_ms = float(win_rtt.group(2))
                avg_ms = float(win_rtt.group(3))
                break

    if min_ms is None and rtts_ms:
        min_ms = min(rtts_ms)
        max_ms = max(rtts_ms)
        avg_ms = sum(rtts_ms) / len(rtts_ms)

    if received == 0:
        if any(hint in combined_lower for hint in _UNREACHABLE_HINTS):
            return {
                "status": "timeout",
                "sent": sent,
                "received": 0,
                "lost": lost,
                "loss_pct": 100.0,
                "rtts_ms": [],
                "ttl": None,
                "error_message": f"目标网络不可达（{_extract_short_error(combined)}）",
            }
        status = "timeout"
    elif lost > 0:
        status = "partial_loss"
    else:
        status = "ok"

    return {
        "status": status,
        "sent": sent,
        "received": received,
        "lost": lost,
        "loss_pct": loss_pct,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "mdev_ms": mdev_ms,
        "ttl": ttl,
        "rtts_ms": rtts_ms,
        "error_message": "",
    }


def _extract_short_error(text: str) -> str:
    """Return the first meaningful non-empty diagnostic line from command output."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return "未知错误"


_ICMP_V4_ECHO_REQUEST = 8
_ICMP_V4_ECHO_REPLY = 0
_ICMP_V6_ECHO_REQUEST = 128
_ICMP_V6_ECHO_REPLY = 129
_ICMP_PAYLOAD_MAGIC = b"ASTP"
_BUILTIN_PING_INTERVAL_SECONDS = 0.25

_SOCKET_FALLBACK_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EPERM", None),
        getattr(errno, "EACCES", None),
        getattr(errno, "EPROTONOSUPPORT", None),
        getattr(errno, "ESOCKTNOSUPPORT", None),
        getattr(errno, "EAFNOSUPPORT", None),
        getattr(errno, "EINVAL", None),
        10013,  # WSAEACCES
        10043,  # WSAEPROTONOSUPPORT
        10044,  # WSAESOCKTNOSUPPORT
        10047,  # WSAEAFNOSUPPORT
    )
    if code is not None
)

_SOCKET_UNREACHABLE_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETDOWN", None),
        getattr(errno, "EHOSTDOWN", None),
        getattr(errno, "EADDRNOTAVAIL", None),
        10049,  # WSAEADDRNOTAVAIL
        10050,  # WSAENETDOWN
        10051,  # WSAENETUNREACH
        10064,  # WSAEHOSTDOWN
        10065,  # WSAEHOSTUNREACH
    )
    if code is not None
)


def _icmp_checksum(data: bytes) -> int:
    """Compute RFC 1071 16-bit one's complement checksum for ICMPv4 packets."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) + data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_icmp_echo_packet(
    *,
    is_ipv6: bool,
    ident: int,
    seq: int,
    payload: bytes,
) -> bytes:
    """Construct an ICMPv4 or ICMPv6 Echo Request packet."""
    icmp_type = _ICMP_V6_ECHO_REQUEST if is_ipv6 else _ICMP_V4_ECHO_REQUEST
    ident_16 = ident & 0xFFFF
    seq_16 = seq & 0xFFFF
    header = struct.pack("!BBHHH", icmp_type, 0, 0, ident_16, seq_16)
    if is_ipv6:
        # Per RFC 3542 Section 3.1, the OS kernel computes and fills the ICMPv6 checksum.
        return header + payload
    checksum = _icmp_checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, 0, checksum, ident_16, seq_16) + payload


def parse_icmp_echo_reply(
    data: bytes,
    *,
    is_ipv6: bool,
    expect_ident: int | None,
    expect_seq: int,
    expect_payload: bytes,
) -> tuple[bool, int | None]:
    """Validate an ICMP/ICMPv6 Echo Reply packet and return (matched, ttl)."""
    ttl: int | None = None
    if is_ipv6:
        icmp_part = data
        expected_type = _ICMP_V6_ECHO_REPLY
    else:
        expected_type = _ICMP_V4_ECHO_REPLY
        # Raw sockets (and macOS DGRAM ICMP sockets) prepend the IPv4 header (version nibble 4).
        # Linux DGRAM ICMP sockets strip the IPv4 header, so byte 0 is the ICMP type (0).
        if len(data) >= 28 and (data[0] >> 4) == 4 and data[9] == socket.IPPROTO_ICMP:
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or len(data) < ihl + 8:
                return False, None
            ttl = data[8]
            icmp_part = data[ihl:]
        else:
            icmp_part = data

    if len(icmp_part) < 8:
        return False, None
    icmp_type, icmp_code, _csum, reply_id, reply_seq = struct.unpack("!BBHHH", icmp_part[:8])
    if icmp_type != expected_type or icmp_code != 0:
        return False, None
    if reply_seq != (expect_seq & 0xFFFF):
        return False, None
    if expect_ident is not None and reply_id != (expect_ident & 0xFFFF):
        return False, None
    if icmp_part[8:] != expect_payload:
        return False, None
    return True, ttl


def _configure_ttl_ancillary(sock: socket.socket, *, is_ipv6: bool) -> None:
    """Enable kernel ancillary TTL/HopLimit metadata on ICMP sockets when supported."""
    try:
        if is_ipv6:
            opt = getattr(socket, "IPV6_RECVHOPLIMIT", None)
            if opt is not None:
                sock.setsockopt(socket.IPPROTO_IPV6, opt, 1)
        else:
            opt = getattr(socket, "IP_RECVTTL", 12 if sys.platform.startswith("linux") else None)
            if opt is not None:
                sock.setsockopt(socket.IPPROTO_IP, opt, 1)
    except OSError:
        pass


def _extract_ttl_from_ancdata(
    ancdata: list[tuple[int, int, bytes]],
    *,
    is_ipv6: bool,
) -> int | None:
    """Extract IPv4 TTL or IPv6 HopLimit from recvmsg ancillary control messages."""
    v4_ttl_types = {
        t
        for t in (
            getattr(socket, "IP_TTL", None),
            getattr(socket, "IP_RECVTTL", None),
            2,  # IP_TTL on Linux
            12,  # IP_RECVTTL on Linux
        )
        if t is not None
    }
    v6_hop_types = {
        t
        for t in (
            getattr(socket, "IPV6_HOPLIMIT", None),
            getattr(socket, "IPV6_RECVHOPLIMIT", None),
        )
        if t is not None
    }
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        matched = (
            (is_ipv6 and cmsg_level == socket.IPPROTO_IPV6 and cmsg_type in v6_hop_types)
            or (not is_ipv6 and cmsg_level == socket.IPPROTO_IP and cmsg_type in v4_ttl_types)
        )
        if not matched:
            continue
        if len(cmsg_data) >= 4:
            val = struct.unpack("=i", cmsg_data[:4])[0]
            if 0 < val <= 255:
                return int(val)
        elif len(cmsg_data) == 1:
            val = cmsg_data[0]
            if 0 < val <= 255:
                return int(val)
    return None


def _build_icmp_target_sockaddr(ip_str: str, *, is_ipv6: bool) -> tuple[Any, ...]:
    """Return the socket address tuple suitable for sendto() on ICMP/ICMPv6 sockets."""
    if is_ipv6 and "%" in ip_str:
        infos = socket.getaddrinfo(ip_str, 0, socket.AF_INET6, socket.SOCK_DGRAM)
        if infos:
            return infos[0][4]
    return (ip_str, 0)


def _sender_matches_target(
    sender_addr: Any,
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if the packet source address matches the expected target IP."""
    if not sender_addr or not isinstance(sender_addr, tuple):
        return False
    sender_host = str(sender_addr[0] or "").split("%", 1)[0]
    try:
        sender_ip = ipaddress.ip_address(sender_host)
    except ValueError:
        return False
    return sender_ip == target_ip


def _run_builtin_icmp_sync(
    ip_str: str,
    *,
    is_ipv6: bool,
    count: int,
    timeout_seconds: int,
    interval_seconds: float = _BUILTIN_PING_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Execute pure-Python ICMP/ICMPv6 Echo probes using DGRAM (unprivileged) or RAW sockets."""
    family = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    proto = socket.IPPROTO_ICMPV6 if is_ipv6 else socket.IPPROTO_ICMP
    target_ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
    target_sockaddr = _build_icmp_target_sockaddr(ip_str, is_ipv6=is_ipv6)

    ident = secrets.randbits(16)
    nonce = secrets.token_bytes(8)
    last_perm_error = ""

    # Try unprivileged ICMP datagram socket first (works in Docker/macOS/modern Linux without root),
    # then fall back to raw ICMP socket (works as root or with CAP_NET_RAW).
    for mode_name, sock_type in (("dgram", socket.SOCK_DGRAM), ("raw", socket.SOCK_RAW)):
        try:
            sock = socket.socket(family, sock_type, proto)
        except PermissionError as exc:
            last_perm_error = str(exc)
            continue
        except OSError as exc:
            if exc.errno in _SOCKET_FALLBACK_ERRNOS:
                last_perm_error = str(exc)
                continue
            return {
                "status": "error",
                "error_message": f"创建内置 ICMP 套接字失败：{exc}",
            }

        try:
            sock.setblocking(False)
            _configure_ttl_ancillary(sock, is_ipv6=is_ipv6)

            rtts_ms: list[float] = []
            ttl: int | None = None
            sent = 0
            retry_next_mode = False
            use_recvmsg = hasattr(sock, "recvmsg")

            for seq in range(1, count + 1):
                send_ts = time.perf_counter()
                # 56-byte standard ping payload with unique per-run nonce to isolate concurrent pings
                payload = (
                    _ICMP_PAYLOAD_MAGIC
                    + nonce
                    + struct.pack("!dI", send_ts, seq)
                    + b"0123456789abcdef" * 2
                )
                packet = build_icmp_echo_packet(
                    is_ipv6=is_ipv6,
                    ident=ident,
                    seq=seq,
                    payload=payload,
                )

                try:
                    sock.sendto(packet, target_sockaddr)
                except PermissionError as exc:
                    if seq == 1:
                        last_perm_error = str(exc)
                        retry_next_mode = True
                        break
                    return {
                        "status": "permission_denied",
                        "error_message": f"内置 ICMP 发送被拒绝：{exc}",
                    }
                except OSError as exc:
                    if seq == 1 and exc.errno in _SOCKET_FALLBACK_ERRNOS:
                        last_perm_error = str(exc)
                        retry_next_mode = True
                        break
                    if exc.errno in _SOCKET_UNREACHABLE_ERRNOS:
                        return {
                            "status": "error",
                            "sent": seq,
                            "received": len(rtts_ms),
                            "lost": seq - len(rtts_ms),
                            "loss_pct": 100.0 if not rtts_ms else round(((seq - len(rtts_ms)) / seq) * 100.0, 1),
                            "error_message": "目标网络或主机不可达，可能是当前主机未启用 IPv6 或无可用路由。",
                        }
                    return {
                        "status": "error",
                        "error_message": f"内置 ICMP 发送失败：{exc}",
                    }

                sent += 1
                deadline = send_ts + float(timeout_seconds)
                got_reply = False

                while True:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        break
                    try:
                        readable, _, _ = select.select([sock], [], [], remaining)
                    except OSError:
                        break
                    if not readable:
                        break

                    try:
                        ancdata: list[tuple[int, int, bytes]] = []
                        if use_recvmsg:
                            raw_data, ancdata, _flags, sender_addr = sock.recvmsg(4096, 1024)
                        else:
                            raw_data, sender_addr = sock.recvfrom(4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        break

                    recv_ts = time.perf_counter()
                    if not _sender_matches_target(sender_addr, target_ip_obj):
                        continue

                    matched, hdr_ttl = parse_icmp_echo_reply(
                        raw_data,
                        is_ipv6=is_ipv6,
                        expect_ident=ident if mode_name == "raw" else None,
                        expect_seq=seq,
                        expect_payload=payload,
                    )
                    if matched:
                        rtt_ms = max(0.01, round((recv_ts - send_ts) * 1000.0, 2))
                        rtts_ms.append(rtt_ms)
                        if ttl is None:
                            ttl = (
                                hdr_ttl
                                if hdr_ttl is not None
                                else _extract_ttl_from_ancdata(ancdata, is_ipv6=is_ipv6)
                            )
                        got_reply = True
                        break

                if seq < count and got_reply:
                    sleep_for = interval_seconds - (time.perf_counter() - send_ts)
                    if sleep_for > 0:
                        time.sleep(min(sleep_for, interval_seconds))

            if retry_next_mode:
                continue

            received = len(rtts_ms)
            lost = max(0, sent - received)
            loss_pct = round((lost / sent) * 100.0, 1) if sent > 0 else 100.0
            min_ms = min(rtts_ms) if rtts_ms else None
            max_ms = max(rtts_ms) if rtts_ms else None
            avg_ms = round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else None
            mdev_ms: float | None = None
            if len(rtts_ms) > 1 and avg_ms is not None:
                variance = sum((x - avg_ms) ** 2 for x in rtts_ms) / len(rtts_ms)
                mdev_ms = round(variance**0.5, 2)

            if received == 0:
                status = "timeout"
            elif lost > 0:
                status = "partial_loss"
            else:
                status = "ok"

            return {
                "status": status,
                "sent": sent,
                "received": received,
                "lost": lost,
                "loss_pct": loss_pct,
                "min_ms": min_ms,
                "avg_ms": avg_ms,
                "max_ms": max_ms,
                "mdev_ms": mdev_ms,
                "ttl": ttl,
                "rtts_ms": rtts_ms,
                "error_message": "",
            }
        finally:
            try:
                sock.close()
            except OSError:
                pass

    return {
        "status": "permission_denied",
        "error_message": (
            "当前运行环境无内置 ICMP 套接字权限（需开启 CAP_NET_RAW 或 "
            f"net.ipv4.ping_group_range）；底层错误：{last_perm_error or 'Operation not permitted'}"
        ),
    }


class PingService:
    """Async local ping and IP geolocation service."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter
        self._geo_cache: OrderedDict[str, tuple[float, IpGeoInfo]] = OrderedDict()

    async def execute_ping(
        self,
        request: PingRequest,
        *,
        timeout_seconds: int = 3,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        show_ip_location: bool = True,
        ip_geo_provider: str = "auto",
        ip_geo_timeout: int = 4,
        geo_proxy: str = "",
        ping_backend: PingBackendMode = "auto",
    ) -> PingResult:
        """Resolve target, enforce IP security checks, run local ping, and optionally query IP geo."""
        host = request.host
        extra_cidrs = extra_blocked_cidrs or []
        whitelist = allowed_targets or []

        # 1. Hostname-level local check before DNS
        host_block = is_blocked_local_hostname(
            host,
            block_local_ip=block_local_ip,
            allowed_targets=whitelist,
        )
        if host_block:
            return PingResult(
                ok=False,
                status="blocked",
                target=host,
                block_reason=host_block,
                error_message=f"目标属于禁止探测的本地/内网地址（{host_block}）",
            )

        # 2. Resolve DNS or validate literal IP
        resolved_ips, resolve_err = await self.resolve_target(
            host,
            ip_version=request.ip_version,
        )
        if resolve_err or not resolved_ips:
            return PingResult(
                ok=False,
                status="dns_failed",
                target=host,
                error_message=resolve_err or "DNS 解析失败：未找到可用的 IP 记录。",
            )

        # 3. Validate EVERY resolved IP against security rules to block DNS rebinding/multi-record bypass
        for ip_candidate in resolved_ips:
            block_reason = classify_blocked_ip(
                ip_candidate,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_cidrs,
                allowed_targets=whitelist,
                original_host=host,
            )
            if block_reason:
                return PingResult(
                    ok=False,
                    status="blocked",
                    target=host,
                    block_reason=block_reason,
                    error_message=f"目标解析到禁止探测的本地/内网或受限地址（{block_reason}）",
                )

        selected_ip = resolved_ips[0]
        other_ips = resolved_ips[1:5]
        ip_obj = ipaddress.ip_address(selected_ip.split("%", 1)[0])
        is_ipv6 = ip_obj.version == 6
        ip_version_label = "IPv6" if is_ipv6 else "IPv4"

        # 4. Run local ping and IP geolocation lookup concurrently
        ping_coro = self._run_ping_probe(
            selected_ip,
            is_ipv6=is_ipv6,
            count=request.count,
            timeout_seconds=timeout_seconds,
            ping_backend=ping_backend,
        )
        if show_ip_location:
            geo_coro = self.lookup_ip_location(
                selected_ip,
                provider=ip_geo_provider,
                timeout_seconds=ip_geo_timeout,
                proxy=geo_proxy,
            )
            ping_data, geo_outcome = await asyncio.gather(ping_coro, geo_coro)
            geo_info, geo_failed = geo_outcome
        else:
            ping_data = await ping_coro
            geo_info, geo_failed = None, False

        status = ping_data.get("status", "error")
        return PingResult(
            ok=status in {"ok", "partial_loss"},
            status=status,
            target=host,
            resolved_ip=selected_ip,
            ip_version=ip_version_label,
            other_ips=other_ips,
            sent=int(ping_data.get("sent", 0) or 0),
            received=int(ping_data.get("received", 0) or 0),
            lost=int(ping_data.get("lost", 0) or 0),
            loss_pct=float(ping_data.get("loss_pct", 100.0)),
            min_ms=ping_data.get("min_ms"),
            avg_ms=ping_data.get("avg_ms"),
            max_ms=ping_data.get("max_ms"),
            mdev_ms=ping_data.get("mdev_ms"),
            ttl=ping_data.get("ttl"),
            rtts_ms=list(ping_data.get("rtts_ms") or []),
            geo=geo_info,
            geo_failed=geo_failed,
            error_message=str(ping_data.get("error_message") or ""),
        )

    async def resolve_target(
        self,
        host: str,
        *,
        ip_version: IpVersionMode = "auto",
    ) -> tuple[list[str], str | None]:
        """Resolve a hostname or validate a literal IP according to the requested IP family."""
        # Check literal IP first so we can give clear family mismatch errors
        try:
            literal_ip = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if ip_version == "v4" and literal_ip.version != 4:
                return [], f"目标 {host} 是 IPv6 地址，无法使用仅 IPv4 (-4) 模式。"
            if ip_version == "v6" and literal_ip.version != 6:
                return [], f"目标 {host} 是 IPv4 地址，无法使用仅 IPv6 (-6) 模式。"
            return [str(literal_ip)], None

        # Convert IDN domains cleanly to punycode for socket.getaddrinfo
        lookup_host = host
        try:
            lookup_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return [], f"域名格式无效，无法进行 DNS 解析：{host}"

        family = socket.AF_UNSPEC
        if ip_version == "v4":
            family = socket.AF_INET
        elif ip_version == "v6":
            family = socket.AF_INET6

        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(lookup_host, None, family=family, type=socket.SOCK_STREAM),
                timeout=6.0,
            )
        except TimeoutError:
            return [], f"DNS 解析超时：无法在规定时间内解析 {host}。"
        except socket.gaierror:
            if ip_version == "v4":
                return [], f"DNS 解析失败：未找到 {host} 的 IPv4 (A) 记录或域名不存在。"
            if ip_version == "v6":
                return [], f"DNS 解析失败：未找到 {host} 的 IPv6 (AAAA) 记录或域名不存在。"
            return [], f"DNS 解析失败：无法解析域名 {host}。"
        except OSError as exc:
            return [], f"DNS 解析异常：{exc}"

        v4_ips: list[str] = []
        v6_ips: list[str] = []
        for info in infos:
            addr = info[4][0]
            if not addr:
                continue
            try:
                parsed = ipaddress.ip_address(addr.split("%", 1)[0])
                canonical = str(parsed)
            except ValueError:
                continue
            if parsed.version == 4 and canonical not in v4_ips:
                v4_ips.append(canonical)
            elif parsed.version == 6 and canonical not in v6_ips:
                v6_ips.append(canonical)

        if ip_version == "v4":
            resolved = v4_ips
        elif ip_version == "v6":
            resolved = v6_ips
        else:
            # Prefer IPv4 in auto mode for better compatibility on IPv4-only Docker/VPS hosts
            resolved = v4_ips + v6_ips

        if not resolved:
            return [], f"DNS 解析失败：未获取到 {host} 的有效 IP 地址。"
        return resolved, None

    async def _run_builtin_icmp(
        self,
        ip_str: str,
        *,
        is_ipv6: bool,
        count: int,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        """Run the pure-Python ICMP/ICMPv6 implementation in a worker thread."""
        overall_timeout = max(timeout_seconds * count + 6, 12)
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    _run_builtin_icmp_sync,
                    ip_str,
                    is_ipv6=is_ipv6,
                    count=count,
                    timeout_seconds=timeout_seconds,
                ),
                timeout=overall_timeout,
            )
        except TimeoutError:
            return {
                "status": "timeout",
                "sent": count,
                "received": 0,
                "lost": count,
                "loss_pct": 100.0,
                "error_message": f"内置 Ping 执行超过 {overall_timeout} 秒仍未返回。",
            }

    async def _run_ping_probe(
        self,
        ip_str: str,
        *,
        is_ipv6: bool,
        count: int,
        timeout_seconds: int,
        ping_backend: PingBackendMode = "auto",
    ) -> dict[str, Any]:
        """Dispatch ping execution to builtin pure-Python ICMP and/or system ping binary."""
        mode = (ping_backend or "auto").strip().lower()
        if mode == "builtin":
            return await self._run_builtin_icmp(
                ip_str,
                is_ipv6=is_ipv6,
                count=count,
                timeout_seconds=timeout_seconds,
            )
        if mode == "system":
            return await self._run_ping_subprocess(
                ip_str,
                is_ipv6=is_ipv6,
                count=count,
                timeout_seconds=timeout_seconds,
            )

        # Auto mode:
        # - On Windows, system ping.exe uses the native unprivileged IcmpSendEcho API.
        # - On Linux/macOS/Docker, prefer built-in pure-Python ICMP (zero external `ping` binary
        #   dependency), falling back to system `ping` when socket permissions are restricted.
        if sys.platform == "win32":
            sys_res = await self._run_ping_subprocess(
                ip_str,
                is_ipv6=is_ipv6,
                count=count,
                timeout_seconds=timeout_seconds,
            )
            if sys_res.get("status") not in {"tool_missing", "permission_denied"}:
                return sys_res
            return await self._run_builtin_icmp(
                ip_str,
                is_ipv6=is_ipv6,
                count=count,
                timeout_seconds=timeout_seconds,
            )

        builtin_res = await self._run_builtin_icmp(
            ip_str,
            is_ipv6=is_ipv6,
            count=count,
            timeout_seconds=timeout_seconds,
        )
        if builtin_res.get("status") != "permission_denied":
            return builtin_res

        sys_res = await self._run_ping_subprocess(
            ip_str,
            is_ipv6=is_ipv6,
            count=count,
            timeout_seconds=timeout_seconds,
        )
        if sys_res.get("status") != "tool_missing":
            return sys_res

        return {
            "status": "permission_denied",
            "error_message": (
                "内置 ICMP 探测无套接字权限，且系统未安装 `ping` 命令。"
                "如在 Docker 中运行，请授予 `CAP_NET_RAW` 权限（`--cap-add=NET_RAW`）"
                '或开启 `net.ipv4.ping_group_range="0 2147483647"`。'
            ),
        }

    async def _run_ping_subprocess(
        self,
        ip_str: str,
        *,
        is_ipv6: bool,
        count: int,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        """Execute the local OS ping binary asynchronously with fallback for BusyBox/ping6."""
        binary = "ping6" if (sys.platform == "darwin" and is_ipv6) else "ping"
        if not shutil.which(binary):
            if binary == "ping6" and shutil.which("ping"):
                binary = "ping"
            else:
                return {
                    "status": "tool_missing",
                    "error_message": (
                        f"系统未找到 `{binary}` 命令，请先安装 ping 工具"
                        "（Debian/Ubuntu/Alpine 容器通常需安装 iputils-ping）。"
                    ),
                }

        attempts: list[list[str]] = [
            build_ping_command(
                ip_str,
                is_ipv6=is_ipv6,
                count=count,
                timeout_seconds=timeout_seconds,
                use_numeric_flag=True,
                prefer_ping6=False,
            )
        ]
        if sys.platform != "win32":
            # BusyBox fallback without -n flag
            attempts.append(
                build_ping_command(
                    ip_str,
                    is_ipv6=is_ipv6,
                    count=count,
                    timeout_seconds=timeout_seconds,
                    use_numeric_flag=False,
                    prefer_ping6=False,
                )
            )
            if is_ipv6 and shutil.which("ping6") and sys.platform != "darwin":
                attempts.append(
                    build_ping_command(
                        ip_str,
                        is_ipv6=True,
                        count=count,
                        timeout_seconds=timeout_seconds,
                        use_numeric_flag=False,
                        prefer_ping6=True,
                    )
                )

        overall_timeout = max(timeout_seconds * count + 6, 12)
        env = os.environ.copy()
        if sys.platform != "win32":
            env["LC_ALL"] = "C"
            env["LANG"] = "C"

        last_stdout = ""
        last_stderr = ""
        last_rc: int | None = None

        for idx, cmd in enumerate(attempts):
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                )
            except FileNotFoundError:
                if idx + 1 < len(attempts):
                    continue
                return {
                    "status": "tool_missing",
                    "error_message": f"未找到可执行文件 `{cmd[0]}`。",
                }
            except PermissionError:
                return {
                    "status": "permission_denied",
                    "error_message": "当前运行环境无权限执行系统 ping 命令。",
                }
            except OSError as exc:
                return {
                    "status": "error",
                    "error_message": f"启动 ping 进程失败：{exc}",
                }

            try:
                raw_out, raw_err = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=overall_timeout,
                )
            except TimeoutError:
                try:
                    proc.kill()
                    await proc.wait()
                except ProcessLookupError:
                    pass
                return {
                    "status": "timeout",
                    "sent": count,
                    "received": 0,
                    "lost": count,
                    "loss_pct": 100.0,
                    "error_message": f"Ping 执行超过 {overall_timeout} 秒仍未返回，已强制中止。",
                }

            stdout = decode_process_output(raw_out)
            stderr = decode_process_output(raw_err)
            last_stdout, last_stderr, last_rc = stdout, stderr, proc.returncode

            err_low = f"{stdout}\n{stderr}".lower()
            if (
                proc.returncode != 0
                and idx + 1 < len(attempts)
                and any(hint in err_low for hint in _BAD_OPTION_HINTS)
            ):
                continue
            break

        return parse_ping_output(
            last_stdout,
            last_stderr,
            sent_fallback=count,
            returncode=last_rc,
        )

    async def lookup_ip_location(
        self,
        ip_str: str,
        *,
        provider: str = "auto",
        timeout_seconds: int = 4,
        proxy: str = "",
    ) -> tuple[IpGeoInfo | None, bool]:
        """Query geolocation/ISP info for an IP with in-memory TTL cache and provider fallback."""
        if not is_public_routable_ip(ip_str):
            return IpGeoInfo(location="本地/内网地址", provider="local"), False

        now = time.monotonic()
        cached = self._geo_cache.get(ip_str)
        if cached is not None:
            expires_at, info = cached
            if expires_at > now:
                self._geo_cache.move_to_end(ip_str)
                return info, False
            self._geo_cache.pop(ip_str, None)

        provider_norm = (provider or "auto").strip().lower()
        if provider_norm == "auto":
            chain = ("ip-api", "ipwho", "ipinfo")
        elif provider_norm in {"ip-api", "ipwho", "ipinfo"}:
            chain = (provider_norm,)
        else:
            chain = ("ip-api", "ipwho", "ipinfo")

        session = await self._get_session()
        req_timeout = aiohttp.ClientTimeout(total=max(1, int(timeout_seconds)))
        proxy_arg = proxy.strip() or None

        for name in chain:
            info = await self._query_single_geo_provider(
                session,
                name,
                ip_str,
                timeout=req_timeout,
                proxy=proxy_arg,
            )
            if info is not None:
                self._store_geo_cache(ip_str, info)
                return info, False

        return None, True

    def _store_geo_cache(self, ip_str: str, info: IpGeoInfo) -> None:
        self._geo_cache[ip_str] = (time.monotonic() + _GEO_CACHE_TTL_SECONDS, info)
        self._geo_cache.move_to_end(ip_str)
        while len(self._geo_cache) > _GEO_CACHE_MAX_SIZE:
            self._geo_cache.popitem(last=False)

    async def _query_single_geo_provider(
        self,
        session: aiohttp.ClientSession,
        provider: str,
        ip_str: str,
        *,
        timeout: aiohttp.ClientTimeout,
        proxy: str | None,
    ) -> IpGeoInfo | None:
        """Fetch and parse IP geolocation from one external JSON provider."""
        try:
            if provider == "ip-api":
                url = (
                    f"http://ip-api.com/json/{ip_str}"
                    "?lang=zh-CN&fields=status,country,regionName,city,isp,org,as"
                )
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or data.get("status") != "success":
                    return None
                location = _join_unique_geo(
                    data.get("country"),
                    data.get("regionName"),
                    data.get("city"),
                )
                isp = str(data.get("isp") or data.get("org") or "").strip()
                as_raw = str(data.get("as") or "").strip()
                asn = as_raw.split(" ", 1)[0] if as_raw.upper().startswith("AS") else ""
                if not location and not isp:
                    return None
                return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ip-api")

            if provider == "ipwho":
                url = f"https://ipwho.is/{ip_str}"
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or not data.get("success"):
                    return None
                location = _join_unique_geo(
                    data.get("country"),
                    data.get("region"),
                    data.get("city"),
                )
                conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
                isp = str(conn.get("isp") or conn.get("org") or "").strip()
                asn_val = conn.get("asn")
                asn = f"AS{asn_val}" if asn_val else ""
                if not location and not isp:
                    return None
                return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ipwho")

            if provider == "ipinfo":
                url = f"https://ipinfo.io/{ip_str}/json"
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or data.get("bogon") or data.get("error"):
                    return None
                location = _join_unique_geo(
                    data.get("country"),
                    data.get("region"),
                    data.get("city"),
                )
                org_raw = str(data.get("org") or "").strip()
                asn = ""
                isp = org_raw
                if org_raw.upper().startswith("AS"):
                    parts = org_raw.split(" ", 1)
                    asn = parts[0]
                    isp = parts[1].strip() if len(parts) > 1 else ""
                if not location and not isp and not asn:
                    return None
                return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ipinfo")
        except Exception:
            return None
        return None


def _join_unique_geo(*parts: Any) -> str:
    """Join country/region/city strings while removing empty or duplicate segments."""
    cleaned: list[str] = []
    for part in parts:
        val = str(part or "").strip()
        if val and val not in cleaned:
            cleaned.append(val)
    return " ".join(cleaned)


def _fmt_ms(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.1f} ms" if val < 100 else f"{val:.0f} ms"


def format_ping_result(
    result: PingResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
    show_resolved_ip_list: bool = False,
    show_per_packet_rtt: bool = False,
) -> str:
    """Render a PingResult in either Markdown or clean plain-text format."""
    if result.status == "blocked":
        if use_markdown:
            return (
                f"**Ping 已拦截**：`{result.target}`\n"
                f"- **原因**：{result.error_message}"
            )
        return (
            f"Ping 已拦截：{result.target}\n"
            f"原因：{result.error_message}"
        )

    if result.status in {"dns_failed", "permission_denied", "tool_missing", "error"}:
        if use_markdown:
            lines = [f"**Ping 失败**：`{result.target}`"]
            if result.resolved_ip:
                lines.append(f"- **解析 IP**：`{result.resolved_ip}` ({result.ip_version})")
            lines.append(f"- **原因**：{result.error_message}")
            return "\n".join(lines)
        lines = [f"Ping 失败：{result.target}"]
        if result.resolved_ip:
            lines.append(f"解析 IP：{result.resolved_ip} ({result.ip_version})")
        lines.append(f"原因：{result.error_message}")
        return "\n".join(lines)

    title_map = {
        "ok": "Ping 结果",
        "partial_loss": "Ping 结果（部分丢包）",
        "timeout": "Ping 超时",
    }
    title = title_map.get(result.status, "Ping 结果")

    if use_markdown:
        lines = [f"**{title}**：`{result.target}`"]
        lines.append(f"- **解析 IP**：`{result.resolved_ip}` ({result.ip_version})")
        if show_resolved_ip_list and result.other_ips:
            others = "、".join(f"`{ip}`" for ip in result.other_ips)
            lines.append(f"- **其他解析 IP**：{others}")
        if show_ip_location:
            if result.geo is not None:
                lines.append(f"- **IP 位置**：{result.geo.format_summary(use_markdown=True)}")
            elif result.geo_failed:
                lines.append("- **IP 位置**：查询失败或超时")
        lines.append(
            f"- **发包统计**：发送 `{result.sent}` / 接收 `{result.received}` / "
            f"丢失 `{result.lost}`（丢包率 `{result.loss_pct:.1f}%`）"
        )
        if result.received > 0 and result.avg_ms is not None:
            rtt_line = (
                f"- **往返延迟**：最小 `{_fmt_ms(result.min_ms)}` / "
                f"平均 `{_fmt_ms(result.avg_ms)}` / 最大 `{_fmt_ms(result.max_ms)}`"
            )
            if result.ttl is not None:
                rtt_line += f"（TTL `{result.ttl}`）"
            lines.append(rtt_line)
            if show_per_packet_rtt and result.rtts_ms:
                detail = ", ".join(f"`{_fmt_ms(v)}`" for v in result.rtts_ms)
                lines.append(f"- **逐包延迟**：{detail}")
        else:
            reason = result.error_message or "全部请求超时（目标可能禁 Ping 或网络不可达）"
            lines.append(f"- **状态**：{reason}")
        return "\n".join(lines)

    lines = [f"{title}：{result.target}"]
    lines.append(f"解析 IP：{result.resolved_ip} ({result.ip_version})")
    if show_resolved_ip_list and result.other_ips:
        lines.append(f"其他解析 IP：{', '.join(result.other_ips)}")
    if show_ip_location:
        if result.geo is not None:
            lines.append(f"IP 位置：{result.geo.format_summary(use_markdown=False)}")
        elif result.geo_failed:
            lines.append("IP 位置：查询失败或超时")
    lines.append(
        f"发包统计：发送 {result.sent} / 接收 {result.received} / "
        f"丢失 {result.lost}（丢包率 {result.loss_pct:.1f}%）"
    )
    if result.received > 0 and result.avg_ms is not None:
        rtt_line = (
            f"往返延迟：最小 {_fmt_ms(result.min_ms)} / "
            f"平均 {_fmt_ms(result.avg_ms)} / 最大 {_fmt_ms(result.max_ms)}"
        )
        if result.ttl is not None:
            rtt_line += f"（TTL {result.ttl}）"
        lines.append(rtt_line)
        if show_per_packet_rtt and result.rtts_ms:
            detail = ", ".join(_fmt_ms(v) for v in result.rtts_ms)
            lines.append(f"逐包延迟：{detail}")
    else:
        reason = result.error_message or "全部请求超时（目标可能禁 Ping 或网络不可达）"
        lines.append(f"状态：{reason}")
    return "\n".join(lines)


def format_help_message(
    primary_cmd: str,
    *,
    default_count: int = 4,
    max_count: int = 10,
    use_markdown: bool = False,
) -> str:
    """Format usage instructions reflecting the currently configured trigger command."""
    cmd = primary_cmd.strip() or "/ping"
    if use_markdown:
        return (
            f"**本地 Ping 插件用法**\n"
            f"- `{cmd} <域名或IP>`：默认 Ping `{default_count}` 次\n"
            f"- `{cmd} -4 <目标>` / `{cmd} v4 <目标>`：仅解析并 Ping IPv4 地址\n"
            f"- `{cmd} -6 <目标>` / `{cmd} v6 <目标>`：仅解析并 Ping IPv6 地址\n"
            f"- `{cmd} -c <次数> <目标>`（或 `{cmd} <目标> <次数>`）：指定次数（范围 `1 ~ {max_count}`）\n"
            f"- 示例：`{cmd} -4 -c 5 example.com`"
        )
    return (
        f"本地 Ping 插件用法：\n"
        f"  {cmd} <域名或IP>  默认 Ping {default_count} 次\n"
        f"  {cmd} -4 <目标> / {cmd} v4 <目标>  仅解析并 Ping IPv4 地址\n"
        f"  {cmd} -6 <目标> / {cmd} v6 <目标>  仅解析并 Ping IPv6 地址\n"
        f"  {cmd} -c <次数> <目标>（或 {cmd} <目标> <次数>）  指定次数（1 ~ {max_count}）\n"
        f"示例：{cmd} -4 -c 5 example.com"
    )
