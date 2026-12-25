"""Pure-Python DNS resolution supporting system DNS, UDP/TCP DNS (RFC 1035), and DoH (RFC 8484)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import ipaddress
import re
import secrets
import socket
import struct
import time
from typing import Any, Literal
from urllib.parse import urlsplit

import aiohttp

from .security import classify_blocked_ip, is_blocked_local_hostname, strip_ip_zone

IpVersionMode = Literal["auto", "v4", "v6"]
DnsTransport = Literal["system", "udp", "tcp", "doh"]

_QTYPE_A = 1
_QTYPE_NS = 2
_QTYPE_CNAME = 5
_QTYPE_PTR = 12
_QTYPE_MX = 15
_QTYPE_TXT = 16
_QTYPE_AAAA = 28
_QCLASS_IN = 1

DNS_RECORD_TYPES: dict[str, int] = {
    "A": _QTYPE_A,
    "AAAA": _QTYPE_AAAA,
    "CNAME": _QTYPE_CNAME,
    "MX": _QTYPE_MX,
    "TXT": _QTYPE_TXT,
    "NS": _QTYPE_NS,
    "PTR": _QTYPE_PTR,
}
_QTYPE_NAMES: dict[int, str] = {v: k for k, v in DNS_RECORD_TYPES.items()}

DEFAULT_MULTI_DNS_PRESETS: tuple[str, ...] = (
    "system",
    "alidns",
    "dnspod",
    "cloudflare",
    "google",
)
ALL_MULTI_DNS_PRESETS: tuple[str, ...] = (
    "alidns",
    "dnspod",
    "114",
    "cloudflare",
    "google",
    "quad9",
)
_MULTI_DNS_ALL_ALIASES = frozenset({"all", "multi", "全部", "多dns"})
_RCODE_LABELS = {
    1: "格式错误 (FORMERR)",
    2: "服务器失败 (SERVFAIL)",
    3: "域名不存在 (NXDOMAIN)",
    4: "不支持的查询类型 (NOTIMP)",
    5: "服务器拒绝查询 (REFUSED)",
}

# Built-in presets for WebUI config dropdown and per-command shorthand (-d ali, @cf, etc.)
DNS_PRESETS: dict[str, tuple[str, str]] = {
    "system": ("系统默认 DNS", "system"),
    "alidns": ("阿里 DNS (223.5.5.5)", "223.5.5.5"),
    "dnspod": ("腾讯 DNSPod (119.29.29.29)", "119.29.29.29"),
    "114": ("114 DNS (114.114.114.114)", "114.114.114.114"),
    "cloudflare": ("Cloudflare (1.1.1.1)", "1.1.1.1"),
    "google": ("Google (8.8.8.8)", "8.8.8.8"),
    "quad9": ("Quad9 (9.9.9.9)", "9.9.9.9"),
    "alidoh": ("阿里 DoH", "https://dns.alidns.com/dns-query"),
    "dnspod_doh": ("腾讯 DoH", "https://doh.pub/dns-query"),
    "cfdoh": ("Cloudflare DoH", "https://cloudflare-dns.com/dns-query"),
    "googledoh": ("Google DoH", "https://dns.google/dns-query"),
}

DNS_ALIASES: dict[str, str] = {
    "sys": "system",
    "default": "system",
    "local": "system",
    "系统": "system",
    "ali": "alidns",
    "aliyun": "alidns",
    "阿里": "alidns",
    "tx": "dnspod",
    "tencent": "dnspod",
    "腾讯": "dnspod",
    "114dns": "114",
    "cf": "cloudflare",
    "gg": "google",
    "q9": "quad9",
    "ali-doh": "alidoh",
    "txdoh": "dnspod_doh",
    "tx-doh": "dnspod_doh",
    "cf-doh": "cfdoh",
    "google-doh": "googledoh",
}


@dataclass(frozen=True)
class DnsServerSpec:
    """Normalized DNS server specification."""

    transport: DnsTransport
    host: str = ""
    port: int = 53
    doh_url: str = ""
    label: str = "系统默认 DNS"
    is_custom: bool = False


@dataclass(frozen=True)
class DnsRecord:
    """Single decoded DNS resource record."""

    rtype: str
    value: str
    ttl: int | None = None


@dataclass
class DnsServerQueryResult:
    """Aggregated multi-attempt DNS query outcome for one DNS server."""

    server_label: str
    ok: bool
    attempts: int = 1
    successes: int = 0
    records: list[DnsRecord] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    rtts_ms: list[float] = field(default_factory=list)
    result_varied: bool = False
    error_message: str = ""


def parse_multi_dns_specs(
    raw_items: list[str] | tuple[str, ...],
    *,
    max_servers: int = 8,
) -> tuple[list[DnsServerSpec], str | None]:
    """Parse one or more DNS specs (supporting commas and 'all' preset) into unique DnsServerSpec list."""
    tokens: list[str] = []
    for item in raw_items:
        for part in re.split(r"[,，]+", str(item or "").strip()):
            tok = part.strip()
            if not tok:
                continue
            if tok.lower() in _MULTI_DNS_ALL_ALIASES:
                tokens.extend(ALL_MULTI_DNS_PRESETS)
            else:
                tokens.append(tok)

    if not tokens:
        return [], "未指定有效的 DNS 服务器。"

    specs: list[DnsServerSpec] = []
    seen_keys: set[tuple[str, str, int, str]] = set()
    for tok in tokens:
        spec, err = parse_dns_spec(tok)
        if err or spec is None:
            return [], err or f"无效的 DNS 服务器：{tok}"
        key = (spec.transport, spec.host, spec.port, spec.doh_url)
        if key not in seen_keys:
            seen_keys.add(key)
            specs.append(spec)

    if len(specs) > max_servers:
        return [], f"单次最多同时查询 {max_servers} 个 DNS 服务器（当前指定了 {len(specs)} 个）。"

    return specs, None


def resolve_dns_preset(preset: str, custom_value: str = "") -> str:
    """Resolve WebUI preset + custom field into a single DNS specification string."""
    key = (preset or "system").strip().lower()
    if key == "custom":
        return (custom_value or "").strip() or "system"
    if key in DNS_PRESETS:
        return DNS_PRESETS[key][1]
    return key


def parse_dns_spec(raw: str | None) -> tuple[DnsServerSpec | None, str | None]:
    """Parse a DNS preset alias, IP[:port], udp://, tcp://, or https:// DoH URL."""
    token = (raw or "").strip()
    if not token:
        return DnsServerSpec(transport="system", label="系统默认 DNS", is_custom=False), None

    low = token.lower()
    canonical_preset = DNS_ALIASES.get(low, low)
    if canonical_preset in DNS_PRESETS:
        preset_label, preset_target = DNS_PRESETS[canonical_preset]
        if preset_target == "system":
            return DnsServerSpec(transport="system", label=preset_label, is_custom=False), None
        spec, err = parse_dns_spec(preset_target)
        if spec is None:
            return None, err
        return (
            DnsServerSpec(
                transport=spec.transport,
                host=spec.host,
                port=spec.port,
                doh_url=spec.doh_url,
                label=preset_label,
                is_custom=True,
            ),
            None,
        )

    # DoH (HTTPS only)
    if low.startswith("https://"):
        try:
            parsed = urlsplit(token)
            port_val = parsed.port if parsed.port is not None else 443
        except ValueError:
            return None, f"无效的 DoH 地址或端口：{token}"
        if not parsed.hostname:
            return None, f"无效的 DoH 地址：{token}"
        if parsed.username or parsed.password:
            return None, "DoH 地址不支持内嵌账号密码。"
        if not (1 <= port_val <= 65535):
            return None, f"DoH 端口超出有效范围 (1 ~ 65535)：{port_val}"
        label = f"DoH ({parsed.hostname})"
        return (
            DnsServerSpec(
                transport="doh",
                host=parsed.hostname,
                port=port_val,
                doh_url=token,
                label=label,
                is_custom=True,
            ),
            None,
        )

    if "://" in low:
        scheme, rest = token.split("://", 1)
        scheme_low = scheme.lower()
        if scheme_low not in {"udp", "tcp"}:
            return None, f"不支持的 DNS 协议：{scheme}://（支持 IP、udp://、tcp:// 或 https:// DoH）。"
        transport: DnsTransport = "tcp" if scheme_low == "tcp" else "udp"
        addr_part = rest.split("/", 1)[0].strip()
    else:
        transport = "udp"
        addr_part = token

    host, port, err = _parse_dns_ip_port(addr_part)
    if err or not host:
        return None, err or f"无效的 DNS 服务器地址：{token}"

    port_suffix = f":{port}" if port != 53 else ""
    proto_prefix = "tcp://" if transport == "tcp" else ""
    display_host = f"[{host}]" if (":" in host and port != 53) else host
    return (
        DnsServerSpec(
            transport=transport,
            host=host,
            port=port,
            label=f"{proto_prefix}{display_host}{port_suffix}",
            is_custom=True,
        ),
        None,
    )


def _parse_dns_ip_port(raw_addr: str) -> tuple[str, int, str | None]:
    """Parse an IPv4/IPv6 literal with an optional port number."""
    text = raw_addr.strip()
    if not text:
        return "", 53, "DNS 服务器地址不能为空。"

    host = text
    port = 53
    if text.startswith("["):
        end_idx = text.find("]")
        if end_idx <= 1:
            return "", 53, f"无效的 IPv6 DNS 地址格式：{raw_addr}"
        host = text[1:end_idx]
        tail = text[end_idx + 1 :]
        if tail:
            if not tail.startswith(":") or not (tail[1:].isascii() and tail[1:].isdigit()):
                return "", 53, f"无效的 DNS 端口号：{raw_addr}"
            port = int(tail[1:])
    elif text.count(":") == 1:
        maybe_host, maybe_port = text.rsplit(":", 1)
        if not (maybe_port.isascii() and maybe_port.isdigit()):
            return "", 53, f"无效的 DNS 端口号：{raw_addr}"
        host = maybe_host
        port = int(maybe_port)

    if not (1 <= port <= 65535):
        return "", 53, f"DNS 端口超出有效范围 (1 ~ 65535)：{port}"

    try:
        ip_obj = ipaddress.ip_address(strip_ip_zone(host))
    except ValueError:
        return (
            "",
            53,
            f"无效的 DNS 服务器 `{raw_addr}`：请填写 DNS IP（如 223.5.5.5、8.8.8.8）、"
            "DoH URL（https://...）或预设名（ali / dnspod / cf / google / system）。",
        )
    return str(ip_obj), port, None


def build_dns_query(domain: str, qtype: int, txid: int | None = None) -> tuple[int, bytes]:
    """Encode a standard RFC 1035 DNS query wire packet."""
    query_id = secrets.randbits(16) if txid is None else (txid & 0xFFFF)
    # Flags: QR=0, Opcode=0, RD=1 (0x0100)
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)

    labels = [part for part in domain.strip(".").split(".") if part]
    if not labels:
        raise ValueError("空域名无法构造 DNS 查询")

    qname_parts: list[bytes] = []
    for label in labels:
        raw = label.encode("ascii")
        if not (1 <= len(raw) <= 63):
            raise ValueError(f"域名标签长度非法：{label}")
        qname_parts.append(bytes([len(raw)]) + raw)
    qname = b"".join(qname_parts) + b"\x00"

    question = qname + struct.pack("!HH", qtype, _QCLASS_IN)
    return query_id, header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance offset past a (possibly pointer-compressed) DNS domain name safely."""
    size = len(packet)
    pos = offset
    hops = 0
    while pos < size:
        hops += 1
        if hops > 128:
            raise ValueError("DNS 响应存在畸形指针循环")
        length = packet[pos]
        if length == 0:
            return pos + 1
        if (length & 0xC0) == 0xC0:
            if pos + 2 > size:
                raise ValueError("DNS 名称指针截断")
            return pos + 2
        if length > 63:
            raise ValueError("DNS 名称标签格式无效")
        pos += 1 + length
    raise ValueError("DNS 名称超出报文边界")


def parse_dns_response(
    packet: bytes,
    *,
    expected_txid: int | None,
    expected_qtype: int,
) -> tuple[list[str], int, bool]:
    """Parse RFC 1035 DNS response and return (ip_list, rcode, truncated)."""
    if len(packet) < 12:
        raise ValueError("DNS 响应报文过短")

    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        raise ValueError("DNS 响应 Transaction ID 不匹配")
    if (flags & 0x8000) == 0:
        raise ValueError("收到的报文不是 DNS 响应")

    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("DNS Question 段截断")
        offset += 4

    ips: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        rdata = packet[offset : offset + rdlength]
        offset += rdlength

        if rclass != _QCLASS_IN or rtype != expected_qtype:
            continue
        if rtype == _QTYPE_A and rdlength == 4:
            addr = str(ipaddress.IPv4Address(rdata))
            if addr not in ips:
                ips.append(addr)
        elif rtype == _QTYPE_AAAA and rdlength == 16:
            addr = str(ipaddress.IPv6Address(rdata))
            if addr not in ips:
                ips.append(addr)

    return ips, rcode, truncated


def _read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly pointer-compressed) RFC 1035 domain name and return (name, next_offset)."""
    size = len(packet)
    pos = offset
    next_offset: int | None = None
    labels: list[str] = []
    hops = 0

    while pos < size:
        hops += 1
        if hops > 128:
            raise ValueError("DNS 响应存在畸形指针循环")
        length = packet[pos]
        if length == 0:
            if next_offset is None:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 2 > size:
                raise ValueError("DNS 名称指针截断")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= size:
                raise ValueError("DNS 名称指针越界")
            if next_offset is None:
                next_offset = pos + 2
            pos = ptr
            continue
        if length > 63:
            raise ValueError("DNS 名称标签格式无效")
        end = pos + 1 + length
        if end > size:
            raise ValueError("DNS 名称标签截断")
        labels.append(packet[pos + 1 : end].decode("ascii", errors="replace"))
        pos = end
    else:
        raise ValueError("DNS 名称超出报文边界")

    return ".".join(labels), (next_offset if next_offset is not None else pos)


def parse_dns_response_detailed(
    packet: bytes,
    *,
    expected_txid: int | None,
    accept_qtypes: set[int] | None = None,
) -> tuple[list[DnsRecord], int, bool]:
    """Parse RFC 1035 DNS response and return detailed (records, rcode, truncated)."""
    if len(packet) < 12:
        raise ValueError("DNS 响应报文过短")

    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        raise ValueError("DNS 响应 Transaction ID 不匹配")
    if (flags & 0x8000) == 0:
        raise ValueError("收到的报文不是 DNS 响应")

    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("DNS Question 段截断")
        offset += 4

    records: list[DnsRecord] = []
    seen: set[tuple[str, str]] = set()
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata_offset = offset
        if offset + rdlength > len(packet):
            break
        rdata = packet[offset : offset + rdlength]
        offset += rdlength

        if rclass != _QCLASS_IN:
            continue
        if accept_qtypes is not None and rtype not in accept_qtypes:
            continue

        value = ""
        try:
            if rtype == _QTYPE_A and rdlength == 4:
                value = str(ipaddress.IPv4Address(rdata))
            elif rtype == _QTYPE_AAAA and rdlength == 16:
                value = str(ipaddress.IPv6Address(rdata))
            elif rtype in {_QTYPE_CNAME, _QTYPE_NS, _QTYPE_PTR}:
                value, _ = _read_dns_name(packet, rdata_offset)
            elif rtype == _QTYPE_MX and rdlength >= 3:
                pref = struct.unpack("!H", rdata[:2])[0]
                exchange, _ = _read_dns_name(packet, rdata_offset + 2)
                value = f"{pref} {exchange}"
            elif rtype == _QTYPE_TXT:
                chunks: list[str] = []
                tpos = 0
                while tpos < len(rdata):
                    clen = rdata[tpos]
                    tpos += 1
                    chunks.append(rdata[tpos : tpos + clen].decode("utf-8", errors="replace"))
                    tpos += clen
                value = "".join(chunks)
        except Exception:
            continue

        if not value:
            continue
        rtype_name = _QTYPE_NAMES.get(rtype, f"TYPE{rtype}")
        dedup_key = (rtype_name, value)
        if dedup_key not in seen:
            seen.add(dedup_key)
            records.append(DnsRecord(rtype=rtype_name, value=value, ttl=int(ttl)))

    return records, rcode, truncated


class _UdpDnsClientProtocol(asyncio.DatagramProtocol):
    """Single-shot asyncio UDP protocol for RFC 1035 DNS queries."""

    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if not self._future.done():
            self._future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None and not self._future.done():
            self._future.set_exception(exc)


class DnsResolver:
    """Resolve hostnames via system DNS, UDP/TCP DNS servers, or DoH."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter

    async def validate_user_dns_spec(
        self,
        spec: DnsServerSpec,
        *,
        block_local_ip: bool,
        extra_blocked_cidrs: list[str],
        allowed_targets: list[str],
        timeout_seconds: int = 4,
    ) -> str | None:
        """Prevent SSRF when an end user overrides DNS via -d / --dns / @."""
        if not spec.is_custom:
            return None

        if spec.transport in {"udp", "tcp"}:
            reason = classify_blocked_ip(
                spec.host,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs,
                allowed_targets=allowed_targets,
                original_host=spec.host,
            )
            if reason:
                return f"禁止单次指定本地/受限 DNS 服务器 {spec.host}（{reason}）。"
            return None

        if spec.transport == "doh":
            host_block = is_blocked_local_hostname(
                spec.host,
                block_local_ip=block_local_ip,
                allowed_targets=allowed_targets,
            )
            if host_block:
                return f"禁止单次指定本地 DoH 服务器 {spec.host}（{host_block}）。"
            doh_ips, err = await self._resolve_system(
                spec.host,
                ip_version="auto",
                timeout_seconds=max(1, int(timeout_seconds)),
            )
            if err or not doh_ips:
                return f"无法解析指定的 DoH 服务器域名 {spec.host}。"
            for ip_item in doh_ips:
                reason = classify_blocked_ip(
                    ip_item,
                    block_local_ip=block_local_ip,
                    extra_blocked_cidrs=extra_blocked_cidrs,
                    allowed_targets=allowed_targets,
                    original_host=spec.host,
                )
                if reason:
                    return f"禁止单次指定解析到本地/受限网段的 DoH 服务器 {spec.host}（{reason}）。"
        return None

    async def resolve_target(
        self,
        host: str,
        *,
        ip_version: IpVersionMode = "auto",
        dns_spec: DnsServerSpec | None = None,
        timeout_seconds: int = 4,
        proxy: str = "",
    ) -> tuple[list[str], str | None]:
        """Resolve a hostname or validate a literal IP according to the requested IP family."""
        try:
            literal_ip = ipaddress.ip_address(strip_ip_zone(host))
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if ip_version == "v4" and literal_ip.version != 4:
                return [], f"目标 {host} 是 IPv6 地址，无法使用仅 IPv4 (-4) 模式。"
            if ip_version == "v6" and literal_ip.version != 6:
                return [], f"目标 {host} 是 IPv4 地址，无法使用仅 IPv6 (-6) 模式。"
            return [str(literal_ip)], None

        try:
            lookup_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return [], f"域名格式无效，无法进行 DNS 解析：{host}"

        active_spec = dns_spec or DnsServerSpec(transport="system", label="系统默认 DNS")
        if active_spec.transport == "system":
            return await self._resolve_system(
                lookup_host,
                display_host=host,
                ip_version=ip_version,
                timeout_seconds=max(timeout_seconds, 6),
            )

        return await self._resolve_custom_dns(
            lookup_host,
            display_host=host,
            ip_version=ip_version,
            spec=active_spec,
            timeout_seconds=max(1, int(timeout_seconds)),
            proxy=proxy,
        )

    async def _resolve_system(
        self,
        lookup_host: str,
        *,
        display_host: str = "",
        ip_version: IpVersionMode = "auto",
        timeout_seconds: int = 6,
    ) -> tuple[list[str], str | None]:
        host_label = display_host or lookup_host
        family = socket.AF_UNSPEC
        if ip_version == "v4":
            family = socket.AF_INET
        elif ip_version == "v6":
            family = socket.AF_INET6

        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(lookup_host, None, family=family, type=socket.SOCK_STREAM),
                timeout=float(timeout_seconds),
            )
        except TimeoutError:
            return [], f"DNS 解析超时：无法在规定时间内解析 {host_label}。"
        except socket.gaierror:
            if ip_version == "v4":
                return [], f"DNS 解析失败：未找到 {host_label} 的 IPv4 (A) 记录或域名不存在。"
            if ip_version == "v6":
                return [], f"DNS 解析失败：未找到 {host_label} 的 IPv6 (AAAA) 记录或域名不存在。"
            return [], f"DNS 解析失败：无法解析域名 {host_label}。"
        except OSError as exc:
            return [], f"DNS 解析异常：{exc}"

        v4_ips: list[str] = []
        v6_ips: list[str] = []
        for info in infos:
            addr = info[4][0]
            if not addr:
                continue
            try:
                parsed = ipaddress.ip_address(strip_ip_zone(addr))
                canonical = str(parsed)
            except ValueError:
                continue
            if parsed.version == 4 and canonical not in v4_ips:
                v4_ips.append(canonical)
            elif parsed.version == 6 and canonical not in v6_ips:
                v6_ips.append(canonical)

        resolved = v4_ips if ip_version == "v4" else (v6_ips if ip_version == "v6" else v4_ips + v6_ips)
        if not resolved:
            return [], f"DNS 解析失败：未获取到 {host_label} 的有效 IP 地址。"
        return resolved, None

    async def _resolve_custom_dns(
        self,
        lookup_host: str,
        *,
        display_host: str,
        ip_version: IpVersionMode,
        spec: DnsServerSpec,
        timeout_seconds: int,
        proxy: str,
    ) -> tuple[list[str], str | None]:
        qtypes = [_QTYPE_A] if ip_version == "v4" else ([_QTYPE_AAAA] if ip_version == "v6" else [_QTYPE_A, _QTYPE_AAAA])
        tasks = [
            self._query_single_rr(lookup_host, qtype, spec, timeout_seconds=timeout_seconds, proxy=proxy)
            for qtype in qtypes
        ]
        results = await asyncio.gather(*tasks)

        v4_ips: list[str] = []
        v6_ips: list[str] = []
        rcodes: list[int] = []
        errors: list[str] = []

        for qtype, (ips, rcode, err) in zip(qtypes, results, strict=True):
            if err:
                errors.append(err)
                continue
            if rcode is not None:
                rcodes.append(rcode)
            if qtype == _QTYPE_A:
                for ip in ips:
                    if ip not in v4_ips:
                        v4_ips.append(ip)
            else:
                for ip in ips:
                    if ip not in v6_ips:
                        v6_ips.append(ip)

        resolved = v4_ips + v6_ips
        if resolved:
            return resolved, None

        if any(rc == 3 for rc in rcodes):
            return [], f"DNS 解析失败（{spec.label}）：域名 {display_host} 不存在 (NXDOMAIN)。"
        non_zero = [rc for rc in rcodes if rc != 0]
        if non_zero:
            desc = _RCODE_LABELS.get(non_zero[0], f"RCODE={non_zero[0]}")
            return [], f"DNS 解析失败（{spec.label}）：{desc}。"
        if errors:
            return [], f"DNS 查询失败（{spec.label}）：{errors[0]}"

        if ip_version == "v4":
            return [], f"DNS 解析失败（{spec.label}）：未找到 {display_host} 的 IPv4 (A) 记录。"
        if ip_version == "v6":
            return [], f"DNS 解析失败（{spec.label}）：未找到 {display_host} 的 IPv6 (AAAA) 记录。"
        return [], f"DNS 解析失败（{spec.label}）：未找到 {display_host} 的有效 IP 记录。"

    async def _send_dns_wire_query(
        self,
        domain: str,
        qtype: int,
        spec: DnsServerSpec,
        *,
        timeout_seconds: int,
        proxy: str,
    ) -> tuple[int, bytes, bool]:
        """Send one DNS wire query over DoH/TCP/UDP (with TC-bit TCP fallback)."""
        txid, query_pkt = build_dns_query(domain, qtype)
        if spec.transport == "doh":
            raw_resp = await self._exchange_doh(
                spec.doh_url,
                query_pkt,
                timeout_seconds=timeout_seconds,
                proxy=proxy,
            )
            return txid, raw_resp, False

        if spec.transport == "tcp":
            raw_resp = await self._exchange_tcp(
                spec.host,
                spec.port,
                query_pkt,
                timeout_seconds=timeout_seconds,
            )
            return txid, raw_resp, False

        raw_resp = await self._exchange_udp(
            spec.host,
            spec.port,
            query_pkt,
            timeout_seconds=timeout_seconds,
        )
        return txid, raw_resp, True

    async def _query_single_rr(
        self,
        domain: str,
        qtype: int,
        spec: DnsServerSpec,
        *,
        timeout_seconds: int,
        proxy: str,
    ) -> tuple[list[str], int | None, str | None]:
        try:
            txid, raw_resp, can_retry_tcp = await self._send_dns_wire_query(
                domain,
                qtype,
                spec,
                timeout_seconds=timeout_seconds,
                proxy=proxy,
            )
            ips, rcode, truncated = parse_dns_response(
                raw_resp,
                expected_txid=txid,
                expected_qtype=qtype,
            )
            if truncated and can_retry_tcp:
                _, query_pkt = build_dns_query(domain, qtype, txid=txid)
                raw_tcp = await self._exchange_tcp(
                    spec.host,
                    spec.port,
                    query_pkt,
                    timeout_seconds=timeout_seconds,
                )
                ips, rcode, _ = parse_dns_response(
                    raw_tcp,
                    expected_txid=txid,
                    expected_qtype=qtype,
                )
            return ips, rcode, None
        except TimeoutError:
            return [], None, f"连接 DNS 服务器超时（{timeout_seconds}s）"
        except ValueError as exc:
            return [], None, str(exc)
        except Exception as exc:
            return [], None, str(exc)

    async def _exchange_udp(
        self,
        server_ip: str,
        port: int,
        query_pkt: bytes,
        *,
        timeout_seconds: int,
    ) -> bytes:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        transport, _protocol = await asyncio.wait_for(
            loop.create_datagram_endpoint(
                lambda: _UdpDnsClientProtocol(fut),
                remote_addr=(server_ip, port),
            ),
            timeout=float(timeout_seconds),
        )
        try:
            transport.sendto(query_pkt)
            return await asyncio.wait_for(fut, timeout=float(timeout_seconds))
        finally:
            transport.close()

    async def _exchange_tcp(
        self,
        server_ip: str,
        port: int,
        query_pkt: bytes,
        *,
        timeout_seconds: int,
    ) -> bytes:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(server_ip, port),
            timeout=float(timeout_seconds),
        )
        try:
            writer.write(struct.pack("!H", len(query_pkt)) + query_pkt)
            await asyncio.wait_for(writer.drain(), timeout=float(timeout_seconds))
            header = await asyncio.wait_for(reader.readexactly(2), timeout=float(timeout_seconds))
            resp_len = struct.unpack("!H", header)[0]
            return await asyncio.wait_for(reader.readexactly(resp_len), timeout=float(timeout_seconds))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _exchange_doh(
        self,
        doh_url: str,
        query_pkt: bytes,
        *,
        timeout_seconds: int,
        proxy: str,
    ) -> bytes:
        session = await self._get_session()
        req_timeout = aiohttp.ClientTimeout(total=float(timeout_seconds))
        headers = {
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
        }
        proxy_arg = proxy.strip() or None
        async with session.post(
            doh_url,
            data=query_pkt,
            headers=headers,
            timeout=req_timeout,
            proxy=proxy_arg,
            allow_redirects=False,
        ) as resp:
            if resp.status in {301, 302, 303, 307, 308}:
                raise RuntimeError("DoH 服务器尝试重定向，出于安全策略已拒绝")
            if resp.status != 200:
                raise RuntimeError(f"DoH 返回 HTTP {resp.status}")
            content_reader = getattr(resp, "content", None)
            if content_reader is not None and hasattr(content_reader, "read"):
                payload = await content_reader.read(65536)
            else:
                payload = await resp.read()
            if len(payload) > 65535:
                raise RuntimeError("DoH 响应体过大（超过 64 KB）")
            return payload

    async def query_multi_servers(
        self,
        host: str,
        *,
        dns_specs: list[DnsServerSpec],
        ip_version: IpVersionMode = "auto",
        record_type: str = "",
        attempts: int = 1,
        timeout_seconds: int = 4,
        proxy: str = "",
    ) -> list[DnsServerQueryResult]:
        """Query one or more DNS servers concurrently, each for 1..N attempts."""
        try:
            lookup_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return [
                DnsServerQueryResult(
                    server_label=spec.label,
                    ok=False,
                    attempts=max(1, attempts),
                    error_message=f"域名格式无效：{host}",
                )
                for spec in dns_specs
            ]

        safe_attempts = max(1, int(attempts))
        safe_timeout = max(1, int(timeout_seconds))
        rec_upper = (record_type or "").strip().upper()
        if rec_upper and rec_upper in DNS_RECORD_TYPES:
            qtypes = [DNS_RECORD_TYPES[rec_upper]]
        elif ip_version == "v4":
            qtypes = [_QTYPE_A]
        elif ip_version == "v6":
            qtypes = [_QTYPE_AAAA]
        else:
            qtypes = [_QTYPE_A, _QTYPE_AAAA]

        tasks = [
            self._query_single_server_multi_attempts(
                lookup_host,
                display_host=host,
                spec=spec,
                qtypes=qtypes,
                ip_version=ip_version,
                record_type=rec_upper,
                attempts=safe_attempts,
                timeout_seconds=safe_timeout,
                proxy=proxy,
            )
            for spec in dns_specs
        ]
        return list(await asyncio.gather(*tasks))

    async def _query_single_server_multi_attempts(
        self,
        lookup_host: str,
        *,
        display_host: str,
        spec: DnsServerSpec,
        qtypes: list[int],
        ip_version: IpVersionMode,
        record_type: str,
        attempts: int,
        timeout_seconds: int,
        proxy: str,
    ) -> DnsServerQueryResult:
        if spec.transport == "system" and record_type and record_type not in {"A", "AAAA"}:
            return DnsServerQueryResult(
                server_label=spec.label,
                ok=False,
                attempts=attempts,
                successes=0,
                error_message=f"系统默认 DNS 仅支持 A/AAAA，查询 {record_type} 请指定自定义 DNS（如 -d ali）",
            )

        rtts_ms: list[float] = []
        all_records: list[DnsRecord] = []
        seen_records: set[tuple[str, str]] = set()
        all_ips: list[str] = []
        all_cnames: list[str] = []
        round_signatures: list[tuple[str, ...]] = []
        last_error = ""
        successes = 0

        for idx in range(attempts):
            t0 = time.perf_counter()
            if spec.transport == "system":
                sys_v: IpVersionMode = (
                    "v4"
                    if record_type == "A"
                    else ("v6" if record_type == "AAAA" else ip_version)
                )
                ips, err = await self._resolve_system(
                    lookup_host,
                    display_host=display_host,
                    ip_version=sys_v,
                    timeout_seconds=timeout_seconds,
                )
                elapsed_ms = max(0.05, round((time.perf_counter() - t0) * 1000.0, 2))
                if err or not ips:
                    last_error = err or "未找到记录"
                else:
                    successes += 1
                    rtts_ms.append(elapsed_ms)
                    sig_items: list[str] = []
                    for ip_item in ips:
                        rtype_name = "AAAA" if ":" in ip_item else "A"
                        sig_items.append(f"{rtype_name}:{ip_item}")
                        if ip_item not in all_ips:
                            all_ips.append(ip_item)
                        if (rtype_name, ip_item) not in seen_records:
                            seen_records.add((rtype_name, ip_item))
                            all_records.append(DnsRecord(rtype=rtype_name, value=ip_item))
                    round_signatures.append(tuple(sorted(sig_items)))
            else:
                records, err = await self._query_custom_server_once_detailed(
                    lookup_host,
                    display_host=display_host,
                    qtypes=qtypes,
                    spec=spec,
                    timeout_seconds=timeout_seconds,
                    proxy=proxy,
                )
                elapsed_ms = max(0.05, round((time.perf_counter() - t0) * 1000.0, 2))
                if err or not records:
                    last_error = err or "未找到记录"
                else:
                    successes += 1
                    rtts_ms.append(elapsed_ms)
                    sig_items = []
                    for rec in records:
                        if rec.rtype in {"A", "AAAA"}:
                            if rec.value not in all_ips:
                                all_ips.append(rec.value)
                            sig_items.append(f"{rec.rtype}:{rec.value}")
                        elif rec.rtype == "CNAME":
                            if rec.value not in all_cnames:
                                all_cnames.append(rec.value)
                            if record_type == "CNAME":
                                sig_items.append(f"{rec.rtype}:{rec.value}")
                        else:
                            sig_items.append(f"{rec.rtype}:{rec.value}")
                        if (rec.rtype, rec.value) not in seen_records:
                            seen_records.add((rec.rtype, rec.value))
                            all_records.append(rec)
                    round_signatures.append(tuple(sorted(sig_items)))

            if idx + 1 < attempts:
                await asyncio.sleep(0.05)

        min_ms = min(rtts_ms) if rtts_ms else None
        max_ms = max(rtts_ms) if rtts_ms else None
        avg_ms = round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else None
        varied = len(set(round_signatures)) > 1 if len(round_signatures) > 1 else False

        return DnsServerQueryResult(
            server_label=spec.label,
            ok=successes > 0,
            attempts=attempts,
            successes=successes,
            records=all_records,
            ips=all_ips,
            cnames=all_cnames,
            min_ms=min_ms,
            avg_ms=avg_ms,
            max_ms=max_ms,
            rtts_ms=rtts_ms,
            result_varied=varied,
            error_message="" if successes > 0 else (last_error or "解析失败"),
        )

    async def _query_custom_server_once_detailed(
        self,
        lookup_host: str,
        *,
        display_host: str,
        qtypes: list[int],
        spec: DnsServerSpec,
        timeout_seconds: int,
        proxy: str,
    ) -> tuple[list[DnsRecord], str | None]:
        tasks = [
            self._query_single_rr_detailed(
                lookup_host,
                qtype,
                spec,
                timeout_seconds=timeout_seconds,
                proxy=proxy,
            )
            for qtype in qtypes
        ]
        results = await asyncio.gather(*tasks)

        merged: list[DnsRecord] = []
        seen: set[tuple[str, str]] = set()
        rcodes: list[int] = []
        errors: list[str] = []

        for qtype, (recs, rcode, err) in zip(qtypes, results, strict=True):
            if err:
                errors.append(err)
                continue
            if rcode is not None:
                rcodes.append(rcode)
            for rec in recs:
                # Keep requested record type plus CNAME chain discovered during A/AAAA lookup
                if (rec.rtype, rec.value) not in seen:
                    seen.add((rec.rtype, rec.value))
                    merged.append(rec)

        # If querying A/AAAA, consider successful only if at least one non-CNAME target record exists
        requested_names = {_QTYPE_NAMES.get(qt, "") for qt in qtypes}
        has_requested = any(rec.rtype in requested_names for rec in merged)
        if has_requested:
            return merged, None

        if any(rc == 3 for rc in rcodes):
            return [], f"域名 {display_host} 不存在 (NXDOMAIN)"
        non_zero = [rc for rc in rcodes if rc != 0]
        if non_zero:
            return [], _RCODE_LABELS.get(non_zero[0], f"RCODE={non_zero[0]}")
        if errors:
            return [], errors[0]
        if len(qtypes) == 1:
            qname = _QTYPE_NAMES.get(qtypes[0], f"TYPE{qtypes[0]}")
            return [], f"未找到 {qname} 记录"
        return [], "未找到有效记录"

    async def _query_single_rr_detailed(
        self,
        domain: str,
        qtype: int,
        spec: DnsServerSpec,
        *,
        timeout_seconds: int,
        proxy: str,
    ) -> tuple[list[DnsRecord], int | None, str | None]:
        accept_types = {qtype}
        if qtype in {_QTYPE_A, _QTYPE_AAAA}:
            accept_types.add(_QTYPE_CNAME)

        try:
            txid, raw_resp, can_retry_tcp = await self._send_dns_wire_query(
                domain,
                qtype,
                spec,
                timeout_seconds=timeout_seconds,
                proxy=proxy,
            )
            recs, rcode, truncated = parse_dns_response_detailed(
                raw_resp,
                expected_txid=txid,
                accept_qtypes=accept_types,
            )
            if truncated and can_retry_tcp:
                _, query_pkt = build_dns_query(domain, qtype, txid=txid)
                raw_tcp = await self._exchange_tcp(
                    spec.host,
                    spec.port,
                    query_pkt,
                    timeout_seconds=timeout_seconds,
                )
                recs, rcode, _ = parse_dns_response_detailed(
                    raw_tcp,
                    expected_txid=txid,
                    accept_qtypes=accept_types,
                )
            return recs, rcode, None
        except TimeoutError:
            return [], None, f"查询超时（{timeout_seconds}s）"
        except ValueError as exc:
            return [], None, str(exc)
        except Exception as exc:
            return [], None, str(exc)
