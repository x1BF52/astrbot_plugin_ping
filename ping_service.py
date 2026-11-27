"""Core ping orchestration, command argument parsing, and backwards-compatible exports."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import ipaddress
import re
import shlex
import sys
from typing import Any

import aiohttp

from .dns_resolver import (
    DNS_ALIASES,
    DNS_PRESETS,
    DnsResolver,
    DnsServerSpec,
    IpVersionMode,
    build_dns_query,
    parse_dns_response,
    parse_dns_spec,
    resolve_dns_preset,
)
from .formatting import format_help_message, format_ping_result
from .geo_lookup import GeoLookupService, IpGeoInfo
from .icmp_probe import (
    PingBackendMode,
    _extract_ttl_from_ancdata,
    _icmp_checksum,
    build_icmp_echo_packet,
    build_ping_command,
    decode_process_output,
    parse_icmp_echo_reply,
    parse_ping_output,
    run_builtin_icmp,
    run_ping_subprocess,
)
from .security import (
    classify_blocked_ip,
    is_blocked_local_hostname,
    is_public_routable_ip,
    normalize_target,
    parse_trigger_list,
    strip_ip_zone,
)

__all__ = [
    "DNS_ALIASES",
    "DNS_PRESETS",
    "DnsResolver",
    "DnsServerSpec",
    "GeoLookupService",
    "IpGeoInfo",
    "IpVersionMode",
    "PingBackendMode",
    "PingRequest",
    "PingResult",
    "PingService",
    "_extract_ttl_from_ancdata",
    "_icmp_checksum",
    "build_dns_query",
    "build_icmp_echo_packet",
    "build_ping_command",
    "classify_blocked_ip",
    "decode_process_output",
    "format_help_message",
    "format_ping_result",
    "is_blocked_local_hostname",
    "is_public_routable_ip",
    "normalize_target",
    "parse_dns_response",
    "parse_dns_spec",
    "parse_icmp_echo_reply",
    "parse_ping_args",
    "parse_ping_output",
    "parse_trigger_list",
    "resolve_dns_preset",
]

_V4_FLAGS = frozenset({"-4", "--v4", "--ipv4", "v4", "ipv4"})
_V6_FLAGS = frozenset({"-6", "--v6", "--ipv6", "v6", "ipv6"})
_HELP_FLAGS = frozenset({"-h", "--help", "help", "帮助", "?"})
_COUNT_FLAGS = frozenset({"-c", "-n", "--count"})
_DNS_FLAGS = frozenset({"-d", "-dns", "--dns"})


@dataclass
class PingRequest:
    """Parsed user ping command parameters."""

    raw_target: str = ""
    host: str = ""
    ip_version: IpVersionMode = "auto"
    count: int = 4
    dns_override: str = ""
    help_requested: bool = False


@dataclass
class PingResult:
    """Structured result for a local ping execution."""

    ok: bool
    status: str
    target: str
    resolved_ip: str = ""
    ip_version: str = ""
    dns_server: str = ""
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


def _parse_count_value(raw_value: str, *, max_count: int) -> tuple[int | None, str | None]:
    if not raw_value.isdigit():
        return None, f"无效的 Ping 次数：{raw_value}，请输入 1 ~ {max_count} 之间的整数。"
    val = int(raw_value)
    if val < 1 or val > max_count:
        return None, f"Ping 次数必须在 1 ~ {max_count} 之间（当前输入：{val}）。"
    return val, None


def parse_ping_args(
    raw_args: str,
    *,
    default_count: int = 4,
    max_count: int = 10,
    allow_custom_dns: bool = True,
    primary_cmd: str = "/ping",
) -> tuple[PingRequest | None, str | None]:
    """Parse ping command arguments into a PingRequest or return an error message."""
    safe_default = max(1, min(default_count, max_count))
    cmd = primary_cmd.strip() or "/ping"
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
    dns_override = ""
    positionals: list[str] = []

    def _set_dns(val: str) -> str | None:
        nonlocal dns_override
        if not allow_custom_dns:
            return "管理员已在后台禁用单次自定义 DNS 参数。"
        cleaned = val.strip()
        if not cleaned or cleaned.startswith("-"):
            return "DNS 参数缺少有效服务器地址，例如：-d 223.5.5.5 或 -d ali。"
        if dns_override:
            return "参数冲突：请勿重复指定多个 DNS 服务器。"
        dns_override = cleaned
        return None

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

        inline_count = re.fullmatch(r"(?:-c|-n|--count|c)=?(\d+)", low)
        if inline_count:
            parsed_count, err = _parse_count_value(inline_count.group(1), max_count=max_count)
            if err:
                return None, err
            count = parsed_count
            idx += 1
            continue

        if low in _DNS_FLAGS:
            if idx + 1 >= len(tokens):
                return None, f"参数 `{tok}` 缺少 DNS 服务器地址，例如：`{tok} 223.5.5.5`。"
            err = _set_dns(tokens[idx + 1])
            if err:
                return None, err
            idx += 2
            continue

        # Inline DNS forms: -d=8.8.8.8, -dns=ali, --dns=https://...
        inline_dns = re.match(r"^(?:-d|-dns|--dns)=(.+)$", tok, re.IGNORECASE)
        if inline_dns:
            err = _set_dns(inline_dns.group(1))
            if err:
                return None, err
            idx += 1
            continue

        # dig-style shorthand: @8.8.8.8, @ali, @https://dns.alidns.com/dns-query
        if tok.startswith("@") and len(tok) > 1:
            err = _set_dns(tok[1:])
            if err:
                return None, err
            idx += 1
            continue

        if tok.startswith("-"):
            dns_hint = "、-d <DNS>" if allow_custom_dns else ""
            return (
                None,
                f"不支持的参数：{tok}。可用参数：-4（仅 IPv4）、-6（仅 IPv6）、-c <次数>{dns_hint}、--help。",
            )

        positionals.append(tok)
        idx += 1

    if not positionals:
        return None, f"请提供要 Ping 的域名或 IP 地址，例如：{cmd} example.com"

    raw_target = ""
    if len(positionals) == 1:
        raw_target = positionals[0]
    elif len(positionals) == 2 and count is None:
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
            dns_override=dns_override,
            help_requested=False,
        ),
        None,
    )


def _is_literal_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(strip_ip_zone(host))
        return True
    except ValueError:
        return False


class PingService:
    """Async orchestrator for DNS resolution, IP security checks, local ping, and geolocation."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter
        self._dns = DnsResolver(session_getter)
        self._geo = GeoLookupService(session_getter)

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
        default_dns_server: str = "system",
        dns_timeout: int = 4,
    ) -> PingResult:
        """Resolve target, enforce IP security checks, run local ping, and optionally query IP geo."""
        host = request.host
        extra_cidrs = extra_blocked_cidrs or []
        whitelist = allowed_targets or []
        target_is_literal = _is_literal_ip(host)

        # 1. Resolve & validate DNS server configuration (per-command override beats backend default)
        is_user_dns = bool(request.dns_override)
        raw_dns = request.dns_override if is_user_dns else default_dns_server
        dns_spec, dns_err = parse_dns_spec(raw_dns)
        if dns_err or dns_spec is None:
            return PingResult(
                ok=False,
                status="error",
                target=host,
                error_message=dns_err or "无效的 DNS 服务器配置。",
            )

        if is_user_dns and dns_spec.is_custom:
            dns_block = await self._dns.validate_user_dns_spec(
                dns_spec,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_cidrs,
                allowed_targets=whitelist,
            )
            if dns_block:
                return PingResult(
                    ok=False,
                    status="blocked",
                    target=host,
                    dns_server=dns_spec.label,
                    block_reason=dns_block,
                    error_message=dns_block,
                )

        # Show DNS label when resolving a domain via custom DNS, or when user explicitly passed -d
        dns_label = ""
        if not target_is_literal and (dns_spec.is_custom or is_user_dns):
            dns_label = dns_spec.label

        # 2. Hostname-level local check before DNS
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
                dns_server=dns_label,
                block_reason=host_block,
                error_message=f"目标属于禁止探测的本地/内网地址（{host_block}）",
            )

        # 3. Resolve DNS or validate literal IP
        resolved_ips, resolve_err = await self.resolve_target(
            host,
            ip_version=request.ip_version,
            dns_spec=dns_spec,
            timeout_seconds=dns_timeout,
            proxy=geo_proxy,
        )
        if resolve_err or not resolved_ips:
            return PingResult(
                ok=False,
                status="dns_failed",
                target=host,
                dns_server=dns_label,
                error_message=resolve_err or "DNS 解析失败：未找到可用的 IP 记录。",
            )

        # 4. Validate EVERY resolved IP to block DNS rebinding and malicious external DNS responses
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
                    dns_server=dns_label,
                    block_reason=block_reason,
                    error_message=f"目标解析到禁止探测的本地/内网或受限地址（{block_reason}）",
                )

        selected_ip = resolved_ips[0]
        other_ips = resolved_ips[1:5]
        ip_obj = ipaddress.ip_address(strip_ip_zone(selected_ip))
        is_ipv6 = ip_obj.version == 6
        ip_version_label = "IPv6" if is_ipv6 else "IPv4"

        # 5. Run local ping and IP geolocation concurrently; cancel geo immediately on fatal ping error
        geo_task: asyncio.Task[tuple[IpGeoInfo | None, bool]] | None = None
        if show_ip_location:
            geo_task = asyncio.create_task(
                self.lookup_ip_location(
                    selected_ip,
                    provider=ip_geo_provider,
                    timeout_seconds=ip_geo_timeout,
                    proxy=geo_proxy,
                )
            )

        try:
            ping_data = await self._run_ping_probe(
                selected_ip,
                is_ipv6=is_ipv6,
                count=request.count,
                timeout_seconds=timeout_seconds,
                ping_backend=ping_backend,
            )
            status = ping_data.get("status", "error")

            geo_info: IpGeoInfo | None = None
            geo_failed = False
            if geo_task is not None:
                if status in {"permission_denied", "tool_missing", "error"}:
                    geo_task.cancel()
                    try:
                        await geo_task
                    except asyncio.CancelledError:
                        pass
                else:
                    geo_info, geo_failed = await geo_task
        except BaseException:
            if geo_task is not None and not geo_task.done():
                geo_task.cancel()
            raise

        return PingResult(
            ok=status in {"ok", "partial_loss"},
            status=status,
            target=host,
            resolved_ip=selected_ip,
            ip_version=ip_version_label,
            dns_server=dns_label,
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
        dns_spec: DnsServerSpec | None = None,
        timeout_seconds: int = 4,
        proxy: str = "",
    ) -> tuple[list[str], str | None]:
        """Delegate hostname resolution / literal IP validation to DnsResolver."""
        return await self._dns.resolve_target(
            host,
            ip_version=ip_version,
            dns_spec=dns_spec,
            timeout_seconds=timeout_seconds,
            proxy=proxy,
        )

    async def _run_builtin_icmp(
        self,
        ip_str: str,
        *,
        is_ipv6: bool,
        count: int,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        return await run_builtin_icmp(
            ip_str,
            is_ipv6=is_ipv6,
            count=count,
            timeout_seconds=timeout_seconds,
        )

    async def _run_ping_subprocess(
        self,
        ip_str: str,
        *,
        is_ipv6: bool,
        count: int,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        return await run_ping_subprocess(
            ip_str,
            is_ipv6=is_ipv6,
            count=count,
            timeout_seconds=timeout_seconds,
        )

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

    async def lookup_ip_location(
        self,
        ip_str: str,
        *,
        provider: str = "auto",
        timeout_seconds: int = 4,
        proxy: str = "",
    ) -> tuple[IpGeoInfo | None, bool]:
        """Query geolocation/ISP info for an IP with TTL cache and provider fallback."""
        return await self._geo.lookup(
            ip_str,
            provider=provider,
            timeout_seconds=timeout_seconds,
            proxy=proxy,
        )
