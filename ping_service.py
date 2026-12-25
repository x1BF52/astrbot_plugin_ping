"""Core ping/MTR/DNS/TCPing/Multi-node API orchestration, argument parsing, and public exports."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import ipaddress
import re
import shlex
import sys
import types
from typing import Any, Literal
from urllib.parse import urlsplit

import aiohttp

from .dns_resolver import (
    ALL_MULTI_DNS_PRESETS,
    DEFAULT_MULTI_DNS_PRESETS,
    DNS_ALIASES,
    DNS_PRESETS,
    DNS_RECORD_TYPES,
    DnsRecord,
    DnsResolver,
    DnsServerQueryResult,
    DnsServerSpec,
    IpVersionMode,
    build_dns_query,
    parse_dns_response,
    parse_dns_response_detailed,
    parse_dns_spec,
    parse_multi_dns_specs,
    resolve_dns_preset,
)
from .formatting import (
    format_dns_result,
    format_help_message,
    format_mtr_result,
    format_multihttp_result,
    format_multimtr_result,
    format_multiping_result,
    format_ping_result,
    format_tcping_result,
)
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
from .mtr_probe import (
    MtrBackendMode,
    MtrHop,
    mask_private_hops,
    parse_mtr_icmp_packet,
    parse_mtr_json_output,
    parse_mtr_report_output,
    parse_tracert_output,
    run_builtin_mtr,
    run_mtr_probe,
)
from .domestic_matrix import (
    CnMatrixReport,
    CnSlot,
    build_cn_matrix_plan,
    populate_cn_matrix,
)
from .multiping_service import (
    _LOCATION_PRESETS,
    _is_cn_location,
    CN_MATRIX_TOKEN,
    DEFAULT_CN_FALLBACK_LOCATIONS,
    DEFAULT_CN_LOCATIONS,
    DEFAULT_CN_THREE_ISP,
    DEFAULT_MULTIPING_LOCATIONS,
    MultiHttpNodeResult,
    MultiHttpResult,
    MultiMtrNodeResult,
    MultiMtrResult,
    MultiPingNodeResult,
    MultiPingProviderMode,
    MultiPingResult,
    MultiPingService,
    parse_checkhost_http_results,
    parse_checkhost_results,
    parse_globalping_http_response,
    parse_globalping_mtr_response,
    parse_globalping_response,
    parse_location_list,
    select_cn_matrix_locations,
)
from .route_classifier import classify_hop_route, normalize_asn, summarize_route_path
from .security import (
    classify_blocked_ip,
    extract_host_and_port,
    is_blocked_local_hostname,
    is_public_routable_ip,
    normalize_target,
    parse_trigger_list,
    strip_ip_zone,
)
from .tcp_probe import run_tcp_probe

PingMode = Literal[
    "ping",
    "mtr",
    "dns",
    "tcping",
    "multiping",
    "mtcping",
    "cnping",
    "multimtr",
    "cnmtr",
    "http",
]

__all__ = [
    "ALL_MULTI_DNS_PRESETS",
    "CN_MATRIX_TOKEN",
    "CnMatrixReport",
    "CnSlot",
    "DEFAULT_CN_FALLBACK_LOCATIONS",
    "DEFAULT_CN_LOCATIONS",
    "DEFAULT_CN_THREE_ISP",
    "DEFAULT_MULTI_DNS_PRESETS",
    "DEFAULT_MULTIPING_LOCATIONS",
    "DNS_ALIASES",
    "DNS_PRESETS",
    "DNS_RECORD_TYPES",
    "DnsLookupResult",
    "DnsRecord",
    "DnsResolver",
    "DnsServerQueryResult",
    "DnsServerSpec",
    "GeoLookupService",
    "IpGeoInfo",
    "IpVersionMode",
    "MtrBackendMode",
    "MtrHop",
    "MtrResult",
    "MultiHttpNodeResult",
    "MultiHttpResult",
    "MultiMtrNodeResult",
    "MultiMtrResult",
    "MultiPingNodeResult",
    "MultiPingProviderMode",
    "MultiPingResult",
    "MultiPingService",
    "PingBackendMode",
    "PingMode",
    "PingRequest",
    "PingResult",
    "PingService",
    "TcpPingResult",
    "_extract_ttl_from_ancdata",
    "_icmp_checksum",
    "build_cn_matrix_plan",
    "build_dns_query",
    "build_icmp_echo_packet",
    "build_ping_command",
    "classify_blocked_ip",
    "classify_hop_route",
    "decode_process_output",
    "extract_host_and_port",
    "format_dns_result",
    "format_help_message",
    "format_mtr_result",
    "format_multihttp_result",
    "format_multimtr_result",
    "format_multiping_result",
    "format_ping_result",
    "format_tcping_result",
    "is_blocked_local_hostname",
    "is_public_routable_ip",
    "mask_private_hops",
    "normalize_asn",
    "normalize_target",
    "parse_checkhost_http_results",
    "parse_checkhost_results",
    "parse_dns_response",
    "parse_dns_response_detailed",
    "parse_dns_spec",
    "parse_globalping_http_response",
    "parse_globalping_mtr_response",
    "parse_globalping_response",
    "parse_icmp_echo_reply",
    "parse_location_list",
    "parse_mtr_icmp_packet",
    "parse_mtr_json_output",
    "parse_mtr_report_output",
    "parse_multi_dns_specs",
    "parse_ping_args",
    "parse_ping_output",
    "parse_tracert_output",
    "parse_trigger_list",
    "populate_cn_matrix",
    "resolve_dns_preset",
    "run_builtin_mtr",
    "run_mtr_probe",
    "run_tcp_probe",
    "select_cn_matrix_locations",
    "summarize_route_path",
]

_V4_FLAGS = frozenset({"-4", "--v4", "--ipv4", "v4", "ipv4"})
_V6_FLAGS = frozenset({"-6", "--v6", "--ipv6", "v6", "ipv6"})
_HELP_FLAGS = frozenset({"-h", "--help", "help", "帮助", "?"})
_COUNT_FLAGS = frozenset({"-c", "-n", "--count"})
_DNS_FLAGS = frozenset({"-d", "-dns", "--dns"})
_PORT_FLAGS = frozenset({"-p", "--port"})
_HOPS_FLAGS = frozenset({"-H", "--hops", "--max-hops"})
_RECORD_TYPE_FLAGS = frozenset({"-t", "--type"})
_LOC_FLAGS = frozenset({"-l", "--loc", "--location", "--locations"})
_NODES_FLAGS = frozenset({"-N", "--nodes", "--limit"})
_PROVIDER_FLAGS = frozenset({"--provider", "--api-provider"})
_FULL_OUTPUT_FLAGS = frozenset({"-F", "--full", "--detail", "--details", "--verbose"})
_MAX_POSITIONAL_COUNT = 10


def _is_natural_cjk_location(tok: str) -> bool:
    """Return True if tok is an unambiguous non-ASCII Chinese location/carrier preset (e.g. '电信', '日本')."""
    cleaned = tok.strip()
    if not cleaned or cleaned.isascii():
        return False
    return cleaned.lower() in _LOCATION_PRESETS

_MODE_FLAGS: dict[str, PingMode] = {
    "--mtr": "mtr",
    "-m": "mtr",
    "--trace": "mtr",
    "--traceroute": "mtr",
    "--dns-only": "dns",
    "--only-dns": "dns",
    "-D": "dns",
    "--tcp": "tcping",
    "--tcping": "tcping",
    "--tcpping": "tcping",
    "-T": "tcping",
    "--multi": "multiping",
    "--multiping": "multiping",
    "--global": "multiping",
    "--api": "multiping",
    "-g": "multiping",
    "--mtcp": "mtcping",
    "--mtcping": "mtcping",
    "--mtcpping": "mtcping",
    "--cnping": "cnping",
    "--mmtr": "multimtr",
    "--multimtr": "multimtr",
    "--cnmtr": "cnmtr",
    "--http": "http",
    "--https": "http",
    "--curl": "http",
}

_MODE_SUBCOMMANDS: dict[str, PingMode] = {
    "mtr": "mtr",
    "trace": "mtr",
    "traceroute": "mtr",
    "dns": "dns",
    "nslookup": "dns",
    "dig": "dns",
    "tcp": "tcping",
    "tcping": "tcping",
    "tcpping": "tcping",
    "multi": "multiping",
    "mping": "multiping",
    "multiping": "multiping",
    "global": "multiping",
    "globalping": "multiping",
    "api": "multiping",
    "mtcp": "mtcping",
    "mtcping": "mtcping",
    "mtcpping": "mtcping",
    "cn": "cnping",
    "cnping": "cnping",
    "mmtr": "multimtr",
    "multimtr": "multimtr",
    "cnmtr": "cnmtr",
    "http": "http",
    "https": "http",
    "curl": "http",
}


@dataclass
class PingRequest:
    """Parsed user command parameters across ping, MTR, DNS-only, TCPing, multi-node, and HTTP modes."""

    raw_target: str = ""
    host: str = ""
    ip_version: IpVersionMode = "auto"
    count: int = 4
    dns_override: str = ""
    help_requested: bool = False
    mode: PingMode = "ping"
    port: int | None = None
    max_hops: int | None = None
    dns_servers: list[str] = field(default_factory=list)
    dns_record_type: str = ""
    locations: list[str] = field(default_factory=list)
    node_count: int | None = None
    api_provider: str = ""
    count_explicit: bool = False
    http_url: str = ""
    full_output: bool = False
    help_detailed: bool = False


@dataclass
class PingResult:
    """Structured result for a local ICMP ping execution."""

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


@dataclass
class TcpPingResult:
    """Structured result for a local TCPing execution."""

    ok: bool
    status: str
    target: str
    port: int = 80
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
    rtts_ms: list[float] = field(default_factory=list)
    refused_count: int = 0
    timeout_count: int = 0
    geo: IpGeoInfo | None = None
    geo_failed: bool = False
    error_message: str = ""
    block_reason: str = ""


@dataclass
class DnsLookupResult:
    """Structured result for a DNS-only (multi-DNS / multi-attempt) resolution."""

    ok: bool
    status: str
    target: str
    query_type: str = "A + AAAA"
    attempts_per_server: int = 1
    server_results: list[DnsServerQueryResult] = field(default_factory=list)
    unique_ips: list[str] = field(default_factory=list)
    unique_records: list[str] = field(default_factory=list)
    consistent: bool = True
    ip_geos: dict[str, IpGeoInfo] = field(default_factory=dict)
    error_message: str = ""
    block_reason: str = ""


@dataclass
class MtrResult:
    """Structured result for an MTR route trace."""

    ok: bool
    status: str
    target: str
    resolved_ip: str = ""
    ip_version: str = ""
    dns_server: str = ""
    backend: str = ""
    max_hops: int = 20
    probes_per_hop: int = 4
    reached_target: bool = False
    early_stopped: bool = False
    hops: list[MtrHop] = field(default_factory=list)
    route_summary: str = ""
    geo: IpGeoInfo | None = None
    geo_failed: bool = False
    error_message: str = ""
    block_reason: str = ""


def _is_ascii_digits(raw_value: str) -> bool:
    return bool(raw_value) and raw_value.isascii() and raw_value.isdigit()


def _parse_int_range(
    raw_value: str,
    *,
    label: str,
    min_val: int,
    max_val: int,
) -> tuple[int | None, str | None]:
    if not _is_ascii_digits(raw_value):
        return None, f"无效的{label}：{raw_value}，请输入 {min_val} ~ {max_val} 之间的整数。"
    val = int(raw_value)
    if val < min_val or val > max_val:
        return None, f"{label}必须在 {min_val} ~ {max_val} 之间（当前输入：{val}）。"
    return val, None


def _parse_count_value(raw_value: str, *, max_count: int) -> tuple[int | None, str | None]:
    return _parse_int_range(raw_value, label="Ping 次数", min_val=1, max_val=max_count)


def _consume_flag_value(
    tokens: list[str],
    idx: int,
    *,
    exact_flags: frozenset[str] = frozenset(),
    lower_flags: frozenset[str] = frozenset(),
    inline_re: re.Pattern[str] | None = None,
    missing_msg: str,
) -> tuple[bool, str, int, str | None]:
    """Match either `--flag value` or `--flag=value` / `-f5` and return (matched, value, next_idx, error)."""
    tok = tokens[idx]
    low = tok.lower()
    if tok in exact_flags or low in lower_flags:
        if idx + 1 >= len(tokens):
            return True, "", idx, missing_msg.format(tok=tok)
        return True, tokens[idx + 1], idx + 2, None
    if inline_re is not None:
        m = inline_re.fullmatch(tok)
        if m:
            val = m.group(1)
            if not val:
                return True, "", idx, missing_msg.format(tok=tok)
            return True, val, idx + 1, None
    return False, "", idx, None


# Short flags are case-sensitive (-N is node count, -n is packet count; -T is tcping, -t is DNS type;
# -P/-L are not valid aliases for -p/-l), while long flags (--count/--dns/--port/...) are case-insensitive.
_INLINE_COUNT_RE = re.compile(r"(?:-c|-n|(?i:--count))=?([0-9]+)")
_INLINE_DNS_RE = re.compile(r"(?:-d|(?i:-dns|--dns))=(.*)")
_INLINE_PORT_RE = re.compile(r"(?:-p|(?i:--port))=?([0-9]+)")
_INLINE_HOPS_RE = re.compile(r"(?:-H|(?i:--hops|--max-hops))=?([0-9]+)")
_INLINE_TYPE_RE = re.compile(r"(?:-t|(?i:--type))=(.*)")
_INLINE_LOC_RE = re.compile(r"(?:-l|(?i:--loc|--location|--locations))=(.*)")
_INLINE_NODES_RE = re.compile(r"(?:-N|(?i:--nodes|--limit))=?([0-9]+)")
_INLINE_PROV_RE = re.compile(r"(?i:--provider|--api-provider)=(.*)")


def parse_ping_args(
    raw_args: str,
    *,
    default_count: int = 4,
    max_count: int = 10,
    allow_custom_dns: bool = True,
    primary_cmd: str = "/ping",
    default_mode: PingMode = "ping",
    max_hops_limit: int = 30,
    max_nodes_limit: int = 12,
    mtr_default_count: int = 4,
) -> tuple[PingRequest | None, str | None]:
    """Parse command arguments across ping, MTR, DNS-only, TCPing, and multi-node API modes."""
    safe_default = max(1, min(default_count, max_count))
    cmd = primary_cmd.strip() or "/ping"
    text = (raw_args or "").strip()
    if not text:
        return PingRequest(count=safe_default, mode=default_mode, help_requested=True, help_detailed=False), None

    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()

    if not tokens:
        return PingRequest(count=safe_default, mode=default_mode, help_requested=True, help_detailed=False), None

    mode: PingMode = default_mode
    mode_explicit = default_mode != "ping"
    mode_inferred = False
    ip_version: IpVersionMode = "auto"
    count: int | None = None
    dns_tokens: list[str] = []
    port: int | None = None
    max_hops: int | None = None
    dns_record_type = ""
    locations: list[str] = []
    node_count: int | None = None
    api_provider = ""
    full_output = False
    positionals: list[str] = []

    def _set_mode(new_mode: PingMode) -> str | None:
        nonlocal mode, mode_explicit, mode_inferred
        if mode_explicit and not mode_inferred and mode != new_mode:
            return f"参数冲突：不能同时指定多种模式（{mode} 与 {new_mode}）。"
        mode = new_mode
        mode_explicit = True
        mode_inferred = False
        return None

    def _infer_mode(new_mode: PingMode) -> None:
        nonlocal mode, mode_explicit, mode_inferred
        if not mode_explicit:
            mode = new_mode
            mode_explicit = True
            mode_inferred = True
        elif mode_inferred and mode == "tcping" and new_mode == "multiping":
            # Allow -p 443 -l CN,HK regardless of flag order; once promoted, lock as multiping
            mode = "multiping"
            mode_inferred = False

    def _add_dns(val: str) -> str | None:
        if not allow_custom_dns:
            return "管理员已在后台禁用单次自定义 DNS 参数。"
        cleaned = val.strip()
        if not cleaned or cleaned.startswith("-"):
            return "DNS 参数缺少有效服务器地址，例如：-d 223.5.5.5 或 -d ali。"
        dns_tokens.append(cleaned)
        return None

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        low = tok.lower()

        if tok == "-h" or low in {"--help", "help", "帮助", "?"}:
            return PingRequest(count=safe_default, mode=mode, help_requested=True, help_detailed=True), None

        if tok == "-F" or low in _FULL_OUTPUT_FLAGS:
            full_output = True
            idx += 1
            continue

        # Subcommand mode selection as the very first token under /ping
        if idx == 0 and not mode_explicit and low in _MODE_SUBCOMMANDS:
            err = _set_mode(_MODE_SUBCOMMANDS[low])
            if err:
                return None, err
            idx += 1
            continue

        # Explicit mode flags (short flags are case-sensitive: -m, -D, -T, -g; long flags are case-insensitive)
        matched_mode_flag = _MODE_FLAGS.get(tok) if not tok.startswith("--") else _MODE_FLAGS.get(low)
        if matched_mode_flag is not None:
            err = _set_mode(matched_mode_flag)
            if err:
                return None, err
            idx += 1
            continue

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

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            exact_flags=frozenset({"-c", "-n"}),
            lower_flags=frozenset({"--count"}),
            inline_re=_INLINE_COUNT_RE,
            missing_msg="参数 `{tok}` 缺少次数数值，例如：`{tok} 4`。",
        )
        if matched:
            if err:
                return None, err
            parsed_count, err = _parse_count_value(val, max_count=max_count)
            if err:
                return None, err
            count = parsed_count
            idx = next_idx
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            exact_flags=frozenset({"-d"}),
            lower_flags=frozenset({"-dns", "--dns"}),
            inline_re=_INLINE_DNS_RE,
            missing_msg="参数 `{tok}` 缺少 DNS 服务器地址，例如：`{tok} 223.5.5.5`。",
        )
        if matched:
            if err:
                return None, err
            err = _add_dns(val)
            if err:
                return None, err
            idx = next_idx
            continue

        if tok.startswith(("@", "＠")) and len(tok) > 1:
            err = _add_dns(tok[1:])
            if err:
                return None, err
            idx += 1
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            exact_flags=frozenset({"-p"}),
            lower_flags=frozenset({"--port"}),
            inline_re=_INLINE_PORT_RE,
            missing_msg="参数 `{tok}` 缺少端口号，例如：`{tok} 443`。",
        )
        if matched:
            if err:
                return None, err
            parsed_port, err = _parse_int_range(val, label="TCP 端口", min_val=1, max_val=65535)
            if err:
                return None, err
            port = parsed_port
            _infer_mode("tcping")
            idx = next_idx
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            exact_flags=frozenset({"-H"}),
            lower_flags=frozenset({"--hops", "--max-hops"}),
            inline_re=_INLINE_HOPS_RE,
            missing_msg="参数 `{tok}` 缺少最大跳数，例如：`{tok} 20`。",
        )
        if matched:
            if err:
                return None, err
            parsed_hops, err = _parse_int_range(
                val, label="最大跳数", min_val=1, max_val=max_hops_limit
            )
            if err:
                return None, err
            max_hops = parsed_hops
            _infer_mode("mtr")
            idx = next_idx
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            exact_flags=frozenset({"-t"}),
            lower_flags=frozenset({"--type"}),
            inline_re=_INLINE_TYPE_RE,
            missing_msg="参数 `{tok}` 缺少 DNS 记录类型（支持：A / AAAA / CNAME / MX / TXT / NS / PTR）。",
        )
        if matched:
            if err:
                return None, err
            rec_type = val.strip().upper()
            if rec_type not in DNS_RECORD_TYPES:
                return None, f"不支持的 DNS 记录类型：{rec_type}（支持：A / AAAA / CNAME / MX / TXT / NS / PTR）。"
            dns_record_type = rec_type
            _infer_mode("dns")
            idx = next_idx
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            lower_flags=_LOC_FLAGS,
            inline_re=_INLINE_LOC_RE,
            missing_msg="参数 `{tok}` 缺少节点地区，例如：`{tok} CN,HK,JP,US,DE`。",
        )
        if matched:
            if err:
                return None, err
            loc_parts = parse_location_list(val)
            if not loc_parts:
                return None, "节点地区参数不能为空。"
            locations.extend(p for p in loc_parts if p not in locations)
            _infer_mode("multiping")
            idx = next_idx
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            exact_flags=frozenset({"-N"}),
            lower_flags=frozenset({"--nodes", "--limit"}),
            inline_re=_INLINE_NODES_RE,
            missing_msg="参数 `{tok}` 缺少节点数量，例如：`{tok} 6`。",
        )
        if matched:
            if err:
                return None, err
            parsed_nodes, err = _parse_int_range(
                val, label="节点数量", min_val=1, max_val=max_nodes_limit
            )
            if err:
                return None, err
            node_count = parsed_nodes
            _infer_mode("multiping")
            idx = next_idx
            continue

        matched, val, next_idx, err = _consume_flag_value(
            tokens,
            idx,
            lower_flags=_PROVIDER_FLAGS,
            inline_re=_INLINE_PROV_RE,
            missing_msg="参数 `{tok}` 缺少接口名称（支持：auto / globalping / check-host）。",
        )
        if matched:
            if err:
                return None, err
            prov = val.strip().lower()
            if prov == "checkhost":
                prov = "check-host"
            if prov not in {"auto", "globalping", "check-host"}:
                return None, f"不支持的多节点 API 接口：{prov}（支持：auto / globalping / check-host）。"
            api_provider = prov
            _infer_mode("multiping")
            idx = next_idx
            continue

        if tok.startswith("-"):
            dns_hint = "、-d <DNS>" if allow_custom_dns else ""
            return (
                None,
                f"不支持的参数：{tok}。可用参数：-4（仅 IPv4）、-6（仅 IPv6）、-c <次数>{dns_hint}、"
                "mtr / dns / tcp (-p <端口>) / multi (-l <地区> --nodes <数量>)、--help。",
            )

        positionals.append(tok)
        idx += 1

    # Validate mode-specific parameter compatibility
    if mode in {"multiping", "mtcping", "cnping", "multimtr", "cnmtr", "http"} and dns_tokens:
        return None, "参数冲突：多节点/远程探测由远端节点自行解析 DNS，不支持 -d / @DNS 参数。"
    if mode != "dns":
        if len(dns_tokens) > 1:
            return None, "参数冲突：请勿重复指定多个 DNS 服务器。"
        if dns_tokens and ("," in dns_tokens[0] or "，" in dns_tokens[0]):
            return None, "参数冲突：仅 DNS 模式支持同时指定多个 DNS（请使用 dns 子命令或 /dns）。"
    if mode == "http" and count is not None:
        return None, "参数冲突：HTTP 测速每节点仅请求一次，不支持 -c / -n 次数参数。"
    if mode in {"multimtr", "cnmtr"} and api_provider and api_provider != "globalping":
        return None, "参数冲突：多节点远程 MTR 仅支持 Globalping 接口，不支持其他 --provider。"
    if port is not None and mode not in {"tcping", "multiping", "mtcping", "cnping", "multimtr", "cnmtr"}:
        return None, f"参数冲突：端口参数 (-p) 仅适用于 TCPing / 多节点 Ping / 多节点 MTR 模式（当前模式：{mode}）。"
    if max_hops is not None and mode != "mtr":
        return None, f"参数冲突：最大跳数参数 (--hops) 仅适用于 MTR 模式（当前模式：{mode}）。"
    if dns_record_type and mode != "dns":
        return None, f"参数冲突：记录类型参数 (-t) 仅适用于仅 DNS 模式（当前模式：{mode}）。"
    if (locations or node_count is not None or api_provider) and mode not in {
        "multiping",
        "mtcping",
        "cnping",
        "multimtr",
        "cnmtr",
        "http",
    }:
        return None, f"参数冲突：多节点参数 (-l / --nodes / --provider) 仅适用于多节点模式（当前模式：{mode}）。"

    if not positionals:
        example_map = {
            "ping": f"{cmd} example.com",
            "mtr": f"{cmd} mtr example.com" if default_mode == "ping" else f"{cmd} example.com",
            "dns": f"{cmd} dns example.com" if default_mode == "ping" else f"{cmd} example.com",
            "tcping": f"{cmd} tcp example.com 443" if default_mode == "ping" else f"{cmd} example.com 443",
            "multiping": f"{cmd} multi example.com" if default_mode == "ping" else f"{cmd} example.com",
            "mtcping": f"{cmd} mtcp example.com 443" if default_mode == "ping" else f"{cmd} example.com 443",
            "cnping": f"{cmd} cn example.com" if default_mode == "ping" else f"{cmd} example.com",
            "multimtr": f"{cmd} mmtr example.com" if default_mode == "ping" else f"{cmd} example.com",
            "cnmtr": f"{cmd} cnmtr example.com" if default_mode == "ping" else f"{cmd} example.com",
            "http": f"{cmd} http https://example.com" if default_mode == "ping" else f"{cmd} https://example.com",
        }
        return None, f"请提供目标域名或 IP 地址，例如：{example_map[mode]}"

    # Natural chat shorthand: allow unambiguous Chinese location/carrier preset without -l
    # (e.g. "/cnping 电信 cloudflare.com", "/mping 日本 cloudflare.com")
    if mode in {"multiping", "mtcping", "cnping", "multimtr", "cnmtr", "http"} and len(positionals) == 2 and not locations:
        p0, p1 = positionals
        p0_loc = _is_natural_cjk_location(p0)
        p1_loc = _is_natural_cjk_location(p1)
        if p0_loc and not p1_loc:
            locations.extend(parse_location_list(p0))
            positionals = [p1]
        elif p1_loc and not p0_loc:
            locations.extend(parse_location_list(p1))
            positionals = [p0]
        elif p0_loc and p1_loc:
            return (
                None,
                f"未提供目标域名或 IP；若需指定多个地区请用逗号连接，例如：{cmd} -l {p0},{p1} example.com",
            )

    # Natural chat shorthand for DNS record types (e.g. "/dns baidu.com AAAA" or "/dns MX qq.com")
    if mode == "dns" and len(positionals) == 2 and not dns_record_type:
        p0, p1 = positionals
        if p1.upper() in DNS_RECORD_TYPES and p0.upper() not in DNS_RECORD_TYPES:
            dns_record_type = p1.upper()
            positionals = [p0]
        elif p0.upper() in DNS_RECORD_TYPES and p1.upper() not in DNS_RECORD_TYPES:
            dns_record_type = p0.upper()
            positionals = [p1]

    raw_target = ""
    if mode in {"tcping", "multiping", "mtcping", "cnping", "multimtr", "cnmtr"}:
        infer_scheme = mode in {"tcping", "mtcping"}
        if len(positionals) == 1:
            raw_target = positionals[0]
        elif len(positionals) == 2:
            first, second = positionals[0], positionals[1]
            # Only treat an EXPLICIT port on `first` (e.g. host:443 / https://host:8443) as already specified;
            # an inferred scheme default (https://example.com -> 443) must allow `second` to specify/override the port.
            _, first_port, _ = extract_host_and_port(first, infer_scheme_port=False)
            if _is_ascii_digits(second):
                second_val = int(second)
                if port is None and first_port is None:
                    # Stable protocol boundary: explicit TCPing modes always take port;
                    # ICMP/multi/MTR modes treat 1..10 (fixed constant, independent of max_count) as count
                    # and >10 (e.g. 22, 80, 443) as TCP port.
                    if infer_scheme or count is not None or second_val > _MAX_POSITIONAL_COUNT:
                        parsed_port, err = _parse_int_range(
                            second, label="TCP 端口", min_val=1, max_val=65535
                        )
                        if err:
                            return None, err
                        port = parsed_port
                    else:
                        parsed_count, err = _parse_count_value(second, max_count=max_count)
                        if err:
                            return None, err
                        count = parsed_count
                    raw_target = first
                elif count is None and len(second) <= 4 and second_val <= max_count:
                    parsed_count, err = _parse_count_value(second, max_count=max_count)
                    if err:
                        return None, err
                    count = parsed_count
                    raw_target = first
                elif port is not None or first_port is not None:
                    existing_p = port if port is not None else first_port
                    return None, f"参数冲突：已指定端口 {existing_p}，无法再将 `{second}` 解析为端口或次数（次数范围 1 ~ {max_count}）。"
                else:
                    return None, f"参数过多或无法识别：{' '.join(positionals)}。用法示例：{cmd} example.com 443"
            else:
                return None, f"参数过多或无法识别：{' '.join(positionals)}。用法示例：{cmd} example.com 443"
        elif len(positionals) == 3 and port is None and count is None:
            first, second, third = positionals
            parsed_port, err = _parse_int_range(second, label="TCP 端口", min_val=1, max_val=65535)
            if err:
                return None, err
            parsed_count, err = _parse_count_value(third, max_count=max_count)
            if err:
                return None, err
            raw_target = first
            port = parsed_port
            count = parsed_count
        else:
            return None, f"参数过多：{' '.join(positionals)}。请一次仅指定一个目标。"
    else:
        if len(positionals) == 1:
            raw_target = positionals[0]
        elif len(positionals) == 2 and count is None:
            first, second = positionals[0], positionals[1]
            if _is_ascii_digits(second) and len(second) <= 4:
                parsed_count, err = _parse_count_value(second, max_count=max_count)
                if err:
                    return None, err
                count = parsed_count
                raw_target = first
            elif _is_ascii_digits(first) and len(first) <= 4:
                parsed_count, err = _parse_count_value(first, max_count=max_count)
                if err:
                    return None, err
                count = parsed_count
                raw_target = second
            else:
                return None, f"参数过多或无法识别：{' '.join(positionals)}。请一次仅指定一个目标。"
        else:
            return None, f"参数过多：{' '.join(positionals)}。请一次仅指定一个目标。"

    http_url = ""
    if mode in {"tcping", "multiping", "mtcping", "cnping", "multimtr", "cnmtr"}:
        # Separate explicit :port from inferred http/https scheme defaults:
        # explicit :port conflicts with a different -p/positional port, whereas scheme defaults
        # (e.g. https://example.com) only apply when no explicit port was given.
        host, explicit_port, port_err = extract_host_and_port(
            raw_target,
            infer_scheme_port=False,
        )
        if port_err:
            return None, port_err
        if not host:
            return None, f"无效的目标地址：{raw_target}"
        if explicit_port is not None:
            if port is not None and port != explicit_port:
                return None, f"参数冲突：目标地址中指定了端口 {explicit_port}，但 -p 指定了端口 {port}。"
            port = explicit_port
        elif port is None and mode in {"tcping", "mtcping"}:
            _, inferred_port, _ = extract_host_and_port(raw_target, infer_scheme_port=True)
            if inferred_port is not None:
                port = inferred_port
    elif mode == "http":
        cleaned_url = raw_target.strip().strip("\"'`<>")
        if "://" not in cleaned_url:
            cleaned_url = f"https://{cleaned_url}"
        try:
            parsed_u = urlsplit(cleaned_url)
        except ValueError:
            return None, f"无效的 URL 地址：{raw_target}"
        if (parsed_u.scheme or "").lower() not in {"http", "https"}:
            return None, f"仅支持 HTTP 或 HTTPS URL：{raw_target}"
        if parsed_u.username or parsed_u.password:
            return None, "URL 中不允许携带账号密码信息。"
        host = normalize_target(cleaned_url)
        if not host:
            return None, f"无效的 URL 主机名：{raw_target}"
        http_url = cleaned_url
    else:
        host = normalize_target(raw_target)
        if not host:
            return None, f"无效的目标地址：{raw_target}"

    count_explicit = count is not None
    if count is None:
        if mode == "dns":
            resolved_count = 1
        elif mode == "mtr":
            resolved_count = max(1, min(mtr_default_count, max_count))
        elif mode in {"multiping", "mtcping", "cnping"}:
            resolved_count = min(4, max_count)
        elif mode in {"multimtr", "cnmtr"}:
            resolved_count = min(3, max_count)
        else:
            resolved_count = safe_default
    else:
        resolved_count = count

    return (
        PingRequest(
            raw_target=raw_target,
            host=host,
            ip_version=ip_version,
            count=resolved_count,
            dns_override=dns_tokens[0] if dns_tokens else "",
            help_requested=False,
            mode=mode,
            port=port,
            max_hops=max_hops,
            dns_servers=dns_tokens,
            dns_record_type=dns_record_type,
            locations=locations,
            node_count=node_count,
            api_provider=api_provider,
            count_explicit=count_explicit,
            http_url=http_url,
            full_output=full_output,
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
    """Async orchestrator for local ICMP ping, TCPing, MTR, multi-DNS lookup, and public API multi-node ping."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter
        self._dns = DnsResolver(session_getter)
        self._geo = GeoLookupService(session_getter)
        self._multiping = MultiPingService(session_getter)

    async def _resolve_and_guard_target(
        self,
        request: PingRequest,
        *,
        block_local_ip: bool,
        extra_blocked_cidrs: list[str],
        allowed_targets: list[str],
        default_dns_server: str,
        dns_timeout: int,
        geo_proxy: str,
    ) -> tuple[str, list[str], str, bool, str, str, str]:
        """Validate DNS spec, check local hostname, resolve target, and validate all resolved IPs.

        Returns (selected_ip, other_ips, dns_label, is_ipv6, status_err, block_reason, error_message).
        When status_err is empty, resolution & security checks passed.
        """
        host = request.host
        target_is_literal = _is_literal_ip(host)

        is_user_dns = bool(request.dns_override)
        raw_dns = request.dns_override if is_user_dns else default_dns_server
        dns_spec, dns_err = parse_dns_spec(raw_dns)
        if dns_err or dns_spec is None:
            return "", [], str(raw_dns or "").strip(), False, "error", "", dns_err or "无效的 DNS 服务器配置。"

        if is_user_dns and dns_spec.is_custom:
            dns_block = await self._dns.validate_user_dns_spec(
                dns_spec,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs,
                allowed_targets=allowed_targets,
                timeout_seconds=dns_timeout,
            )
            if dns_block:
                return "", [], dns_spec.label, False, "blocked", dns_block, dns_block

        dns_label = ""
        if not target_is_literal and (dns_spec.is_custom or is_user_dns):
            dns_label = dns_spec.label

        host_block = is_blocked_local_hostname(
            host,
            block_local_ip=block_local_ip,
            allowed_targets=allowed_targets,
        )
        if host_block:
            return (
                "",
                [],
                dns_label,
                False,
                "blocked",
                host_block,
                f"目标属于禁止探测的本地/内网地址（{host_block}）",
            )

        resolved_ips, resolve_err = await self.resolve_target(
            host,
            ip_version=request.ip_version,
            dns_spec=dns_spec,
            timeout_seconds=dns_timeout,
            proxy=geo_proxy,
        )
        if resolve_err or not resolved_ips:
            return (
                "",
                [],
                dns_label,
                False,
                "dns_failed",
                "",
                resolve_err or "DNS 解析失败：未找到可用的 IP 记录。",
            )

        for ip_candidate in resolved_ips:
            block_reason = classify_blocked_ip(
                ip_candidate,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs,
                allowed_targets=allowed_targets,
                original_host=host,
            )
            if block_reason:
                return (
                    "",
                    [],
                    dns_label,
                    False,
                    "blocked",
                    block_reason,
                    f"目标解析到禁止探测的本地/内网或受限地址（{block_reason}）",
                )

        selected_ip = resolved_ips[0]
        other_ips = resolved_ips[1:5]
        ip_obj = ipaddress.ip_address(strip_ip_zone(selected_ip))
        return selected_ip, other_ips, dns_label, ip_obj.version == 6, "", "", ""

    @staticmethod
    async def _finish_geo_task(
        geo_task: asyncio.Task[tuple[IpGeoInfo | None, bool]] | None,
        *,
        cancel: bool,
    ) -> tuple[IpGeoInfo | None, bool]:
        if geo_task is None:
            return None, False
        if cancel:
            geo_task.cancel()
            try:
                await geo_task
            except (asyncio.CancelledError, Exception):
                pass
            return None, False
        return await geo_task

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
        city_name_zh: bool = True,
        ping_backend: PingBackendMode = "auto",
        default_dns_server: str = "system",
        dns_timeout: int = 4,
    ) -> PingResult:
        """Resolve target, enforce IP security checks, run local ICMP ping, and optionally query IP geo."""
        host = request.host
        selected_ip, other_ips, dns_label, is_ipv6, status_err, block_reason, err_msg = (
            await self._resolve_and_guard_target(
                request,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs or [],
                allowed_targets=allowed_targets or [],
                default_dns_server=default_dns_server,
                dns_timeout=dns_timeout,
                geo_proxy=geo_proxy,
            )
        )
        if status_err:
            return PingResult(
                ok=False,
                status=status_err,
                target=host,
                dns_server=dns_label,
                block_reason=block_reason,
                error_message=err_msg,
            )

        ip_version_label = "IPv6" if is_ipv6 else "IPv4"
        geo_task: asyncio.Task[tuple[IpGeoInfo | None, bool]] | None = None
        if show_ip_location:
            geo_task = asyncio.create_task(
                self.lookup_ip_location(
                    selected_ip,
                    provider=ip_geo_provider,
                    timeout_seconds=ip_geo_timeout,
                    proxy=geo_proxy,
                    city_name_zh=city_name_zh,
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
            geo_info, geo_failed = await self._finish_geo_task(
                geo_task,
                cancel=status in {"permission_denied", "tool_missing", "error"},
            )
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

    async def execute_tcping(
        self,
        request: PingRequest,
        *,
        default_tcp_port: int = 80,
        timeout_seconds: int = 3,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        show_ip_location: bool = True,
        ip_geo_provider: str = "auto",
        ip_geo_timeout: int = 4,
        geo_proxy: str = "",
        city_name_zh: bool = True,
        default_dns_server: str = "system",
        dns_timeout: int = 4,
    ) -> TcpPingResult:
        """Resolve target, enforce IP security checks, run TCPing handshake probes, and query IP geo."""
        host = request.host
        port = request.port if request.port is not None else max(1, min(int(default_tcp_port), 65535))

        selected_ip, other_ips, dns_label, is_ipv6, status_err, block_reason, err_msg = (
            await self._resolve_and_guard_target(
                request,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs or [],
                allowed_targets=allowed_targets or [],
                default_dns_server=default_dns_server,
                dns_timeout=dns_timeout,
                geo_proxy=geo_proxy,
            )
        )
        if status_err:
            return TcpPingResult(
                ok=False,
                status=status_err,
                target=host,
                port=port,
                dns_server=dns_label,
                block_reason=block_reason,
                error_message=err_msg,
            )

        ip_version_label = "IPv6" if is_ipv6 else "IPv4"
        geo_task: asyncio.Task[tuple[IpGeoInfo | None, bool]] | None = None
        if show_ip_location:
            geo_task = asyncio.create_task(
                self.lookup_ip_location(
                    selected_ip,
                    provider=ip_geo_provider,
                    timeout_seconds=ip_geo_timeout,
                    proxy=geo_proxy,
                    city_name_zh=city_name_zh,
                )
            )

        try:
            tcp_data = await self._run_tcp_probe(
                selected_ip,
                port=port,
                count=request.count,
                timeout_seconds=timeout_seconds,
            )
            status = tcp_data.get("status", "error")
            geo_info, geo_failed = await self._finish_geo_task(
                geo_task,
                cancel=status == "error",
            )
        except BaseException:
            if geo_task is not None and not geo_task.done():
                geo_task.cancel()
            raise

        return TcpPingResult(
            ok=status in {"ok", "partial_loss"},
            status=status,
            target=host,
            port=port,
            resolved_ip=selected_ip,
            ip_version=ip_version_label,
            dns_server=dns_label,
            other_ips=other_ips,
            sent=int(tcp_data.get("sent", 0) or 0),
            received=int(tcp_data.get("received", 0) or 0),
            lost=int(tcp_data.get("lost", 0) or 0),
            loss_pct=float(tcp_data.get("loss_pct", 100.0)),
            min_ms=tcp_data.get("min_ms"),
            avg_ms=tcp_data.get("avg_ms"),
            max_ms=tcp_data.get("max_ms"),
            mdev_ms=tcp_data.get("mdev_ms"),
            rtts_ms=list(tcp_data.get("rtts_ms") or []),
            refused_count=int(tcp_data.get("refused_count", 0) or 0),
            timeout_count=int(tcp_data.get("timeout_count", 0) or 0),
            geo=geo_info,
            geo_failed=geo_failed,
            error_message=str(tcp_data.get("error_message") or ""),
        )

    async def execute_dns_lookup(
        self,
        request: PingRequest,
        *,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        show_ip_location: bool = True,
        ip_geo_provider: str = "auto",
        ip_geo_timeout: int = 4,
        geo_proxy: str = "",
        city_name_zh: bool = True,
        default_dns_servers: list[str] | tuple[str, ...] = DEFAULT_MULTI_DNS_PRESETS,
        max_dns_servers: int = 8,
        dns_timeout: int = 4,
    ) -> DnsLookupResult:
        """Run DNS-only resolution across one or more DNS servers for 1..N attempts."""
        host = request.host
        extra_cidrs = extra_blocked_cidrs or []
        whitelist = allowed_targets or []
        rec_type = request.dns_record_type.strip().upper()
        query_host = host

        if _is_literal_ip(host):
            if not rec_type:
                rec_type = "PTR"
            if rec_type == "PTR":
                ip_block = classify_blocked_ip(
                    host,
                    block_local_ip=block_local_ip,
                    extra_blocked_cidrs=extra_cidrs,
                    allowed_targets=whitelist,
                    original_host=host,
                )
                if ip_block:
                    return DnsLookupResult(
                        ok=False,
                        status="blocked",
                        target=host,
                        block_reason=ip_block,
                        error_message=f"目标 IP 属于禁止查询的本地/受限地址（{ip_block}）",
                    )
                query_host = ipaddress.ip_address(strip_ip_zone(host)).reverse_pointer
            else:
                return DnsLookupResult(
                    ok=False,
                    status="error",
                    target=host,
                    error_message=f"目标 {host} 已是 IP 地址，无法查询 {rec_type} 记录（仅支持反查 PTR）。",
                )
        else:
            host_block = is_blocked_local_hostname(
                host,
                block_local_ip=block_local_ip,
                allowed_targets=whitelist,
            )
            if host_block:
                return DnsLookupResult(
                    ok=False,
                    status="blocked",
                    target=host,
                    block_reason=host_block,
                    error_message=f"目标属于禁止解析的本地主机名（{host_block}）",
                )

        is_user_dns = bool(request.dns_servers)
        raw_servers = list(request.dns_servers) if is_user_dns else list(default_dns_servers or DEFAULT_MULTI_DNS_PRESETS)
        specs, parse_err = parse_multi_dns_specs(raw_servers, max_servers=max(1, int(max_dns_servers)))
        if parse_err or not specs:
            return DnsLookupResult(
                ok=False,
                status="error",
                target=host,
                error_message=parse_err or "未找到有效的 DNS 服务器配置。",
            )
        # System getaddrinfo only supports A/AAAA; skip default 'system' for MX/TXT/CNAME/NS/PTR
        if not is_user_dns and rec_type not in {"", "A", "AAAA"}:
            custom_only = [s for s in specs if s.is_custom]
            if custom_only:
                specs = custom_only

        if is_user_dns:
            for spec in specs:
                if spec.is_custom:
                    dns_block = await self._dns.validate_user_dns_spec(
                        spec,
                        block_local_ip=block_local_ip,
                        extra_blocked_cidrs=extra_cidrs,
                        allowed_targets=whitelist,
                        timeout_seconds=dns_timeout,
                    )
                    if dns_block:
                        return DnsLookupResult(
                            ok=False,
                            status="blocked",
                            target=host,
                            block_reason=dns_block,
                            error_message=dns_block,
                        )

        if rec_type:
            query_type_label = rec_type
        elif request.ip_version == "v4":
            query_type_label = "A"
        elif request.ip_version == "v6":
            query_type_label = "AAAA"
        else:
            query_type_label = "A + AAAA"

        server_results = await self._dns.query_multi_servers(
            query_host,
            dns_specs=specs,
            ip_version=request.ip_version,
            record_type=rec_type,
            attempts=request.count,
            timeout_seconds=dns_timeout,
            proxy=geo_proxy,
        )

        unique_ips: list[str] = []
        unique_records: list[str] = []
        answer_sets: list[frozenset[str]] = []

        for sres in server_results:
            if not sres.ok:
                continue
            cur_answers: set[str] = set()
            for ip in sres.ips:
                if ip not in unique_ips:
                    unique_ips.append(ip)
            for rec in sres.records:
                if rec_type:
                    if rec.rtype == rec_type:
                        cur_answers.add(rec.value)
                        if rec.value not in unique_records:
                            unique_records.append(rec.value)
                elif rec.rtype in {"A", "AAAA"}:
                    cur_answers.add(rec.value)
                    if rec.value not in unique_records:
                        unique_records.append(rec.value)
            if cur_answers:
                answer_sets.append(frozenset(cur_answers))

        any_ok = any(s.ok for s in server_results)
        all_ok = all(s.ok for s in server_results)
        consistent = len(set(answer_sets)) <= 1 if answer_sets else True

        ip_geos: dict[str, IpGeoInfo] = {}
        if show_ip_location and unique_ips:
            public_top = [ip for ip in unique_ips if is_public_routable_ip(ip)][:3]
            if public_top:
                geo_pairs = await asyncio.gather(
                    *(
                        self.lookup_ip_location(
                            ip,
                            provider=ip_geo_provider,
                            timeout_seconds=ip_geo_timeout,
                            proxy=geo_proxy,
                            city_name_zh=city_name_zh,
                        )
                        for ip in public_top
                    )
                )
                for ip, (geo_info, _failed) in zip(public_top, geo_pairs, strict=True):
                    if geo_info is not None:
                        ip_geos[ip] = geo_info

        status = "ok" if all_ok else ("partial" if any_ok else "dns_failed")
        return DnsLookupResult(
            ok=any_ok,
            status=status,
            target=host,
            query_type=query_type_label,
            attempts_per_server=request.count,
            server_results=server_results,
            unique_ips=unique_ips,
            unique_records=unique_records,
            consistent=consistent,
            ip_geos=ip_geos,
            error_message="" if any_ok else "所有 DNS 服务器均解析失败。",
        )

    async def execute_mtr(
        self,
        request: PingRequest,
        *,
        timeout_seconds: int = 2,
        default_max_hops: int = 20,
        max_hops_limit: int = 30,
        hide_private_mtr_hops: bool = True,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        show_ip_location: bool = True,
        need_hop_geo: bool = False,
        ip_geo_provider: str = "auto",
        ip_geo_timeout: int = 4,
        geo_proxy: str = "",
        city_name_zh: bool = True,
        mtr_backend: MtrBackendMode = "auto",
        default_dns_server: str = "system",
        dns_timeout: int = 4,
    ) -> MtrResult:
        """Resolve target, enforce IP security checks, run MTR route trace, and query target & per-hop IP geo."""
        host = request.host
        hops_limit = max(1, min(request.max_hops or default_max_hops, max_hops_limit))

        selected_ip, _other_ips, dns_label, is_ipv6, status_err, block_reason, err_msg = (
            await self._resolve_and_guard_target(
                request,
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs or [],
                allowed_targets=allowed_targets or [],
                default_dns_server=default_dns_server,
                dns_timeout=dns_timeout,
                geo_proxy=geo_proxy,
            )
        )
        if status_err:
            return MtrResult(
                ok=False,
                status=status_err,
                target=host,
                dns_server=dns_label,
                max_hops=hops_limit,
                probes_per_hop=request.count,
                block_reason=block_reason,
                error_message=err_msg,
            )

        ip_version_label = "IPv6" if is_ipv6 else "IPv4"
        geo_task: asyncio.Task[tuple[IpGeoInfo | None, bool]] | None = None
        if show_ip_location:
            geo_task = asyncio.create_task(
                self.lookup_ip_location(
                    selected_ip,
                    provider=ip_geo_provider,
                    timeout_seconds=ip_geo_timeout,
                    proxy=geo_proxy,
                    city_name_zh=city_name_zh,
                )
            )

        try:
            mtr_data = await self._run_mtr_probe(
                selected_ip,
                is_ipv6=is_ipv6,
                max_hops=hops_limit,
                count=request.count,
                timeout_seconds=timeout_seconds,
                mtr_backend=mtr_backend,
            )
            status = str(mtr_data.get("status") or "error")
            geo_info, geo_failed = await self._finish_geo_task(
                geo_task,
                cancel=status in {"permission_denied", "tool_missing", "error"},
            )
        except BaseException:
            if geo_task is not None and not geo_task.done():
                geo_task.cancel()
            raise

        raw_hops: list[MtrHop] = list(mtr_data.get("hops") or [])
        safe_hops = mask_private_hops(
            raw_hops,
            target_ip=selected_ip,
            hide_private_hops=bool(block_local_ip and hide_private_mtr_hops),
        )

        if safe_hops and status in {"ok", "partial"}:
            hop_geo_map: dict[str, IpGeoInfo] = {}
            # Strict privacy/config contract: when show_ip_location=False, make ZERO external IP geo requests.
            if show_ip_location:
                if geo_info is not None and selected_ip:
                    hop_geo_map[selected_ip] = geo_info

                to_lookup: list[str] = []
                for hop in safe_hops:
                    if not hop.ip or hop.masked:
                        continue
                    if hop.ip in hop_geo_map or hop.ip in to_lookup:
                        continue
                    if is_public_routable_ip(hop.ip):
                        to_lookup.append(hop.ip)
                    else:
                        hop_geo_map[hop.ip] = IpGeoInfo(location="内网", provider="local")

                if to_lookup:
                    batch_geos = await self.lookup_ip_locations(
                        to_lookup,
                        provider=ip_geo_provider,
                        timeout_seconds=ip_geo_timeout,
                        proxy=geo_proxy,
                        city_name_zh=city_name_zh,
                    )
                    hop_geo_map.update(batch_geos)

            for hop in safe_hops:
                if hop.ip and not hop.masked:
                    if hop.ip in hop_geo_map:
                        hop.geo = hop_geo_map[hop.ip]
                        hop.asn = normalize_asn(hop.geo.asn)
                    hop.route_tag = classify_hop_route(
                        hop.ip,
                        hop.asn,
                        hop.geo.isp if hop.geo else "",
                    )

        route_summary = summarize_route_path([h.route_tag for h in safe_hops])
        actual_probes = int(mtr_data.get("probes_per_hop") or request.count)

        return MtrResult(
            ok=status in {"ok", "partial"},
            status=status,
            target=host,
            resolved_ip=selected_ip,
            ip_version=ip_version_label,
            dns_server=dns_label,
            backend=str(mtr_data.get("backend") or ""),
            max_hops=hops_limit,
            probes_per_hop=actual_probes,
            reached_target=bool(mtr_data.get("reached_target", False)),
            early_stopped=bool(mtr_data.get("early_stopped", False)),
            hops=safe_hops,
            route_summary=route_summary,
            geo=geo_info,
            geo_failed=geo_failed,
            error_message=str(mtr_data.get("error_message") or ""),
        )

    @staticmethod
    def _guard_remote_target(
        request: PingRequest,
        *,
        block_local_ip: bool,
        extra_blocked_cidrs: list[str],
        allowed_targets: list[str],
    ) -> tuple[str, str, str]:
        """Validate target hostname/literal IP before dispatching to remote public APIs.

        Returns (status_err, block_reason, error_message); status_err is empty when allowed.
        """
        host = request.host
        host_block = is_blocked_local_hostname(
            host,
            block_local_ip=block_local_ip,
            allowed_targets=allowed_targets,
        )
        if host_block:
            return (
                "blocked",
                host_block,
                f"目标属于禁止探测的本地/内网主机名（{host_block}）",
            )

        if _is_literal_ip(host):
            ip_obj = ipaddress.ip_address(strip_ip_zone(host))
            if request.ip_version == "v4" and ip_obj.version != 4:
                return (
                    "error",
                    "",
                    f"目标 {host} 是 IPv6 地址，无法使用仅 IPv4 (-4) 模式。",
                )
            if request.ip_version == "v6" and ip_obj.version != 6:
                return (
                    "error",
                    "",
                    f"目标 {host} 是 IPv4 地址，无法使用仅 IPv6 (-6) 模式。",
                )
            block_reason = classify_blocked_ip(
                str(ip_obj),
                block_local_ip=block_local_ip,
                extra_blocked_cidrs=extra_blocked_cidrs,
                allowed_targets=allowed_targets,
                original_host=host,
            )
            if block_reason:
                return (
                    "blocked",
                    block_reason,
                    f"目标属于禁止探测的本地/内网或受限地址（{block_reason}）",
                )
        return "", "", ""

    @staticmethod
    def _resolve_multi_node_count(
        request: PingRequest,
        *,
        default_nodes: int,
        max_nodes: int,
        locs: list[str],
        fallback_nodes: int = 6,
    ) -> int:
        """Compute node count so explicit --nodes, explicit -l, cn9 matrix, or auto (0) match expectations."""
        matrix_slots = sum(9 if loc.strip().lower() == CN_MATRIX_TOKEN else 1 for loc in locs)
        if request.node_count is not None:
            raw = request.node_count
        elif request.locations:
            raw = matrix_slots or fallback_nodes
        elif default_nodes <= 0:
            raw = matrix_slots or fallback_nodes
        else:
            raw = default_nodes
        return max(1, min(raw, max_nodes))

    async def execute_multiping(
        self,
        request: PingRequest,
        *,
        multiping_provider: MultiPingProviderMode = "auto",
        default_nodes: int = 0,
        max_nodes: int = 12,
        default_locations: list[str] | tuple[str, ...] = DEFAULT_MULTIPING_LOCATIONS,
        default_tcp_port: int | None = None,
        multiping_timeout: int = 20,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        geo_proxy: str = "",
        globalping_token: str = "",
    ) -> MultiPingResult:
        """Validate target locally, then run distributed Ping or TCPing via public multi-node APIs."""
        host = request.host
        effective_port = request.port
        if request.mode == "mtcping" and effective_port is None:
            effective_port = max(1, min(int(default_tcp_port or 80), 65535))

        status_err, block_reason, err_msg = self._guard_remote_target(
            request,
            block_local_ip=block_local_ip,
            extra_blocked_cidrs=extra_blocked_cidrs or [],
            allowed_targets=allowed_targets or [],
        )
        if status_err:
            return MultiPingResult(
                ok=False,
                status=status_err,
                target=host,
                port=effective_port,
                block_reason=block_reason,
                error_message=err_msg,
            )

        is_cn_mode = request.mode == "cnping"
        if is_cn_mode:
            if request.api_provider == "check-host":
                return MultiPingResult(
                    ok=False,
                    status="error",
                    target=host,
                    provider="check-host",
                    port=effective_port,
                    group_by_carrier=True,
                    error_message="国内三网探测（/cnping）需要中国大陆分运营商探针，Check-Host 不包含中国大陆节点，请使用 Globalping。",
                )
            if request.locations:
                foreign_locs = [loc for loc in request.locations if not _is_cn_location(loc)]
                if foreign_locs:
                    return MultiPingResult(
                        ok=False,
                        status="error",
                        target=host,
                        provider="globalping",
                        port=effective_port,
                        group_by_carrier=True,
                        error_message=(
                            f"/cnping 仅用于国内三网探测，不支持非国内地区：{', '.join(foreign_locs)}。"
                            "如需测全球节点请使用 /mping。"
                        ),
                    )
            # Check-Host has no mainland China probes; domestic mode always uses Globalping
            provider: MultiPingProviderMode = "globalping"
        elif request.api_provider in {"auto", "globalping", "check-host"}:
            provider = request.api_provider  # type: ignore[assignment]
        else:
            provider = multiping_provider

        locs = list(request.locations) if request.locations else list(default_locations or [])
        if is_cn_mode:
            locs = [loc for loc in locs if _is_cn_location(loc)] or list(DEFAULT_CN_LOCATIONS)
        node_limit = self._resolve_multi_node_count(
            request,
            default_nodes=default_nodes,
            max_nodes=max_nodes,
            locs=locs,
            fallback_nodes=6,
        )

        res = await self._multiping.execute(
            host,
            provider=provider,
            ip_version=request.ip_version,
            packets=min(request.count, 5),
            node_count=node_limit,
            locations=locs,
            port=effective_port,
            timeout_seconds=multiping_timeout,
            proxy=geo_proxy,
            globalping_token=globalping_token,
            cn_only=is_cn_mode,
        )
        if is_cn_mode:
            res.group_by_carrier = True
        return res

    async def execute_multimtr(
        self,
        request: PingRequest,
        *,
        default_nodes: int = 3,
        max_nodes: int = 6,
        default_locations: list[str] | tuple[str, ...] = DEFAULT_MULTIPING_LOCATIONS,
        multiping_timeout: int = 25,
        hide_private_mtr_hops: bool = True,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        show_ip_location: bool = True,
        need_hop_geo: bool = False,
        ip_geo_provider: str = "auto",
        ip_geo_timeout: int = 4,
        geo_proxy: str = "",
        city_name_zh: bool = True,
        globalping_token: str = "",
    ) -> MultiMtrResult:
        """Run distributed MTR from remote Globalping probes, enriching hop geo & route tags."""
        host = request.host
        is_cn_mtr = request.mode == "cnmtr"
        status_err, block_reason, err_msg = self._guard_remote_target(
            request,
            block_local_ip=block_local_ip,
            extra_blocked_cidrs=extra_blocked_cidrs or [],
            allowed_targets=allowed_targets or [],
        )
        if status_err:
            return MultiMtrResult(
                ok=False,
                status=status_err,
                target=host,
                port=request.port,
                block_reason=block_reason,
                error_message=err_msg,
                group_by_carrier=is_cn_mtr,
            )

        if is_cn_mtr and request.locations:
            foreign_locs = [loc for loc in request.locations if not _is_cn_location(loc)]
            if foreign_locs:
                return MultiMtrResult(
                    ok=False,
                    status="error",
                    target=host,
                    port=request.port,
                    group_by_carrier=True,
                    error_message=(
                        f"/cnmtr 仅用于国内三网远程 MTR，不支持非国内地区：{', '.join(foreign_locs)}。"
                        "如需测全球路由请使用 /mmtr。"
                    ),
                )

        locs = list(request.locations) if request.locations else list(default_locations or [])
        if is_cn_mtr:
            locs = [loc for loc in locs if _is_cn_location(loc)] or list(DEFAULT_CN_LOCATIONS)
        node_limit = self._resolve_multi_node_count(
            request,
            default_nodes=default_nodes,
            max_nodes=max_nodes,
            locs=locs,
            fallback_nodes=3,
        )

        res = await self._multiping.execute_mtr(
            host,
            ip_version=request.ip_version,
            packets=min(request.count, 5),
            node_count=node_limit,
            locations=locs,
            port=request.port,
            timeout_seconds=multiping_timeout,
            proxy=geo_proxy,
            globalping_token=globalping_token,
            cn_only=is_cn_mtr,
        )
        if is_cn_mtr:
            res.group_by_carrier = True

        if res.nodes and block_local_ip and hide_private_mtr_hops:
            for node in res.nodes:
                if node.hops:
                    node.hops = mask_private_hops(
                        node.hops,
                        target_ip=node.resolved_ip,
                        hide_private_hops=True,
                    )

        # Strict privacy/config contract: when show_ip_location=False, ZERO external IP geo calls.
        # Globalping already returns per-hop ASN so prefix + ASN route tags still work offline.
        if show_ip_location and res.nodes:
            unique_hop_ips: list[str] = []
            local_hop_ips: set[str] = set()
            for node in res.nodes:
                for hop in node.hops:
                    if not hop.ip or hop.masked:
                        continue
                    if is_public_routable_ip(hop.ip):
                        if hop.ip not in unique_hop_ips:
                            unique_hop_ips.append(hop.ip)
                    else:
                        local_hop_ips.add(hop.ip)

            hop_geo_map: dict[str, IpGeoInfo] = {
                ip: IpGeoInfo(location="内网", provider="local") for ip in local_hop_ips
            }
            if unique_hop_ips:
                fetched = await self.lookup_ip_locations(
                    unique_hop_ips[:60],
                    provider=ip_geo_provider,
                    timeout_seconds=ip_geo_timeout,
                    proxy=geo_proxy,
                    city_name_zh=city_name_zh,
                )
                hop_geo_map.update(fetched)

            for node in res.nodes:
                for hop in node.hops:
                    if hop.ip and not hop.masked and hop.ip in hop_geo_map:
                        hop.geo = hop_geo_map[hop.ip]
                        if not hop.asn:
                            hop.asn = normalize_asn(hop.geo.asn)
                        hop.route_tag = classify_hop_route(
                            hop.ip,
                            hop.asn,
                            hop.geo.isp,
                        )
                node.route_summary = summarize_route_path([h.route_tag for h in node.hops])
        elif res.nodes:
            for node in res.nodes:
                for hop in node.hops:
                    if hop.ip and not hop.masked:
                        hop.route_tag = classify_hop_route(hop.ip, hop.asn)
                node.route_summary = summarize_route_path([h.route_tag for h in node.hops])

        return res

    async def execute_http_probe(
        self,
        request: PingRequest,
        *,
        multiping_provider: MultiPingProviderMode = "auto",
        default_nodes: int = 0,
        max_nodes: int = 12,
        default_locations: list[str] | tuple[str, ...] = DEFAULT_MULTIPING_LOCATIONS,
        multiping_timeout: int = 20,
        block_local_ip: bool = True,
        extra_blocked_cidrs: list[str] | None = None,
        allowed_targets: list[str] | None = None,
        geo_proxy: str = "",
        globalping_token: str = "",
    ) -> MultiHttpResult:
        """Validate HTTP URL host locally, then run distributed HTTP timing check via public APIs."""
        url_str = request.http_url or f"https://{request.host}"
        status_err, block_reason, err_msg = self._guard_remote_target(
            request,
            block_local_ip=block_local_ip,
            extra_blocked_cidrs=extra_blocked_cidrs or [],
            allowed_targets=allowed_targets or [],
        )
        if status_err:
            return MultiHttpResult(
                ok=False,
                status=status_err,
                target=request.host,
                url=url_str,
                block_reason=block_reason,
                error_message=err_msg,
            )

        provider: MultiPingProviderMode = (
            request.api_provider  # type: ignore[assignment]
            if request.api_provider in {"auto", "globalping", "check-host"}
            else multiping_provider
        )
        locs = list(request.locations) if request.locations else list(default_locations or [])
        node_limit = self._resolve_multi_node_count(
            request,
            default_nodes=default_nodes,
            max_nodes=max_nodes,
            locs=locs,
            fallback_nodes=6,
        )

        return await self._multiping.execute_http(
            url_str,
            provider=provider,
            ip_version=request.ip_version,
            node_count=node_limit,
            locations=locs,
            timeout_seconds=multiping_timeout,
            proxy=geo_proxy,
            globalping_token=globalping_token,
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

    async def _run_tcp_probe(
        self,
        ip_str: str,
        *,
        port: int,
        count: int,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        return await run_tcp_probe(
            ip_str,
            port=port,
            count=count,
            timeout_seconds=timeout_seconds,
        )

    async def _run_mtr_probe(
        self,
        ip_str: str,
        *,
        is_ipv6: bool,
        max_hops: int,
        count: int,
        timeout_seconds: int,
        mtr_backend: MtrBackendMode = "auto",
    ) -> dict[str, Any]:
        return await run_mtr_probe(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
            mtr_backend=mtr_backend,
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
        if builtin_res.get("status") not in {"permission_denied", "error"}:
            return builtin_res

        sys_res = await self._run_ping_subprocess(
            ip_str,
            is_ipv6=is_ipv6,
            count=count,
            timeout_seconds=timeout_seconds,
        )
        if sys_res.get("status") != "tool_missing":
            return sys_res

        if builtin_res.get("status") == "error":
            return builtin_res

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
        city_name_zh: bool = True,
    ) -> tuple[IpGeoInfo | None, bool]:
        """Query geolocation/ISP info for an IP with TTL cache and provider fallback."""
        return await self._geo.lookup(
            ip_str,
            provider=provider,
            timeout_seconds=timeout_seconds,
            proxy=proxy,
            city_name_zh=city_name_zh,
        )

    async def lookup_ip_locations(
        self,
        ips: list[str],
        *,
        provider: str = "auto",
        timeout_seconds: int = 4,
        proxy: str = "",
        city_name_zh: bool = True,
    ) -> dict[str, IpGeoInfo]:
        """Batch-query geolocation for multiple IPs (respects mocked lookup_ip_location in tests)."""
        if not isinstance(self.lookup_ip_location, types.MethodType):
            pairs = await asyncio.gather(
                *(
                    self.lookup_ip_location(
                        ip,
                        provider=provider,
                        timeout_seconds=timeout_seconds,
                        proxy=proxy,
                        city_name_zh=city_name_zh,
                    )
                    for ip in ips
                )
            )
            return {
                ip: info
                for ip, (info, _failed) in zip(ips, pairs, strict=True)
                if info is not None
            }
        return await self._geo.lookup_batch(
            ips,
            provider=provider,
            timeout_seconds=timeout_seconds,
            proxy=proxy,
            city_name_zh=city_name_zh,
        )
