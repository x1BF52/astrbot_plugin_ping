"""Public API multi-node Ping, TCPing, MTR, and HTTP client (Globalping API v1 + Check-Host.net)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import logging
import re
import time
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import aiohttp

from .dns_resolver import IpVersionMode
from .domestic_matrix import (
    ALL_CN_CARRIER_ASNS,
    REGION_CITY_PRIORITY,
    CnMatrixReport,
    CnSlot,
    build_cn_matrix_plan,
    classify_cn_region,
    populate_cn_matrix,
)
from .localization import (
    CM_ASNS,
    COUNTRY_ZH,
    CT_ASNS,
    CU_ASNS,
    classify_cn_carrier,
    format_node_location,
    parse_asn_number,
)
from .mtr_probe import MtrHop
from .route_classifier import classify_hop_route, normalize_asn, summarize_route_path

_logger = logging.getLogger(__name__)

MultiPingProviderMode = Literal["auto", "globalping", "check-host"]

_GLOBALPING_BASE = "https://api.globalping.io/v1/measurements"
_GLOBALPING_PROBES_URL = "https://api.globalping.io/v1/probes"
_PROBES_CACHE_TTL_SECONDS = 900.0
_PROBES_STALE_TTL_SECONDS = 7200.0
_PROBES_FAILURE_COOLDOWN_SECONDS = 10.0
_CHECKHOST_PING_URL = "https://check-host.net/check-ping"
_CHECKHOST_TCP_URL = "https://check-host.net/check-tcp"
_CHECKHOST_HTTP_URL = "https://check-host.net/check-http"
_CHECKHOST_RESULT_URL = "https://check-host.net/check-result"
_USER_AGENT = "astrbot-plugin-ping/1.6 (+https://github.com/x1BF52/astrbot_plugin_ping)"

_COUNTRY_ZH = COUNTRY_ZH

CN_MATRIX_TOKEN = "cn9"
DEFAULT_MULTIPING_LOCATIONS: tuple[str, ...] = ("CN+eyeball-network", "HK", "JP", "SG", "US", "DE")
DEFAULT_CN_THREE_ISP: tuple[str, ...] = (
    "CN+eyeball-network+AS4134",
    "CN+eyeball-network+AS4837",
    "CN+eyeball-network+AS9808",
)
DEFAULT_CN_FALLBACK_LOCATIONS: tuple[str, ...] = (
    "Beijing+eyeball-network",
    "Shanghai+eyeball-network",
    "Nanjing+eyeball-network",
    "Guangzhou+eyeball-network",
    "Dongguan+eyeball-network",
)
DEFAULT_CN_LOCATIONS: tuple[str, ...] = (CN_MATRIX_TOKEN,)

_LOCATION_PRESETS: dict[str, tuple[str, ...]] = {
    "三网": DEFAULT_CN_THREE_ISP,
    "cn3": DEFAULT_CN_THREE_ISP,
    "china3": DEFAULT_CN_THREE_ISP,
    "国内三网": DEFAULT_CN_THREE_ISP,
    "cn9": (CN_MATRIX_TOKEN,),
    "九宫格": (CN_MATRIX_TOKEN,),
    "国内九宫格": (CN_MATRIX_TOKEN,),
    "北上广": (CN_MATRIX_TOKEN,),
    "北上广三网": (CN_MATRIX_TOKEN,),
    "国内": ("CN+eyeball-network",),
    "中国": ("CN+eyeball-network",),
    "中国大陆": ("CN+eyeball-network",),
    "电信": ("CN+eyeball-network+AS4134",),
    "中国电信": ("CN+eyeball-network+AS4134",),
    "联通": ("CN+eyeball-network+AS4837",),
    "中国联通": ("CN+eyeball-network+AS4837",),
    "移动": ("CN+eyeball-network+AS9808",),
    "中国移动": ("CN+eyeball-network+AS9808",),
    "北京": ("Beijing+eyeball-network",),
    "上海": ("Shanghai+eyeball-network",),
    "南京": ("Nanjing+eyeball-network",),
    "广州": ("Guangzhou+eyeball-network",),
    "东莞": ("Dongguan+eyeball-network",),
    "深圳": ("Shenzhen+eyeball-network",),
    "成都": ("Chengdu+eyeball-network",),
    "武汉": ("Wuhan+eyeball-network",),
    "香港": ("HK",),
    "中国香港": ("HK",),
    "台湾": ("TW",),
    "中国台湾": ("TW",),
    "澳门": ("MO",),
    "日本": ("JP",),
    "新加坡": ("SG",),
    "韩国": ("KR",),
    "美国": ("US",),
    "德国": ("DE",),
    "英国": ("GB",),
    "法国": ("FR",),
    "荷兰": ("NL",),
    "俄罗斯": ("RU",),
    "澳大利亚": ("AU",),
    "加拿大": ("CA",),
}

_CN_LOCATION_TOKENS = frozenset(
    {
        "cn",
        "china",
        "beijing",
        "shanghai",
        "guangzhou",
        "shenzhen",
        "dongguan",
        "hangzhou",
        "chengdu",
        "wuhan",
        "nanjing",
        "wuxi",
        "changsha",
        "zhengzhou",
        "dalian",
        "guilin",
        "nanchang",
        "nanning",
        "wuhu",
        "jinan",
        "chongqing",
        "tianjin",
        "suzhou",
        "xi'an",
        "xian",
        "中国",
        "北京",
        "上海",
        "广州",
        "深圳",
        "东莞",
        "南京",
        "杭州",
        "成都",
        "武汉",
    }
)


@dataclass
class MultiPingNodeResult:
    """Ping or TCPing outcome from a single remote public probe node."""

    location: str
    country: str = ""
    city: str = ""
    network: str = ""
    asn: str = ""
    resolved_ip: str = ""
    ok: bool = False
    status: str = "timeout"
    sent: int = 0
    received: int = 0
    loss_pct: float = 100.0
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    error_message: str = ""
    latitude: float | None = None
    longitude: float | None = None


@dataclass
class MultiPingResult:
    """Aggregated multi-node ping / TCPing report from a public API provider."""

    ok: bool
    status: str
    target: str
    provider: str = ""
    port: int | None = None
    requested_locations: list[str] = field(default_factory=list)
    nodes: list[MultiPingNodeResult] = field(default_factory=list)
    unique_ips: list[str] = field(default_factory=list)
    report_url: str = ""
    error_message: str = ""
    block_reason: str = ""
    note: str = ""
    group_by_carrier: bool = False
    cn_matrix: CnMatrixReport | None = None


@dataclass
class MultiMtrNodeResult:
    """MTR route trace outcome from one remote probe node."""

    location: str
    country: str = ""
    city: str = ""
    network: str = ""
    asn: str = ""
    resolved_ip: str = ""
    ok: bool = False
    status: str = "timeout"
    reached_target: bool = False
    hops: list[MtrHop] = field(default_factory=list)
    route_summary: str = ""
    error_message: str = ""


@dataclass
class MultiMtrResult:
    """Aggregated multi-node MTR report from Globalping."""

    ok: bool
    status: str
    target: str
    provider: str = "globalping"
    port: int | None = None
    probes_per_hop: int = 3
    requested_locations: list[str] = field(default_factory=list)
    nodes: list[MultiMtrNodeResult] = field(default_factory=list)
    unique_ips: list[str] = field(default_factory=list)
    error_message: str = ""
    block_reason: str = ""
    note: str = ""
    group_by_carrier: bool = False


@dataclass
class MultiHttpNodeResult:
    """HTTP/HTTPS probe timing & status outcome from a single remote node."""

    location: str
    country: str = ""
    city: str = ""
    network: str = ""
    asn: str = ""
    resolved_ip: str = ""
    ok: bool = False
    status: str = "timeout"
    status_code: int | None = None
    status_text: str = ""
    dns_ms: float | None = None
    tcp_ms: float | None = None
    tls_ms: float | None = None
    ttfb_ms: float | None = None
    download_ms: float | None = None
    total_ms: float | None = None
    error_message: str = ""


@dataclass
class MultiHttpResult:
    """Aggregated multi-node HTTP/HTTPS probe report."""

    ok: bool
    status: str
    target: str
    url: str
    provider: str = ""
    requested_locations: list[str] = field(default_factory=list)
    nodes: list[MultiHttpNodeResult] = field(default_factory=list)
    unique_ips: list[str] = field(default_factory=list)
    report_url: str = ""
    error_message: str = ""
    block_reason: str = ""
    note: str = ""


def parse_location_list(raw: Any) -> list[str]:
    """Split a comma/newline-separated location specification into unique tokens (expanding CN/Chinese aliases)."""
    items: list[str] = []
    if isinstance(raw, list | tuple | set):
        sources = [str(x) for x in raw]
    elif isinstance(raw, str):
        sources = re.split(r"[\n,，]+", raw)
    else:
        return []
    for src in sources:
        tok = src.strip()
        if not tok:
            continue
        expanded = _LOCATION_PRESETS.get(tok.lower(), (tok,))
        for target_loc in expanded:
            if target_loc and target_loc not in items:
                items.append(target_loc)
    return items


_CT_ASNS = CT_ASNS
_CU_ASNS = CU_ASNS
_CM_ASNS = CM_ASNS
_ALL_CN_CARRIER_ASNS = ALL_CN_CARRIER_ASNS
_REGION_CITY_PRIORITY = REGION_CITY_PRIORITY
_ALL_CN_LOCATION_TOKENS = _CN_LOCATION_TOKENS | frozenset(REGION_CITY_PRIORITY.keys())


def _is_cn_location(loc: str) -> bool:
    parts = [p.strip() for p in loc.split("+") if p.strip()]
    if not parts:
        return False
    head = parts[0].lower()
    if head == CN_MATRIX_TOKEN or head in _ALL_CN_LOCATION_TOKENS:
        return True
    if parse_asn_number(parts[0]) in _ALL_CN_CARRIER_ASNS:
        return True
    return False


def _is_cn_specific_location(loc: str) -> bool:
    low = loc.strip().lower()
    if not _is_cn_location(loc):
        return False
    return low not in {"cn", "china"}


def _classify_cn_probe_carrier(asn: int, network: str) -> str:
    return classify_cn_carrier(asn, network)


_classify_cn_probe_region = classify_cn_region


def select_cn_matrix_locations(
    probes: list[dict[str, Any]],
    *,
    max_slots: int = 9,
) -> list[str]:
    """Select up to 9 live CN probes across 3 gateway regions x 3 ISPs (thin wrapper over CnMatrix)."""
    if max_slots <= 0:
        return []
    _plan, magic_locs = build_cn_matrix_plan(probes, max_slots=max_slots)
    return magic_locs


def _aggregate_node_status(nodes: list[Any]) -> tuple[bool, str]:
    any_ok = any(n.ok for n in nodes)
    all_ok = all(n.ok for n in nodes)
    if all_ok:
        return True, "ok"
    if any_ok:
        return True, "partial"
    if any(getattr(n, "status", "") == "http_error" for n in nodes):
        return False, "http_error"
    return False, "timeout"


def _format_node_location(country: str, city: str, *, city_name_zh: bool = True) -> str:
    return format_node_location(country, city, city_name_zh=city_name_zh)


def _sort_nodes(nodes: list[MultiPingNodeResult]) -> list[MultiPingNodeResult]:
    return sorted(
        nodes,
        key=lambda n: (
            0 if (n.ok and n.avg_ms is not None) else 1,
            n.avg_ms if n.avg_ms is not None else 1e9,
            n.location,
        ),
    )


def _sort_http_nodes(nodes: list[MultiHttpNodeResult]) -> list[MultiHttpNodeResult]:
    return sorted(
        nodes,
        key=lambda n: (
            0 if (n.ok and n.total_ms is not None) else 1,
            n.total_ms if n.total_ms is not None else 1e9,
            n.location,
        ),
    )


def _collect_unique_ips(nodes: list[Any]) -> list[str]:
    ips: list[str] = []
    for node in nodes:
        ip_val = getattr(node, "resolved_ip", "")
        if ip_val and ip_val not in ips:
            ips.append(ip_val)
    return ips


def _extract_probe_meta(probe: dict[str, Any]) -> tuple[str, str, str, str]:
    country = str(probe.get("country") or "").strip()
    city = str(probe.get("city") or "").strip()
    network = str(probe.get("network") or "").strip()
    asn_raw = probe.get("asn")
    asn_label = f"AS{asn_raw}" if asn_raw else ""
    return country, city, network, asn_label


def _extract_checkhost_meta(meta: Any) -> tuple[str, str, str, str]:
    """Extract (country, city, network, asn) from Check-Host node metadata."""
    country = ""
    city = ""
    network = ""
    asn = ""
    if isinstance(meta, list):
        cc = str(meta[0] or "").strip().upper() if len(meta) > 0 else ""
        country = cc or (str(meta[1] or "").strip() if len(meta) > 1 else "")
        city = str(meta[2] or "").strip() if len(meta) > 2 else ""
        raw_net = str(meta[4] or "").strip() if len(meta) > 4 else ""
        if raw_net:
            norm_asn = normalize_asn(raw_net)
            if norm_asn and re.fullmatch(r"(?:AS[\s\-]*)?[0-9]+", raw_net, re.IGNORECASE):
                asn = norm_asn
            else:
                network = raw_net
                if norm_asn:
                    asn = norm_asn
    return country, city, network, asn


def _parse_float(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int | float):
        return round(float(val), 2)
    if isinstance(val, str):
        try:
            return round(float(val.strip()), 2)
        except ValueError:
            return None
    return None


def parse_globalping_response(data: dict[str, Any]) -> list[MultiPingNodeResult]:
    """Parse Globalping v1 ping measurement JSON into structured MultiPingNodeResult list."""
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        return []

    nodes: list[MultiPingNodeResult] = []
    for entry in raw_results:
        if not isinstance(entry, dict):
            continue
        probe = entry.get("probe") if isinstance(entry.get("probe"), dict) else {}
        res = entry.get("result") if isinstance(entry.get("result"), dict) else {}

        country, city, network, asn_label = _extract_probe_meta(probe)
        probe_lat = _parse_float(probe.get("latitude"))
        probe_lon = _parse_float(probe.get("longitude"))
        resolved_ip = str(res.get("resolvedAddress") or "").strip()
        res_status = str(res.get("status") or "").strip().lower()
        stats = res.get("stats") if isinstance(res.get("stats"), dict) else {}

        total = int(stats.get("total") or 0)
        rcv = stats.get("rcv")
        drop = stats.get("drop")
        loss_raw = stats.get("loss")
        timings = res.get("timings") if isinstance(res.get("timings"), list) else []

        if rcv is None:
            if timings:
                rcv = len(timings)
            elif total > 0 and loss_raw is not None:
                rcv = max(0, round(total * (100.0 - float(loss_raw)) / 100.0))
            elif total > 0 and drop is not None:
                rcv = max(0, total - int(drop))
            else:
                rcv = 0
        else:
            rcv = int(rcv)

        if total <= 0:
            total = max(rcv, len(timings))

        if loss_raw is not None:
            loss_pct = round(float(loss_raw), 1)
        elif total > 0:
            loss_pct = round(((total - rcv) / total) * 100.0, 1)
        else:
            loss_pct = 100.0

        min_ms = float(stats["min"]) if stats.get("min") is not None else None
        avg_ms = float(stats["avg"]) if stats.get("avg") is not None else None
        max_ms = float(stats["max"]) if stats.get("max") is not None else None

        if avg_ms is None and timings:
            rtts = [float(t["rtt"]) for t in timings if isinstance(t, dict) and t.get("rtt") is not None]
            if rtts:
                min_ms = round(min(rtts), 2)
                max_ms = round(max(rtts), 2)
                avg_ms = round(sum(rtts) / len(rtts), 2)

        if res_status == "finished" and rcv > 0 and avg_ms is not None:
            node_status = "ok" if loss_pct <= 0.0 else "partial_loss"
            ok = True
            err_msg = ""
        elif res_status == "finished" and rcv == 0:
            node_status = "timeout"
            ok = False
            err_msg = "100% 丢包 / 超时"
        elif res_status == "finished":
            node_status = "failed"
            ok = False
            err_msg = "节点未返回有效延迟数据"
        else:
            node_status = "failed"
            ok = False
            raw_out = str(res.get("rawOutput") or "").strip().splitlines()
            err_msg = (raw_out[0][:80] if raw_out else "") or f"节点状态: {res_status or 'failed'}"

        nodes.append(
            MultiPingNodeResult(
                location=_format_node_location(country, city),
                country=country,
                city=city,
                network=network,
                asn=asn_label,
                resolved_ip=resolved_ip,
                ok=ok,
                status=node_status,
                sent=total,
                received=rcv,
                loss_pct=loss_pct,
                min_ms=round(min_ms, 2) if min_ms is not None else None,
                avg_ms=round(avg_ms, 2) if avg_ms is not None else None,
                max_ms=round(max_ms, 2) if max_ms is not None else None,
                error_message=err_msg,
                latitude=probe_lat,
                longitude=probe_lon,
            )
        )
    return _sort_nodes(nodes)


def parse_globalping_mtr_response(data: dict[str, Any]) -> list[MultiMtrNodeResult]:
    """Parse Globalping v1 MTR measurement JSON into structured MultiMtrNodeResult list."""
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        return []

    nodes: list[MultiMtrNodeResult] = []
    for entry in raw_results:
        if not isinstance(entry, dict):
            continue
        probe = entry.get("probe") if isinstance(entry.get("probe"), dict) else {}
        res = entry.get("result") if isinstance(entry.get("result"), dict) else {}

        country, city, network, asn_label = _extract_probe_meta(probe)
        resolved_ip = str(res.get("resolvedAddress") or "").strip()
        res_status = str(res.get("status") or "").strip().lower()
        raw_hops = res.get("hops") if isinstance(res.get("hops"), list) else []

        hops: list[MtrHop] = []
        reached = False
        for idx, h in enumerate(raw_hops, start=1):
            if not isinstance(h, dict):
                continue
            hop_ip = str(h.get("resolvedAddress") or "").strip()
            asn_list = h.get("asn")
            hop_asn = ""
            if isinstance(asn_list, list) and asn_list:
                hop_asn = normalize_asn(asn_list[0])
            elif isinstance(asn_list, int | str):
                hop_asn = normalize_asn(asn_list)

            stats = h.get("stats") if isinstance(h.get("stats"), dict) else {}
            total = int(stats.get("total") or 0)
            rcv = int(stats.get("rcv") or 0)
            loss_raw = stats.get("loss")
            loss_pct = (
                round(float(loss_raw), 1)
                if loss_raw is not None
                else (round(((total - rcv) / total) * 100.0, 1) if total > 0 else 100.0)
            )
            route_tag = classify_hop_route(hop_ip, hop_asn) if hop_ip else ""
            hop_obj = MtrHop(
                hop=idx,
                ip=hop_ip,
                sent=total,
                received=rcv,
                loss_pct=loss_pct,
                avg_ms=_parse_float(stats.get("avg")),
                best_ms=_parse_float(stats.get("min")),
                worst_ms=_parse_float(stats.get("max")),
                stdev_ms=_parse_float(stats.get("stDev")),
                asn=hop_asn,
                route_tag=route_tag,
            )
            hops.append(hop_obj)
            if hop_ip and resolved_ip and hop_ip == resolved_ip and rcv > 0:
                reached = True

        any_reply = any(h.received > 0 for h in hops)
        ok = res_status == "finished" and any_reply
        node_status = "ok" if (ok and reached) else ("partial" if ok else "failed")
        err_msg = ""
        if not ok:
            raw_out = str(res.get("rawOutput") or "").strip().splitlines()
            err_msg = (raw_out[0][:80] if raw_out else "") or f"节点状态: {res_status or 'failed'}"

        nodes.append(
            MultiMtrNodeResult(
                location=_format_node_location(country, city),
                country=country,
                city=city,
                network=network,
                asn=asn_label,
                resolved_ip=resolved_ip,
                ok=ok,
                status=node_status,
                reached_target=reached,
                hops=hops,
                route_summary=summarize_route_path([h.route_tag for h in hops]),
                error_message=err_msg,
            )
        )
    return nodes


def parse_globalping_http_response(data: dict[str, Any]) -> list[MultiHttpNodeResult]:
    """Parse Globalping v1 HTTP measurement JSON into structured MultiHttpNodeResult list."""
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        return []

    nodes: list[MultiHttpNodeResult] = []
    for entry in raw_results:
        if not isinstance(entry, dict):
            continue
        probe = entry.get("probe") if isinstance(entry.get("probe"), dict) else {}
        res = entry.get("result") if isinstance(entry.get("result"), dict) else {}

        country, city, network, asn_label = _extract_probe_meta(probe)
        resolved_ip = str(res.get("resolvedAddress") or "").strip()
        res_status = str(res.get("status") or "").strip().lower()
        status_code_raw = res.get("statusCode")
        status_code = int(status_code_raw) if isinstance(status_code_raw, int) else None
        status_text = str(res.get("statusCodeName") or "").strip()
        timings = res.get("timings") if isinstance(res.get("timings"), dict) else {}

        dns_ms = _parse_float(timings.get("dns"))
        tcp_ms = _parse_float(timings.get("tcp"))
        tls_ms = _parse_float(timings.get("tls"))
        ttfb_ms = _parse_float(timings.get("firstByte"))
        download_ms = _parse_float(timings.get("download"))
        total_ms = _parse_float(timings.get("total"))

        if res_status == "finished" and status_code is not None:
            if status_code < 400:
                ok = True
                node_status = "ok"
                err_msg = ""
            else:
                ok = False
                node_status = "http_error"
                err_msg = f"HTTP {status_code}" + (f" {status_text}" if status_text else "")
        else:
            ok = False
            node_status = "failed"
            raw_out = str(res.get("rawOutput") or "").strip().splitlines()
            err_msg = (raw_out[0][:80] if raw_out else "") or f"请求失败 ({res_status or 'failed'})"

        nodes.append(
            MultiHttpNodeResult(
                location=_format_node_location(country, city),
                country=country,
                city=city,
                network=network,
                asn=asn_label,
                resolved_ip=resolved_ip,
                ok=ok,
                status=node_status,
                status_code=status_code,
                status_text=status_text,
                dns_ms=dns_ms,
                tcp_ms=tcp_ms,
                tls_ms=tls_ms,
                ttfb_ms=ttfb_ms,
                download_ms=download_ms,
                total_ms=total_ms,
                error_message=err_msg,
            )
        )
    return _sort_http_nodes(nodes)


def parse_checkhost_results(
    nodes_meta: dict[str, Any],
    results_map: dict[str, Any],
) -> list[MultiPingNodeResult]:
    """Parse Check-Host.net /check-result JSON for ping or tcp checks."""
    nodes: list[MultiPingNodeResult] = []
    for node_id, meta in nodes_meta.items():
        country, city, network, asn = _extract_checkhost_meta(meta)
        raw_val = results_map.get(node_id)
        if raw_val is None:
            nodes.append(
                MultiPingNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    ok=False,
                    status="timeout",
                    error_message="节点响应超时",
                )
            )
            continue

        # Check-Host TCP result structure: [{"time": 0.03, "address": "1.2.3.4"}] or [{"error": "..."}]
        if isinstance(raw_val, list) and raw_val and isinstance(raw_val[0], dict):
            tcp_entry = raw_val[0]
            if tcp_entry.get("error") is not None:
                nodes.append(
                    MultiPingNodeResult(
                        location=_format_node_location(country, city),
                        country=country,
                        city=city,
                        network=network,
                        asn=asn,
                        ok=False,
                        status="failed",
                        error_message=str(tcp_entry.get("error") or "连接失败")[:60],
                    )
                )
            else:
                rtt_sec = tcp_entry.get("time")
                resolved_ip = str(tcp_entry.get("address") or "").strip()
                if isinstance(rtt_sec, int | float):
                    rtt_ms = max(0.01, round(float(rtt_sec) * 1000.0, 2))
                    nodes.append(
                        MultiPingNodeResult(
                            location=_format_node_location(country, city),
                            country=country,
                            city=city,
                            network=network,
                            asn=asn,
                            resolved_ip=resolved_ip,
                            ok=True,
                            status="ok",
                            sent=1,
                            received=1,
                            loss_pct=0.0,
                            min_ms=rtt_ms,
                            avg_ms=rtt_ms,
                            max_ms=rtt_ms,
                        )
                    )
                else:
                    nodes.append(
                        MultiPingNodeResult(
                            location=_format_node_location(country, city),
                            country=country,
                            city=city,
                            network=network,
                            asn=asn,
                            ok=False,
                            status="timeout",
                            error_message="节点响应异常",
                        )
                    )
            continue

        # Check-Host ping result structure: [[["OK", 0.044, "93.184.216.34"], ...]] or [[null]]
        attempts_list: list[Any] = []
        if isinstance(raw_val, list) and raw_val:
            first = raw_val[0]
            if isinstance(first, list):
                attempts_list = first

        if not attempts_list or all(item is None for item in attempts_list):
            nodes.append(
                MultiPingNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    ok=False,
                    status="failed",
                    error_message="域名解析失败或目标不可达",
                )
            )
            continue

        rtts_ms: list[float] = []
        resolved_ip = ""
        sent = 0
        for item in attempts_list:
            if not isinstance(item, list) or not item:
                continue
            sent += 1
            state = item[0]
            rtt_sec = item[1] if len(item) > 1 else None
            ip_val = item[2] if len(item) > 2 else None
            if ip_val and not resolved_ip:
                resolved_ip = str(ip_val).strip()
            if (state == "OK" or state == 1) and isinstance(rtt_sec, int | float):
                rtts_ms.append(max(0.01, round(float(rtt_sec) * 1000.0, 2)))

        received = len(rtts_ms)
        lost = max(0, sent - received)
        loss_pct = round((lost / sent) * 100.0, 1) if sent > 0 else 100.0
        if received > 0:
            min_ms = round(min(rtts_ms), 2)
            max_ms = round(max(rtts_ms), 2)
            avg_ms = round(sum(rtts_ms) / received, 2)
            status = "ok" if lost == 0 else "partial_loss"
            nodes.append(
                MultiPingNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    resolved_ip=resolved_ip,
                    ok=True,
                    status=status,
                    sent=sent,
                    received=received,
                    loss_pct=loss_pct,
                    min_ms=min_ms,
                    avg_ms=avg_ms,
                    max_ms=max_ms,
                )
            )
        else:
            nodes.append(
                MultiPingNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    resolved_ip=resolved_ip,
                    ok=False,
                    status="timeout",
                    sent=sent,
                    received=0,
                    loss_pct=100.0,
                    error_message="100% 丢包 / 超时",
                )
            )

    return _sort_nodes(nodes)


def parse_checkhost_http_results(
    nodes_meta: dict[str, Any],
    results_map: dict[str, Any],
) -> list[MultiHttpNodeResult]:
    """Parse Check-Host.net /check-result JSON for HTTP checks."""
    nodes: list[MultiHttpNodeResult] = []
    for node_id, meta in nodes_meta.items():
        country, city, network, asn = _extract_checkhost_meta(meta)
        raw_val = results_map.get(node_id)
        if raw_val is None:
            nodes.append(
                MultiHttpNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    ok=False,
                    status="timeout",
                    error_message="节点响应超时",
                )
            )
            continue

        # Check-Host HTTP structure: [[1, 0.13, "OK", "200", "94.242.206.94"]]
        entry: list[Any] = []
        if isinstance(raw_val, list) and raw_val and isinstance(raw_val[0], list):
            entry = raw_val[0]
        if not entry:
            nodes.append(
                MultiHttpNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    ok=False,
                    status="failed",
                    error_message="HTTP 请求失败",
                )
            )
            continue

        flag = entry[0]
        total_sec = entry[1] if len(entry) > 1 else None
        msg = str(entry[2] or "").strip() if len(entry) > 2 else ""
        code_raw = entry[3] if len(entry) > 3 else None
        ip_val = str(entry[4] or "").strip() if len(entry) > 4 and entry[4] else ""

        status_code: int | None = None
        if code_raw is not None:
            code_str = str(code_raw).strip()
            if code_str.isascii() and code_str.isdigit():
                status_code = int(code_str)
        total_ms = (
            max(0.01, round(float(total_sec) * 1000.0, 2))
            if isinstance(total_sec, int | float)
            else None
        )

        if total_ms is not None and (status_code is not None or flag == 1):
            is_http_ok = (status_code < 400) if status_code is not None else (flag == 1)
            nodes.append(
                MultiHttpNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    resolved_ip=ip_val,
                    ok=is_http_ok,
                    status="ok" if is_http_ok else "http_error",
                    status_code=status_code,
                    status_text=msg,
                    total_ms=total_ms,
                    error_message="" if is_http_ok else (f"HTTP {status_code} {msg}".strip() if status_code else (msg or "HTTP 错误")),
                )
            )
        else:
            nodes.append(
                MultiHttpNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    asn=asn,
                    resolved_ip=ip_val,
                    ok=False,
                    status="failed",
                    status_code=status_code,
                    error_message=msg or "连接失败",
                )
            )
    return _sort_http_nodes(nodes)


class MultiPingService:
    """Async public API client for distributed multi-node Ping, TCPing, MTR, and HTTP."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter
        self._probes_cache: list[dict[str, Any]] | None = None
        self._probes_cache_expires: float = 0.0
        self._probes_stale_expires: float = 0.0
        self._probes_fail_until: float = 0.0
        self._probes_inflight: asyncio.Future[list[dict[str, Any]]] | None = None

    async def _get_globalping_probes(
        self,
        *,
        timeout_seconds: float,
        proxy: str,
    ) -> list[dict[str, Any]]:
        """Fetch and cache Globalping online probes list with in-flight dedup and stale fallback."""
        now = time.monotonic()
        if self._probes_cache is not None and self._probes_cache_expires > now:
            return self._probes_cache
        has_stale = self._probes_cache is not None and self._probes_stale_expires > now
        if self._probes_fail_until > now:
            return self._probes_cache if has_stale and self._probes_cache is not None else []

        wait_budget = min(12.0, max(4.0, float(timeout_seconds)))
        if self._probes_inflight is not None and not self._probes_inflight.done():
            try:
                res = await asyncio.wait_for(asyncio.shield(self._probes_inflight), timeout=wait_budget)
                if res:
                    return res
            except (asyncio.TimeoutError, TimeoutError):
                pass
            now_after = time.monotonic()
            if self._probes_cache is not None and self._probes_stale_expires > now_after:
                return self._probes_cache
            return []

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[list[dict[str, Any]]] = loop.create_future()
        self._probes_inflight = fut
        result: list[dict[str, Any]] = []
        try:
            session = await self._get_session()
            proxy_arg = proxy.strip() or None
            headers = {
                "Accept": "application/json",
                "Accept-Encoding": "gzip, deflate",
                "User-Agent": _USER_AGENT,
            }
            req_timeout = aiohttp.ClientTimeout(total=wait_budget)
            async with session.get(
                _GLOBALPING_PROBES_URL,
                headers=headers,
                timeout=req_timeout,
                proxy=proxy_arg,
            ) as resp:
                if resp.status != 200:
                    _logger.warning("Globalping /v1/probes returned HTTP %s", resp.status)
                    self._probes_fail_until = time.monotonic() + _PROBES_FAILURE_COOLDOWN_SECONDS
                else:
                    data = await resp.json(content_type=None)
                    if isinstance(data, list) and data:
                        done_now = time.monotonic()
                        self._probes_cache = data
                        self._probes_cache_expires = done_now + _PROBES_CACHE_TTL_SECONDS
                        self._probes_stale_expires = done_now + _PROBES_STALE_TTL_SECONDS
                        self._probes_fail_until = 0.0
                        result = data
                    else:
                        _logger.warning("Globalping /v1/probes returned empty or invalid payload")
                        self._probes_fail_until = time.monotonic() + _PROBES_FAILURE_COOLDOWN_SECONDS
        except Exception as exc:
            _logger.warning("Failed to fetch Globalping /v1/probes: %r", exc)
            self._probes_fail_until = time.monotonic() + _PROBES_FAILURE_COOLDOWN_SECONDS
        finally:
            if not result and self._probes_cache is not None and self._probes_stale_expires > time.monotonic():
                result = self._probes_cache
            if not fut.done():
                fut.set_result(result)
            if self._probes_inflight is fut:
                self._probes_inflight = None
        return result

    async def _expand_cn_matrix_locations(
        self,
        locations: list[str],
        *,
        node_count: int,
        timeout_seconds: float,
        proxy: str,
    ) -> tuple[list[str], CnMatrixReport | None, str]:
        """Expand 'cn9' sentinel into a strict CnMatrix plan; returns (locs, plan, note)."""
        if not any(loc.strip().lower() == CN_MATRIX_TOKEN for loc in locations):
            return list(locations), None, ""

        probes = await self._get_globalping_probes(timeout_seconds=timeout_seconds, proxy=proxy)
        plan, matrix_locs = build_cn_matrix_plan(probes, max_slots=min(node_count, 9))
        note = ""
        if not matrix_locs:
            matrix_locs = list(DEFAULT_CN_THREE_ISP)
            plan = None
            note = (
                "在线探针列表获取失败，已自动切换全国三网保底节点"
                if not probes
                else "当前在线探针未匹配到三区三网，已自动切换全国三网保底节点"
            )

        expanded: list[str] = []
        for loc in locations:
            if loc.strip().lower() == CN_MATRIX_TOKEN:
                for mloc in matrix_locs:
                    if mloc not in expanded:
                        expanded.append(mloc)
            elif loc not in expanded:
                expanded.append(loc)
        return expanded, plan, note

    # ------------------------------------------------------------------
    # Shared Globalping & Check-Host runners
    # ------------------------------------------------------------------
    async def _run_globalping_measurement(
        self,
        *,
        meas_type: str,
        target: str,
        meas_opts: dict[str, Any],
        node_count: int,
        locations: list[str],
        timeout_seconds: float,
        proxy: str,
        token: str,
        cn_only: bool = False,
    ) -> tuple[dict[str, Any], list[str], CnMatrixReport | None, str, str]:
        """Create and poll a Globalping measurement; returns (raw_data, used_locs, cn_plan, note, error_msg)."""
        session = await self._get_session()
        proxy_arg = proxy.strip() or None
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "gzip, deflate",
            "User-Agent": _USER_AGENT,
        }
        poll_headers: dict[str, str] = {
            "Accept": "application/json",
            "Accept-Encoding": "gzip, deflate",
            "User-Agent": _USER_AGENT,
        }
        if token.strip():
            auth_val = f"Bearer {token.strip()}"
            headers["Authorization"] = auth_val
            poll_headers["Authorization"] = auth_val

        def _make_payload(locs: list[str], *, strict_one_per_slot: bool = False) -> dict[str, Any]:
            if locs:
                selected = locs[:node_count]
                if strict_one_per_slot:
                    loc_objs = [{"magic": loc, "limit": 1} for loc in selected]
                else:
                    base, rem = divmod(node_count, len(selected))
                    loc_objs = [
                        {"magic": loc, "limit": base + (1 if idx < rem else 0)}
                        for idx, loc in enumerate(selected)
                    ]
                return {
                    "type": meas_type,
                    "target": target,
                    "locations": loc_objs,
                    "measurementOptions": meas_opts,
                }
            return {
                "type": meas_type,
                "target": target,
                "locations": [{"magic": "world"}],
                "limit": node_count,
                "measurementOptions": meas_opts,
            }

        deadline = time.monotonic() + float(timeout_seconds)
        measurement_id = ""
        used_locs, cn_plan, note = await self._expand_cn_matrix_locations(
            locations,
            node_count=node_count,
            timeout_seconds=min(12.0, max(5.0, float(timeout_seconds) * 0.6)),
            proxy=proxy,
        )
        all_cn_only = cn_only or (bool(used_locs) and all(_is_cn_location(loc) for loc in used_locs))

        strict_first = cn_plan is not None or (cn_only and used_locs == list(DEFAULT_CN_THREE_ISP))
        payloads_to_try: list[tuple[list[str], dict[str, Any], bool]] = [
            (used_locs, _make_payload(used_locs, strict_one_per_slot=strict_first), cn_plan is not None)
        ]
        seen_candidates: set[tuple[str, ...]] = {tuple(used_locs)}

        def _append_candidate(c_locs: list[str], *, strict_one: bool = False) -> None:
            key = tuple(c_locs)
            if key not in seen_candidates:
                seen_candidates.add(key)
                payloads_to_try.append((c_locs, _make_payload(c_locs, strict_one_per_slot=strict_one), False))

        if used_locs:
            if all_cn_only:
                if any(_is_cn_specific_location(loc) for loc in used_locs) or cn_plan is not None:
                    _append_candidate(list(DEFAULT_CN_THREE_ISP), strict_one=True)
                    if not cn_only:
                        _append_candidate(["CN+eyeball-network"])
                        _append_candidate(["CN"])
            else:
                if any(_is_cn_specific_location(loc) for loc in used_locs):
                    degraded_cn: list[str] = []
                    for loc in used_locs:
                        mapped = "CN" if _is_cn_specific_location(loc) else loc
                        if mapped not in degraded_cn:
                            degraded_cn.append(mapped)
                    _append_candidate(degraded_cn)

                non_cn_locs = [loc for loc in used_locs if not _is_cn_location(loc)]
                if non_cn_locs and len(non_cn_locs) < len(used_locs):
                    _append_candidate(non_cn_locs)
                _append_candidate([])

        last_err = ""
        active_plan: CnMatrixReport | None = None
        for idx, (candidate_locs, payload, keeps_plan) in enumerate(payloads_to_try):
            remaining = deadline - time.monotonic()
            if remaining <= 1.0:
                last_err = "请求 Globalping API 超时"
                break
            req_timeout = aiohttp.ClientTimeout(total=min(8.0, remaining))
            try:
                async with session.post(
                    _GLOBALPING_BASE,
                    json=payload,
                    headers=headers,
                    timeout=req_timeout,
                    proxy=proxy_arg,
                ) as resp:
                    body = await resp.json(content_type=None)
                    if resp.status in {200, 202} and isinstance(body, dict) and body.get("id"):
                        measurement_id = str(body["id"])
                        used_locs = candidate_locs
                        active_plan = cn_plan if keeps_plan else None
                        if idx > 0:
                            if candidate_locs == list(DEFAULT_CN_THREE_ISP):
                                note = "部分指定国内探针暂不可用，已自动降级为国内三网基础探测（最多 3 节点）"
                            elif all_cn_only:
                                note = "部分指定国内探针暂不可用，已自动放宽为全国范围探测"
                            else:
                                note = "部分指定地区暂无在线探针，已自动放宽地区范围"
                        break
                    err_obj = body.get("error") if isinstance(body, dict) else None
                    err_msg = (
                        str(err_obj.get("message") or "") if isinstance(err_obj, dict) else ""
                    )
                    if resp.status == 429:
                        last_err = "Globalping API 触发速率限制 (HTTP 429)"
                        break
                    if resp.status == 422 and idx + 1 < len(payloads_to_try):
                        last_err = err_msg or "指定地区暂无在线节点"
                        continue
                    if resp.status == 422 and all_cn_only:
                        last_err = "当前 Globalping 国内暂无符合三网条件的在线探针，请稍后重试。"
                        break
                    last_err = err_msg or f"Globalping 返回 HTTP {resp.status}"
                    break
            except Exception as exc:
                last_err = f"连接 Globalping 失败：{exc}"
                break

        if not measurement_id:
            return {}, used_locs, active_plan, note, last_err or "创建 Globalping 探测任务失败。"

        poll_url = f"{_GLOBALPING_BASE}/{measurement_id}"
        last_data: dict[str, Any] = {}
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                break
            await asyncio.sleep(min(0.8, max(0.2, remaining / 4.0)))
            req_timeout = aiohttp.ClientTimeout(total=min(6.0, max(1.0, deadline - time.monotonic())))
            try:
                async with session.get(
                    poll_url,
                    headers=poll_headers,
                    timeout=req_timeout,
                    proxy=proxy_arg,
                ) as resp:
                    if resp.status != 200:
                        continue
                    data = await resp.json(content_type=None)
                if isinstance(data, dict):
                    last_data = data
                    if data.get("status") != "in-progress":
                        break
            except Exception:
                continue

        return last_data, used_locs, active_plan, note, ""

    async def _run_checkhost_measurement(
        self,
        *,
        endpoint: str,
        host_arg: str,
        node_count: int,
        timeout_seconds: int,
        proxy: str,
    ) -> tuple[dict[str, Any], dict[str, Any], str, str]:
        """Run a Check-Host measurement; returns (nodes_meta, results_map, report_url, error_msg)."""
        session = await self._get_session()
        proxy_arg = proxy.strip() or None
        headers = {
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }
        deadline = time.monotonic() + float(timeout_seconds)

        init_url = f"{endpoint}?host={quote(host_arg, safe='')}&max_nodes={node_count}"
        req_timeout = aiohttp.ClientTimeout(total=min(8.0, float(timeout_seconds)))
        try:
            async with session.get(
                init_url,
                headers=headers,
                timeout=req_timeout,
                proxy=proxy_arg,
            ) as resp:
                if resp.status == 429:
                    return {}, {}, "", "Check-Host API 触发速率限制 (HTTP 429)"
                if resp.status != 200:
                    return {}, {}, "", f"Check-Host 返回 HTTP {resp.status}"
                init_data = await resp.json(content_type=None)
        except Exception as exc:
            return {}, {}, "", f"连接 Check-Host 失败：{exc}"

        if not isinstance(init_data, dict) or not init_data.get("ok") or not init_data.get("request_id"):
            err_detail = str(init_data.get("error") or "") if isinstance(init_data, dict) else ""
            return {}, {}, "", err_detail or "Check-Host 创建探测任务失败。"

        request_id = str(init_data["request_id"])
        report_url = str(init_data.get("permanent_link") or "")
        nodes_meta = init_data.get("nodes") if isinstance(init_data.get("nodes"), dict) else {}
        if not nodes_meta:
            return {}, {}, report_url, "Check-Host 未分配可用探测节点。"

        result_url = f"{_CHECKHOST_RESULT_URL}/{request_id}"
        last_results: dict[str, Any] = {}
        first_wait = True
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                break
            await asyncio.sleep(min(1.5 if first_wait else 1.2, max(0.3, remaining / 3.0)))
            first_wait = False
            req_timeout = aiohttp.ClientTimeout(total=min(6.0, max(1.0, deadline - time.monotonic())))
            try:
                async with session.get(
                    result_url,
                    headers=headers,
                    timeout=req_timeout,
                    proxy=proxy_arg,
                ) as resp:
                    if resp.status != 200:
                        continue
                    data = await resp.json(content_type=None)
                if isinstance(data, dict):
                    last_results = data
                    if all(data.get(nid) is not None for nid in nodes_meta):
                        break
            except Exception:
                continue

        return nodes_meta, last_results, report_url, ""

    # ------------------------------------------------------------------
    # Public execution APIs
    # ------------------------------------------------------------------
    async def execute(
        self,
        target: str,
        *,
        provider: MultiPingProviderMode = "auto",
        ip_version: IpVersionMode = "auto",
        packets: int = 4,
        node_count: int = 6,
        locations: list[str] | None = None,
        port: int | None = None,
        timeout_seconds: int = 20,
        proxy: str = "",
        globalping_token: str = "",
        cn_only: bool = False,
    ) -> MultiPingResult:
        """Execute distributed Ping or TCPing with a shared overall timeout budget."""
        prov = (provider or "auto").strip().lower()
        chain: tuple[str, ...]
        if cn_only or prov == "globalping":
            chain = ("globalping",)
        elif prov == "check-host":
            chain = ("check-host",)
        else:
            chain = ("globalping", "check-host")

        safe_packets = max(1, min(int(packets), 5))
        safe_nodes = max(1, min(int(node_count), 20))
        safe_timeout = max(5, min(int(timeout_seconds), 45))
        req_locs = [loc.strip() for loc in (locations or []) if loc and loc.strip()]
        overall_deadline = time.monotonic() + float(safe_timeout)

        errors: list[str] = []
        for idx_p, name in enumerate(chain):
            remaining_budget = overall_deadline - time.monotonic()
            if remaining_budget < 1.5:
                errors.append(f"{name}: 总超时预算已耗尽")
                break
            step_budget = (
                remaining_budget * (0.65 if remaining_budget < 8.0 else 0.7)
                if len(chain) > 1 and idx_p == 0
                else remaining_budget
            )

            if name == "globalping":
                meas_opts: dict[str, Any] = {"packets": safe_packets}
                if port is not None:
                    meas_opts["protocol"] = "TCP"
                    meas_opts["port"] = int(port)
                if ip_version == "v4":
                    meas_opts["ipVersion"] = 4
                elif ip_version == "v6":
                    meas_opts["ipVersion"] = 6

                data, used_locs, cn_plan, note, err_msg = await self._run_globalping_measurement(
                    meas_type="ping",
                    target=target,
                    meas_opts=meas_opts,
                    node_count=safe_nodes,
                    locations=req_locs,
                    timeout_seconds=step_budget,
                    proxy=proxy,
                    token=globalping_token,
                    cn_only=cn_only,
                )
                if err_msg:
                    res = MultiPingResult(
                        ok=False,
                        status="error",
                        target=target,
                        provider="globalping",
                        port=port,
                        requested_locations=used_locs,
                        error_message=err_msg,
                        note=note,
                        group_by_carrier=cn_only,
                    )
                else:
                    nodes = parse_globalping_response(data)
                    if not nodes:
                        res = MultiPingResult(
                            ok=False,
                            status="timeout",
                            target=target,
                            provider="globalping",
                            port=port,
                            requested_locations=used_locs,
                            error_message="等待 Globalping 多节点结果超时，未获取到探测数据。",
                            note=note,
                            group_by_carrier=cn_only,
                        )
                    else:
                        populated_matrix: CnMatrixReport | None = None
                        if cn_plan is not None:
                            populated_matrix = populate_cn_matrix(cn_plan, nodes)
                            populated_matrix.note = note
                        any_ok, status = _aggregate_node_status(nodes)
                        res = MultiPingResult(
                            ok=any_ok,
                            status=status,
                            target=target,
                            provider="globalping",
                            port=port,
                            requested_locations=used_locs,
                            nodes=nodes,
                            unique_ips=_collect_unique_ips(nodes),
                            note=note,
                            group_by_carrier=cn_only,
                            cn_matrix=populated_matrix,
                        )
            else:
                endpoint = _CHECKHOST_TCP_URL if port is not None else _CHECKHOST_PING_URL
                host_arg = f"{target}:{int(port)}" if port is not None else target
                nodes_meta, last_results, report_url, err_msg = await self._run_checkhost_measurement(
                    endpoint=endpoint,
                    host_arg=host_arg,
                    node_count=safe_nodes,
                    timeout_seconds=max(1, int(step_budget)),
                    proxy=proxy,
                )
                ch_note = ""
                if idx_p > 0:
                    extra_caps: list[str] = []
                    if req_locs:
                        extra_caps.append("自定义地区")
                    if ip_version != "auto":
                        extra_caps.append(f"指定 {ip_version.upper()}")
                    if extra_caps:
                        ch_note = f"Globalping 不可用已自动回退 Check-Host（不支持{'与'.join(extra_caps)}约束）"
                    else:
                        ch_note = "Globalping 暂不可用，已自动回退 Check-Host 节点"
                if err_msg:
                    res = MultiPingResult(
                        ok=False,
                        status="error",
                        target=target,
                        provider="check-host",
                        port=port,
                        report_url=report_url,
                        error_message=err_msg,
                        note=ch_note,
                    )
                else:
                    nodes = parse_checkhost_results(nodes_meta, last_results)
                    if not nodes:
                        res = MultiPingResult(
                            ok=False,
                            status="timeout",
                            target=target,
                            provider="check-host",
                            port=port,
                            report_url=report_url,
                            error_message="等待 Check-Host 多节点结果超时。",
                            note=ch_note,
                        )
                    else:
                        any_ok, status = _aggregate_node_status(nodes)
                        res = MultiPingResult(
                            ok=any_ok,
                            status=status,
                            target=target,
                            provider="check-host",
                            port=port,
                            nodes=nodes,
                            unique_ips=_collect_unique_ips(nodes),
                            report_url=report_url,
                            note=ch_note,
                        )

            if res.nodes or res.ok:
                return res
            if res.error_message:
                errors.append(f"{name}: {res.error_message}")

        return MultiPingResult(
            ok=False,
            status="error",
            target=target,
            provider=prov,
            port=port,
            requested_locations=req_locs,
            error_message="；".join(errors) if errors else "公共多节点 Ping API 请求失败，请稍后重试。",
            group_by_carrier=cn_only,
        )

    async def execute_mtr(
        self,
        target: str,
        *,
        ip_version: IpVersionMode = "auto",
        packets: int = 3,
        node_count: int = 3,
        locations: list[str] | None = None,
        port: int | None = None,
        timeout_seconds: int = 25,
        proxy: str = "",
        globalping_token: str = "",
        cn_only: bool = False,
    ) -> MultiMtrResult:
        """Execute distributed MTR via Globalping API v1."""
        safe_packets = max(1, min(int(packets), 5))
        safe_nodes = max(1, min(int(node_count), 20))
        safe_timeout = max(5, min(int(timeout_seconds), 45))
        req_locs = [loc.strip() for loc in (locations or []) if loc and loc.strip()]

        meas_opts: dict[str, Any] = {"packets": safe_packets}
        if port is not None:
            meas_opts["protocol"] = "TCP"
            meas_opts["port"] = int(port)
        else:
            meas_opts["protocol"] = "ICMP"
        if ip_version == "v4":
            meas_opts["ipVersion"] = 4
        elif ip_version == "v6":
            meas_opts["ipVersion"] = 6

        data, used_locs, _cn_plan, note, err_msg = await self._run_globalping_measurement(
            meas_type="mtr",
            target=target,
            meas_opts=meas_opts,
            node_count=safe_nodes,
            locations=req_locs,
            timeout_seconds=float(safe_timeout),
            proxy=proxy,
            token=globalping_token,
            cn_only=cn_only,
        )
        if err_msg:
            return MultiMtrResult(
                ok=False,
                status="error",
                target=target,
                port=port,
                probes_per_hop=safe_packets,
                requested_locations=used_locs,
                error_message=err_msg,
                note=note,
                group_by_carrier=cn_only,
            )

        nodes = parse_globalping_mtr_response(data)
        if not nodes:
            return MultiMtrResult(
                ok=False,
                status="timeout",
                target=target,
                port=port,
                probes_per_hop=safe_packets,
                requested_locations=used_locs,
                error_message="等待 Globalping 多节点 MTR 结果超时。",
                note=note,
                group_by_carrier=cn_only,
            )

        any_ok, status = _aggregate_node_status(nodes)
        return MultiMtrResult(
            ok=any_ok,
            status=status,
            target=target,
            port=port,
            probes_per_hop=safe_packets,
            requested_locations=used_locs,
            nodes=nodes,
            unique_ips=_collect_unique_ips(nodes),
            note=note,
            group_by_carrier=cn_only,
        )

    async def execute_http(
        self,
        url_str: str,
        *,
        provider: MultiPingProviderMode = "auto",
        ip_version: IpVersionMode = "auto",
        node_count: int = 6,
        locations: list[str] | None = None,
        timeout_seconds: int = 20,
        proxy: str = "",
        globalping_token: str = "",
    ) -> MultiHttpResult:
        """Execute distributed HTTP/HTTPS timing probe with a shared overall timeout budget."""
        parsed = urlsplit(url_str)
        host = parsed.hostname or ""
        scheme = (parsed.scheme or "https").upper()
        if scheme not in {"HTTP", "HTTPS"}:
            scheme = "HTTPS"
        port = parsed.port or (443 if scheme == "HTTPS" else 80)
        path = parsed.path or "/"
        query = parsed.query or ""

        prov = (provider or "auto").strip().lower()
        chain: tuple[str, ...]
        if prov == "globalping":
            chain = ("globalping",)
        elif prov == "check-host":
            chain = ("check-host",)
        else:
            chain = ("globalping", "check-host")

        safe_nodes = max(1, min(int(node_count), 20))
        safe_timeout = max(5, min(int(timeout_seconds), 45))
        req_locs = [loc.strip() for loc in (locations or []) if loc and loc.strip()]
        overall_deadline = time.monotonic() + float(safe_timeout)

        errors: list[str] = []
        for idx_p, name in enumerate(chain):
            remaining_budget = overall_deadline - time.monotonic()
            if remaining_budget < 1.5:
                errors.append(f"{name}: 总超时预算已耗尽")
                break
            step_budget = (
                remaining_budget * (0.65 if remaining_budget < 8.0 else 0.7)
                if len(chain) > 1 and idx_p == 0
                else remaining_budget
            )

            if name == "globalping":
                req_obj: dict[str, Any] = {
                    "method": "GET",
                    "path": path,
                    "host": host,
                }
                if query:
                    req_obj["query"] = query
                meas_opts: dict[str, Any] = {
                    "protocol": scheme,
                    "port": port,
                    "request": req_obj,
                }
                if ip_version == "v4":
                    meas_opts["ipVersion"] = 4
                elif ip_version == "v6":
                    meas_opts["ipVersion"] = 6

                data, used_locs, _cn_plan, note, err_msg = await self._run_globalping_measurement(
                    meas_type="http",
                    target=host,
                    meas_opts=meas_opts,
                    node_count=safe_nodes,
                    locations=req_locs,
                    timeout_seconds=step_budget,
                    proxy=proxy,
                    token=globalping_token,
                )
                if err_msg:
                    res = MultiHttpResult(
                        ok=False,
                        status="error",
                        target=host,
                        url=url_str,
                        provider="globalping",
                        requested_locations=used_locs,
                        error_message=err_msg,
                        note=note,
                    )
                else:
                    nodes = parse_globalping_http_response(data)
                    if not nodes:
                        res = MultiHttpResult(
                            ok=False,
                            status="timeout",
                            target=host,
                            url=url_str,
                            provider="globalping",
                            requested_locations=used_locs,
                            error_message="等待 Globalping HTTP 探测结果超时。",
                            note=note,
                        )
                    else:
                        any_ok, status = _aggregate_node_status(nodes)
                        res = MultiHttpResult(
                            ok=any_ok,
                            status=status,
                            target=host,
                            url=url_str,
                            provider="globalping",
                            requested_locations=used_locs,
                            nodes=nodes,
                            unique_ips=_collect_unique_ips(nodes),
                            note=note,
                        )
            else:
                nodes_meta, last_results, report_url, err_msg = await self._run_checkhost_measurement(
                    endpoint=_CHECKHOST_HTTP_URL,
                    host_arg=url_str,
                    node_count=safe_nodes,
                    timeout_seconds=max(1, int(step_budget)),
                    proxy=proxy,
                )
                ch_note = ""
                if idx_p > 0:
                    notes_parts = ["Globalping 暂不可用，已自动回退 Check-Host（仅提供总耗时"]
                    if req_locs:
                        notes_parts.append("且不支持自定义地区")
                    if ip_version != "auto":
                        notes_parts.append("与指定 IPv4/IPv6")
                    ch_note = "".join(notes_parts) + "）"
                if err_msg:
                    res = MultiHttpResult(
                        ok=False,
                        status="error",
                        target=host,
                        url=url_str,
                        provider="check-host",
                        report_url=report_url,
                        error_message=err_msg,
                        note=ch_note,
                    )
                else:
                    nodes = parse_checkhost_http_results(nodes_meta, last_results)
                    if not nodes:
                        res = MultiHttpResult(
                            ok=False,
                            status="timeout",
                            target=host,
                            url=url_str,
                            provider="check-host",
                            report_url=report_url,
                            error_message="等待 Check-Host HTTP 探测结果超时。",
                            note=ch_note,
                        )
                    else:
                        any_ok, status = _aggregate_node_status(nodes)
                        res = MultiHttpResult(
                            ok=any_ok,
                            status=status,
                            target=host,
                            url=url_str,
                            provider="check-host",
                            nodes=nodes,
                            unique_ips=_collect_unique_ips(nodes),
                            report_url=report_url,
                            note=ch_note,
                        )

            if res.nodes or res.ok:
                return res
            if res.error_message:
                errors.append(f"{name}: {res.error_message}")

        return MultiHttpResult(
            ok=False,
            status="error",
            target=host,
            url=url_str,
            provider=prov,
            requested_locations=req_locs,
            error_message="；".join(errors) if errors else "公共多节点 HTTP 探测失败，请稍后重试。",
        )
