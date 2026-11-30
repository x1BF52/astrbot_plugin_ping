"""Public API multi-node Ping client supporting Globalping API v1 and Check-Host.net."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import re
import time
from typing import Any, Literal
from urllib.parse import quote

import aiohttp

from .dns_resolver import IpVersionMode

MultiPingProviderMode = Literal["auto", "globalping", "check-host"]

_GLOBALPING_BASE = "https://api.globalping.io/v1/measurements"
_CHECKHOST_PING_URL = "https://check-host.net/check-ping"
_CHECKHOST_RESULT_URL = "https://check-host.net/check-result"
_USER_AGENT = "astrbot-plugin-ping/1.3 (+https://github.com/x1BF52/astrbot_plugin_ping)"

_COUNTRY_ZH: dict[str, str] = {
    "CN": "中国",
    "HK": "中国香港",
    "TW": "中国台湾",
    "MO": "中国澳门",
    "JP": "日本",
    "SG": "新加坡",
    "KR": "韩国",
    "US": "美国",
    "DE": "德国",
    "GB": "英国",
    "UK": "英国",
    "FR": "法国",
    "NL": "荷兰",
    "RU": "俄罗斯",
    "AU": "澳大利亚",
    "CA": "加拿大",
    "IN": "印度",
    "BR": "巴西",
    "CH": "瑞士",
    "SE": "瑞典",
    "FI": "芬兰",
    "PL": "波兰",
    "IT": "意大利",
    "ES": "西班牙",
    "TR": "土耳其",
    "VN": "越南",
    "TH": "泰国",
    "MY": "马来西亚",
    "ID": "印度尼西亚",
    "PH": "菲律宾",
    "ZA": "南非",
    "AE": "阿联酋",
}

DEFAULT_MULTIPING_LOCATIONS: tuple[str, ...] = ("HK", "JP", "SG", "US", "DE", "GB")


@dataclass
class MultiPingNodeResult:
    """Ping outcome from a single remote public probe node."""

    location: str
    country: str = ""
    city: str = ""
    network: str = ""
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


@dataclass
class MultiPingResult:
    """Aggregated multi-node ping report from a public API provider."""

    ok: bool
    status: str
    target: str
    provider: str = ""
    requested_locations: list[str] = field(default_factory=list)
    nodes: list[MultiPingNodeResult] = field(default_factory=list)
    unique_ips: list[str] = field(default_factory=list)
    report_url: str = ""
    error_message: str = ""
    block_reason: str = ""


def parse_location_list(raw: Any) -> list[str]:
    """Split a comma/newline-separated location specification into unique tokens."""
    items: list[str] = []
    if isinstance(raw, list | tuple | set):
        sources = [str(x) for x in raw]
    elif isinstance(raw, str):
        sources = re.split(r"[\n,，]+", raw)
    else:
        return []
    for src in sources:
        tok = src.strip()
        if tok and tok not in items:
            items.append(tok)
    return items


def _format_node_location(country: str, city: str) -> str:
    cc = (country or "").strip().upper()
    country_label = _COUNTRY_ZH.get(cc, country.strip() if country else "")
    city_clean = (city or "").strip()
    if country_label and city_clean and city_clean.lower() != country_label.lower():
        return f"{country_label}·{city_clean}"
    return country_label or city_clean or "未知节点"


def _sort_nodes(nodes: list[MultiPingNodeResult]) -> list[MultiPingNodeResult]:
    return sorted(
        nodes,
        key=lambda n: (
            0 if (n.ok and n.avg_ms is not None) else 1,
            n.avg_ms if n.avg_ms is not None else 1e9,
            n.location,
        ),
    )


def _collect_unique_ips(nodes: list[MultiPingNodeResult]) -> list[str]:
    ips: list[str] = []
    for node in nodes:
        if node.resolved_ip and node.resolved_ip not in ips:
            ips.append(node.resolved_ip)
    return ips


def parse_globalping_response(data: dict[str, Any]) -> list[MultiPingNodeResult]:
    """Parse Globalping v1 measurement JSON into structured MultiPingNodeResult list."""
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        return []

    nodes: list[MultiPingNodeResult] = []
    for entry in raw_results:
        if not isinstance(entry, dict):
            continue
        probe = entry.get("probe") if isinstance(entry.get("probe"), dict) else {}
        res = entry.get("result") if isinstance(entry.get("result"), dict) else {}

        country = str(probe.get("country") or "").strip()
        city = str(probe.get("city") or "").strip()
        network = str(probe.get("network") or "").strip()
        asn = probe.get("asn")
        net_label = f"{network} (AS{asn})" if (network and asn) else (network or (f"AS{asn}" if asn else ""))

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
                network=net_label,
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
            )
        )
    return _sort_nodes(nodes)


def parse_checkhost_results(
    nodes_meta: dict[str, Any],
    results_map: dict[str, Any],
) -> list[MultiPingNodeResult]:
    """Parse Check-Host.net /check-result JSON into structured MultiPingNodeResult list."""
    nodes: list[MultiPingNodeResult] = []
    for node_id, meta in nodes_meta.items():
        country = ""
        city = ""
        network = ""
        if isinstance(meta, list):
            cc = str(meta[0] or "").strip().upper() if len(meta) > 0 else ""
            country = cc or (str(meta[1] or "").strip() if len(meta) > 1 else "")
            city = str(meta[2] or "").strip() if len(meta) > 2 else ""
            asn = str(meta[4] or "").strip() if len(meta) > 4 else ""
            network = asn

        raw_val = results_map.get(node_id)
        if raw_val is None:
            nodes.append(
                MultiPingNodeResult(
                    location=_format_node_location(country, city),
                    country=country,
                    city=city,
                    network=network,
                    ok=False,
                    status="timeout",
                    error_message="节点响应超时",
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


class MultiPingService:
    """Async public API client for distributed multi-node Ping (Globalping + Check-Host)."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter

    async def execute(
        self,
        target: str,
        *,
        provider: MultiPingProviderMode = "auto",
        ip_version: IpVersionMode = "auto",
        packets: int = 3,
        node_count: int = 6,
        locations: list[str] | None = None,
        timeout_seconds: int = 20,
        proxy: str = "",
        globalping_token: str = "",
    ) -> MultiPingResult:
        """Execute a distributed ping using Globalping API v1 and/or Check-Host.net."""
        prov = (provider or "auto").strip().lower()
        chain: tuple[str, ...]
        if prov == "globalping":
            chain = ("globalping",)
        elif prov == "check-host":
            chain = ("check-host",)
        else:
            chain = ("globalping", "check-host")

        safe_packets = max(1, min(int(packets), 5))
        safe_nodes = max(1, min(int(node_count), 12))
        safe_timeout = max(5, min(int(timeout_seconds), 45))
        req_locs = [loc.strip() for loc in (locations or []) if loc and loc.strip()]

        errors: list[str] = []
        for name in chain:
            if name == "globalping":
                res = await self._run_globalping(
                    target,
                    ip_version=ip_version,
                    packets=safe_packets,
                    node_count=safe_nodes,
                    locations=req_locs,
                    timeout_seconds=safe_timeout,
                    proxy=proxy,
                    token=globalping_token,
                )
            else:
                res = await self._run_checkhost(
                    target,
                    node_count=safe_nodes,
                    timeout_seconds=safe_timeout,
                    proxy=proxy,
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
            requested_locations=req_locs,
            error_message="；".join(errors) if errors else "公共多节点 Ping API 请求失败，请稍后重试。",
        )

    async def _run_globalping(
        self,
        target: str,
        *,
        ip_version: IpVersionMode,
        packets: int,
        node_count: int,
        locations: list[str],
        timeout_seconds: int,
        proxy: str,
        token: str,
    ) -> MultiPingResult:
        session = await self._get_session()
        proxy_arg = proxy.strip() or None
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }
        if token.strip():
            headers["Authorization"] = f"Bearer {token.strip()}"

        meas_opts: dict[str, Any] = {"packets": packets}
        if ip_version == "v4":
            meas_opts["ipVersion"] = 4
        elif ip_version == "v6":
            meas_opts["ipVersion"] = 6

        def _make_payload(locs: list[str]) -> dict[str, Any]:
            if locs:
                return {
                    "type": "ping",
                    "target": target,
                    "locations": [{"magic": loc} for loc in locs[:node_count]],
                    "limit": max(node_count, len(locs[:node_count])),
                    "measurementOptions": meas_opts,
                }
            return {
                "type": "ping",
                "target": target,
                "locations": [{"magic": "world"}],
                "limit": node_count,
                "measurementOptions": meas_opts,
            }

        deadline = time.monotonic() + float(timeout_seconds)
        measurement_id = ""
        used_locs = list(locations)

        # Try with requested locations first; if 422 (no matching probes) and default locs were used, retry world
        payloads_to_try = [_make_payload(used_locs)]
        if used_locs:
            payloads_to_try.append(_make_payload([]))

        last_err = ""
        for idx, payload in enumerate(payloads_to_try):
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
                        if idx == 1:
                            used_locs = []
                        break
                    err_obj = body.get("error") if isinstance(body, dict) else None
                    err_msg = (
                        str(err_obj.get("message") or "") if isinstance(err_obj, dict) else ""
                    )
                    if resp.status == 429:
                        last_err = "Globalping API 触发速率限制 (HTTP 429)"
                        break
                    if resp.status == 422 and idx == 0 and len(payloads_to_try) > 1:
                        last_err = err_msg or "指定地区暂无在线节点"
                        continue
                    last_err = err_msg or f"Globalping 返回 HTTP {resp.status}"
                    break
            except Exception as exc:
                last_err = f"连接 Globalping 失败：{exc}"
                break

        if not measurement_id:
            return MultiPingResult(
                ok=False,
                status="error",
                target=target,
                provider="globalping",
                requested_locations=used_locs,
                error_message=last_err or "创建 Globalping 探测任务失败。",
            )

        # Poll measurement results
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
                    headers={"Accept": "application/json", "User-Agent": _USER_AGENT},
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

        nodes = parse_globalping_response(last_data)
        if not nodes:
            return MultiPingResult(
                ok=False,
                status="timeout",
                target=target,
                provider="globalping",
                requested_locations=used_locs,
                error_message="等待 Globalping 多节点结果超时，未获取到探测数据。",
            )

        any_ok = any(n.ok for n in nodes)
        all_ok = all(n.ok for n in nodes)
        status = "ok" if all_ok else ("partial" if any_ok else "timeout")
        return MultiPingResult(
            ok=any_ok,
            status=status,
            target=target,
            provider="globalping",
            requested_locations=used_locs,
            nodes=nodes,
            unique_ips=_collect_unique_ips(nodes),
        )

    async def _run_checkhost(
        self,
        target: str,
        *,
        node_count: int,
        timeout_seconds: int,
        proxy: str,
    ) -> MultiPingResult:
        session = await self._get_session()
        proxy_arg = proxy.strip() or None
        headers = {
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }
        deadline = time.monotonic() + float(timeout_seconds)

        init_url = f"{_CHECKHOST_PING_URL}?host={quote(target, safe='')}&max_nodes={node_count}"
        req_timeout = aiohttp.ClientTimeout(total=min(8.0, float(timeout_seconds)))
        try:
            async with session.get(
                init_url,
                headers=headers,
                timeout=req_timeout,
                proxy=proxy_arg,
            ) as resp:
                if resp.status == 429:
                    return MultiPingResult(
                        ok=False,
                        status="error",
                        target=target,
                        provider="check-host",
                        error_message="Check-Host API 触发速率限制 (HTTP 429)",
                    )
                if resp.status != 200:
                    return MultiPingResult(
                        ok=False,
                        status="error",
                        target=target,
                        provider="check-host",
                        error_message=f"Check-Host 返回 HTTP {resp.status}",
                    )
                init_data = await resp.json(content_type=None)
        except Exception as exc:
            return MultiPingResult(
                ok=False,
                status="error",
                target=target,
                provider="check-host",
                error_message=f"连接 Check-Host 失败：{exc}",
            )

        if not isinstance(init_data, dict) or not init_data.get("ok") or not init_data.get("request_id"):
            err_detail = str(init_data.get("error") or "") if isinstance(init_data, dict) else ""
            return MultiPingResult(
                ok=False,
                status="error",
                target=target,
                provider="check-host",
                error_message=err_detail or "Check-Host 创建多节点探测失败。",
            )

        request_id = str(init_data["request_id"])
        report_url = str(init_data.get("permanent_link") or "")
        nodes_meta = init_data.get("nodes") if isinstance(init_data.get("nodes"), dict) else {}
        if not nodes_meta:
            return MultiPingResult(
                ok=False,
                status="error",
                target=target,
                provider="check-host",
                error_message="Check-Host 未分配可用探测节点。",
            )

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

        nodes = parse_checkhost_results(nodes_meta, last_results)
        if not nodes:
            return MultiPingResult(
                ok=False,
                status="timeout",
                target=target,
                provider="check-host",
                report_url=report_url,
                error_message="等待 Check-Host 多节点结果超时。",
            )

        any_ok = any(n.ok for n in nodes)
        all_ok = all(n.ok for n in nodes)
        status = "ok" if all_ok else ("partial" if any_ok else "timeout")
        return MultiPingResult(
            ok=any_ok,
            status=status,
            target=target,
            provider="check-host",
            nodes=nodes,
            unique_ips=_collect_unique_ips(nodes),
            report_url=report_url,
        )
