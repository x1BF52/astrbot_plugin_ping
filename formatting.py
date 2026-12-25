"""Unified plain-text and Markdown formatting for Ping, TCPing, DNS, MTR, Multi-node API Ping, and help output."""

from __future__ import annotations

from typing import TYPE_CHECKING
import unicodedata
from urllib.parse import urlsplit, urlunsplit

from .domestic_matrix import (
    CN_CARRIER_FULL,
    CN_CARRIERS,
    CN_REGION_LABELS,
    CN_REGIONS,
    classify_cn_region,
    get_cn_city_region_label,
)
from .localization import (
    CN_CARRIER_LABELS,
    classify_cn_carrier,
    format_node_location,
    localize_carrier,
    localize_city,
)

if TYPE_CHECKING:
    from .mtr_probe import MtrHop
    from .multiping_service import MultiHttpResult, MultiMtrResult, MultiPingResult
    from .ping_service import DnsLookupResult, MtrResult, PingMode, PingResult, TcpPingResult


def _display_width(text: str) -> int:
    """Compute monospace terminal display width accounting for East Asian wide characters."""
    width = 0
    for ch in text:
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def _pad_right(text: str, target_width: int) -> str:
    pad = max(0, target_width - _display_width(text))
    return text + (" " * pad)


def _pad_left(text: str, target_width: int) -> str:
    pad = max(0, target_width - _display_width(text))
    return (" " * pad) + text


def _format_aligned_table(
    headers: list[str],
    rows: list[list[str]],
    alignments: list[str],
    *,
    sep: str = "  ",
) -> list[str]:
    """Render an East-Asian-width-aligned monospace text table."""
    col_count = len(headers)
    widths = [_display_width(h) for h in headers]
    for row in rows:
        for i in range(col_count):
            cell_w = _display_width(row[i])
            if cell_w > widths[i]:
                widths[i] = cell_w

    def _render_row(cells: list[str]) -> str:
        parts: list[str] = []
        for i, cell in enumerate(cells):
            is_last = i == col_count - 1
            align = alignments[i]
            if align == "r":
                parts.append(_pad_left(cell, widths[i]))
            elif is_last:
                parts.append(cell)
            else:
                parts.append(_pad_right(cell, widths[i]))
        return sep.join(parts)

    lines = [_render_row(headers)]
    for row in rows:
        lines.append(_render_row(row))
    return lines


def _fmt_ms(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.1f} ms" if val < 100 else f"{val:.0f} ms"


def _fmt_ms_compact(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.1f}" if val < 100 else f"{val:.0f}"


def _code(val: str, use_markdown: bool) -> str:
    return f"`{val}`" if use_markdown else val


def _field(label: str, value: str, use_markdown: bool) -> str:
    return f"- **{label}**：{value}" if use_markdown else f"{label}：{value}"


def _redact_http_url(url_str: str) -> tuple[str, bool]:
    """Hide query parameters and any netloc userinfo so sensitive tokens are never echoed into chat."""
    try:
        parsed = urlsplit(url_str)
    except ValueError:
        return url_str, False
    has_query = bool(parsed.query)
    has_userinfo = bool(parsed.username or parsed.password)
    if not has_query and not has_userinfo:
        return url_str, False
    netloc = parsed.netloc
    if has_userinfo and parsed.hostname:
        host_disp = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        try:
            port_part = f":{parsed.port}" if parsed.port is not None else ""
        except ValueError:
            port_part = ""
        netloc = f"{host_disp}{port_part}"
    query_disp = "<已隐藏查询参数>" if has_query else ""
    safe_url = urlunsplit((parsed.scheme, netloc, parsed.path, query_disp, ""))
    return safe_url, True


def _header(title: str, target: str, use_markdown: bool) -> str:
    return f"**{title}**：`{target}`" if use_markdown else f"{title}：{target}"


# ----------------------------------------------------------------------
# ICMP Ping
# ----------------------------------------------------------------------
def format_ping_result(
    result: PingResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
    show_ip_isp: bool = True,
    show_resolved_ip_list: bool = False,
    show_per_packet_rtt: bool = False,
    tcping_cmd: str = "/tcping",
) -> str:
    """Render a PingResult with conclusion-first ordering in Markdown or clean plain text."""
    if result.status == "blocked":
        lines = [_header("Ping 已拦截", result.target, use_markdown)]
        if result.dns_server:
            lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status in {"dns_failed", "permission_denied", "tool_missing", "error"}:
        lines = [_header("Ping 失败", result.target, use_markdown)]
        if result.dns_server:
            lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
        if result.resolved_ip:
            lines.append(
                _field(
                    "解析 IP",
                    f"{_code(result.resolved_ip, use_markdown)} ({result.ip_version})",
                    use_markdown,
                )
            )
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": "Ping 结果",
        "partial_loss": "Ping 结果（部分丢包）",
        "timeout": "Ping 超时",
    }
    title = title_map.get(result.status, "Ping 结果")

    lines = [_header(title, result.target, use_markdown)]
    # Conclusion first: latency & packet stats before metadata
    if result.received > 0 and result.avg_ms is not None:
        rtt_val = (
            f"平均 {_code(_fmt_ms(result.avg_ms), use_markdown)} | "
            f"最小 {_code(_fmt_ms(result.min_ms), use_markdown)} / "
            f"最大 {_code(_fmt_ms(result.max_ms), use_markdown)}"
        )
        if result.ttl is not None:
            rtt_val += f"（TTL {_code(str(result.ttl), use_markdown)}）"
        lines.append(_field("往返延迟", rtt_val, use_markdown))
    else:
        reason = result.error_message or "全部请求超时（目标可能禁 Ping 或网络不可达）"
        lines.append(_field("状态", reason, use_markdown))

    lines.append(
        _field(
            "发包统计",
            (
                f"发送 {_code(str(result.sent), use_markdown)} / "
                f"接收 {_code(str(result.received), use_markdown)} / "
                f"丢失 {_code(str(result.lost), use_markdown)}"
                f"（丢包率 {_code(f'{result.loss_pct:.1f}%', use_markdown)}）"
            ),
            use_markdown,
        )
    )
    lines.append(
        _field(
            "解析 IP",
            f"{_code(result.resolved_ip, use_markdown)} ({result.ip_version})",
            use_markdown,
        )
    )
    if result.dns_server:
        lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
    if show_resolved_ip_list and result.other_ips:
        sep = "、" if use_markdown else ", "
        others = sep.join(_code(ip, use_markdown) for ip in result.other_ips)
        lines.append(_field("其他解析 IP", others, use_markdown))
    if show_ip_location:
        if result.geo is not None:
            lines.append(
                _field(
                    "IP 位置",
                    result.geo.format_summary(use_markdown=use_markdown, show_isp=show_ip_isp),
                    use_markdown,
                )
            )
        elif result.geo_failed:
            lines.append(_field("IP 位置", "查询失败或超时", use_markdown))

    if result.received > 0 and show_per_packet_rtt and result.rtts_ms:
        detail = ", ".join(_code(_fmt_ms(v), use_markdown) for v in result.rtts_ms)
        lines.append(_field("逐包延迟", detail, use_markdown))
    elif result.received == 0 and result.status == "timeout":
        tcp_hint = (tcping_cmd or "").strip() or "/ping tcp"
        lines.append(
            _field(
                "建议",
                f"目标可能禁 Ping（不代表离线），可尝试 {_code(f'{tcp_hint} {result.target}:443', use_markdown)}",
                use_markdown,
            )
        )
    return "\n".join(lines)


# ----------------------------------------------------------------------
# TCPing
# ----------------------------------------------------------------------
def format_tcping_result(
    result: TcpPingResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
    show_ip_isp: bool = True,
    show_resolved_ip_list: bool = False,
    show_per_packet_rtt: bool = False,
) -> str:
    """Render a TcpPingResult with conclusion-first ordering in Markdown or plain text."""
    target_display = f"{result.target}:{result.port}"
    if result.status == "blocked":
        lines = [_header("TCPing 已拦截", target_display, use_markdown)]
        if result.dns_server:
            lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status in {"dns_failed", "error"}:
        lines = [_header("TCPing 失败", target_display, use_markdown)]
        if result.dns_server:
            lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
        if result.resolved_ip:
            lines.append(
                _field(
                    "解析 IP",
                    f"{_code(result.resolved_ip, use_markdown)} ({result.ip_version})",
                    use_markdown,
                )
            )
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": "TCPing 结果",
        "partial_loss": "TCPing 结果（部分失败）",
        "refused": "TCPing 端口拒绝",
        "timeout": "TCPing 超时",
    }
    title = title_map.get(result.status, "TCPing 结果")

    lines = [_header(title, target_display, use_markdown)]
    if result.received > 0 and result.avg_ms is not None:
        rtt_val = (
            f"平均 {_code(_fmt_ms(result.avg_ms), use_markdown)} | "
            f"最小 {_code(_fmt_ms(result.min_ms), use_markdown)} / "
            f"最大 {_code(_fmt_ms(result.max_ms), use_markdown)}"
        )
        lines.append(_field("握手延迟", rtt_val, use_markdown))
        if result.error_message:
            lines.append(_field("异常说明", result.error_message, use_markdown))
    else:
        reason = result.error_message or f"目标端口 TCP {result.port} 无法连接"
        lines.append(_field("状态", reason, use_markdown))

    lines.append(
        _field(
            "连接统计",
            (
                f"尝试 {_code(str(result.sent), use_markdown)} / "
                f"成功 {_code(str(result.received), use_markdown)} / "
                f"失败 {_code(str(result.lost), use_markdown)}"
                f"（失败率 {_code(f'{result.loss_pct:.1f}%', use_markdown)}）"
            ),
            use_markdown,
        )
    )
    lines.append(
        _field(
            "解析 IP",
            f"{_code(result.resolved_ip, use_markdown)} ({result.ip_version}) / TCP {_code(str(result.port), use_markdown)}",
            use_markdown,
        )
    )
    if result.dns_server:
        lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
    if show_resolved_ip_list and result.other_ips:
        sep = "、" if use_markdown else ", "
        others = sep.join(_code(ip, use_markdown) for ip in result.other_ips)
        lines.append(_field("其他解析 IP", others, use_markdown))
    if show_ip_location:
        if result.geo is not None:
            lines.append(
                _field(
                    "IP 位置",
                    result.geo.format_summary(use_markdown=use_markdown, show_isp=show_ip_isp),
                    use_markdown,
                )
            )
        elif result.geo_failed:
            lines.append(_field("IP 位置", "查询失败或超时", use_markdown))

    if result.received > 0 and show_per_packet_rtt and result.rtts_ms:
        detail = ", ".join(_code(_fmt_ms(v), use_markdown) for v in result.rtts_ms)
        lines.append(_field("逐次延迟", detail, use_markdown))
    return "\n".join(lines)


# ----------------------------------------------------------------------
# DNS-Only Mode (Multi-DNS / Multi-Attempt)
# ----------------------------------------------------------------------
def format_dns_result(
    result: DnsLookupResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
    show_ip_isp: bool = True,
) -> str:
    """Render a DnsLookupResult in either Markdown or clean plain-text format."""
    if result.status == "blocked":
        lines = [_header("DNS 解析已拦截", result.target, use_markdown)]
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status == "error":
        lines = [_header("DNS 解析失败", result.target, use_markdown)]
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": "DNS 解析结果",
        "partial": "DNS 解析结果（部分成功）",
        "dns_failed": "DNS 解析失败",
    }
    title = title_map.get(result.status, "DNS 解析结果")
    lines = [_header(title, result.target, use_markdown)]

    total_servers = len(result.server_results)
    ok_servers = sum(1 for s in result.server_results if s.ok)
    meta = f"记录类型 {_code(result.query_type, use_markdown)} | DNS 节点 {_code(f'{ok_servers}/{total_servers}', use_markdown)}"
    if result.attempts_per_server > 1:
        meta += f" | 每节点 {_code(str(result.attempts_per_server), use_markdown)} 次"
    lines.append(_field("查询概览", meta, use_markdown))

    if ok_servers > 1:
        consistency_text = "各节点解析一致" if result.consistent else "各节点解析结果存在差异（可能为 GeoDNS/CDN 或污染）"
        lines.append(_field("一致性", consistency_text, use_markdown))

    for sres in result.server_results:
        if not sres.ok:
            val = f"失败（{sres.error_message}）"
            lines.append(_field(sres.server_label, val, use_markdown))
            continue

        # Build concise answer summary
        primary_recs = [r for r in sres.records if r.rtype != "CNAME"] if result.query_type != "CNAME" else sres.records
        display_recs = primary_recs[:4]
        rec_parts: list[str] = []
        for rec in display_recs:
            ttl_hint = f" (TTL {rec.ttl})" if (rec.ttl is not None and len(display_recs) <= 2) else ""
            rec_parts.append(f"{_code(rec.value, use_markdown)}{ttl_hint}")
        if len(primary_recs) > 4:
            rec_parts.append(f"等 {len(primary_recs)} 条")

        ans_text = "、".join(rec_parts) if rec_parts else "无记录"
        if sres.cnames and result.query_type != "CNAME":
            cname_str = _code(sres.cnames[-1], use_markdown)
            ans_text += f" [CNAME: {cname_str}]"

        if sres.attempts > 1:
            timing = (
                f"成功 {sres.successes}/{sres.attempts}, "
                f"均值 {_fmt_ms(sres.avg_ms)} ({_fmt_ms_compact(sres.min_ms)}~{_fmt_ms_compact(sres.max_ms)} ms)"
            )
            if sres.result_varied:
                timing += ", 多次解析结果有变化"
        else:
            timing = _fmt_ms(sres.avg_ms)

        lines.append(_field(sres.server_label, f"{ans_text} — {timing}", use_markdown))

    if show_ip_location and result.ip_geos:
        geo_items = [
            f"{_code(ip, use_markdown)}: {geo.format_summary(use_markdown=use_markdown, show_isp=show_ip_isp)}"
            for ip, geo in result.ip_geos.items()
        ]
        lines.append(_field("归属地参考", "；".join(geo_items), use_markdown))

    return "\n".join(lines)


# ----------------------------------------------------------------------
# MTR Route Trace
# ----------------------------------------------------------------------
def _build_mtr_table_lines(
    hops: list[MtrHop],
    *,
    show_ip_location: bool = True,
    show_latency: bool = False,
    show_loss: bool = False,
    show_hop_isp: bool = False,
    show_hop_asn: bool = False,
    show_route_tag: bool = False,
) -> list[str]:
    """Build an East-Asian-width-aligned hop table shared by local MTR and multi-node MTR."""
    headers: list[str] = ["跳数", "节点 IP"]
    alignments: list[str] = ["r", "l"]
    if show_loss:
        headers.append("丢包")
        alignments.append("r")
    if show_latency:
        headers.append("平均/最小/最大(ms)")
        alignments.append("l")

    if show_hop_asn:
        headers.append("ASN")
        alignments.append("l")

    include_route = show_route_tag and any(bool(h.route_tag) for h in hops)
    if include_route:
        headers.append("线路")
        alignments.append("l")

    include_hop_loc = show_ip_location
    if include_hop_loc:
        headers.append("所在地")
        alignments.append("l")

    rows: list[list[str]] = []
    for hop in hops:
        ip_disp = hop.ip if hop.ip else "*"
        row: list[str] = [str(hop.hop), ip_disp]
        if show_loss:
            row.append(f"{hop.loss_pct:.1f}%")
        if show_latency:
            if hop.received > 0 and hop.avg_ms is not None:
                rtt_part = f"{_fmt_ms_compact(hop.avg_ms)}/{_fmt_ms_compact(hop.best_ms)}/{_fmt_ms_compact(hop.worst_ms)}"
            else:
                rtt_part = "*"
            row.append(rtt_part)
        if show_hop_asn:
            if not hop.ip or hop.masked:
                row.append("-")
            else:
                row.append(hop.asn or "-")
        if include_route:
            if not hop.ip:
                row.append("-")
            elif hop.masked:
                row.append("内网")
            else:
                row.append(hop.route_tag or "-")
        if include_hop_loc:
            if not hop.ip:
                loc_part = "-"
            elif hop.masked:
                loc_part = "内网"
            elif hop.geo is not None:
                loc_part = (
                    hop.geo.format_summary(use_markdown=False, show_isp=True, show_asn=False)
                    if show_hop_isp
                    else (hop.geo.location or "-")
                )
            else:
                loc_part = "-"
            row.append(loc_part)
        rows.append(row)

    return _format_aligned_table(headers, rows, alignments)


def _format_node_label(
    location: str,
    country: str,
    city: str,
    network: str,
    asn: str,
    *,
    city_name_zh: bool,
    show_carrier: bool = False,
    show_asn: bool = False,
) -> str:
    if country or city:
        label = format_node_location(country, city, city_name_zh=city_name_zh)
    else:
        label = location
    meta_parts: list[str] = []
    if show_carrier and (network or asn):
        carrier = localize_carrier(network, asn, use_zh=city_name_zh)
        if len(carrier) > 28:
            carrier = carrier[:27].rstrip() + "…"
        if carrier:
            meta_parts.append(carrier)
    if show_asn and asn:
        meta_parts.append(asn)
    if meta_parts:
        return f"{label} ({' / '.join(meta_parts)})"
    return label


_CN_CARRIER_ORDER: tuple[str, ...] = ("ct", "cu", "cm", "other")
_CN_REGION_ORDER: dict[str, int] = {"north": 0, "east": 1, "south": 2}


def _node_cn_carrier_key(node: object) -> str:
    key = classify_cn_carrier(getattr(node, "asn", ""), getattr(node, "network", ""))
    return key if key in CN_CARRIER_LABELS else "other"


def _node_cn_sort_key(node: object) -> tuple[int, int, int, float, str]:
    region, prio = classify_cn_region(getattr(node, "city", ""))
    ok_rank = 0 if getattr(node, "ok", False) else 1
    avg = getattr(node, "avg_ms", None)
    return (
        _CN_REGION_ORDER.get(region, 9),
        prio,
        ok_rank,
        avg if isinstance(avg, int | float) else 1e9,
        getattr(node, "location", ""),
    )


def format_mtr_result(
    result: MtrResult,
    *,
    use_markdown: bool = True,
    show_ip_location: bool = True,
    show_ip_isp: bool = False,
    show_latency: bool = False,
    show_loss: bool = False,
    show_hop_isp: bool = False,
    show_hop_asn: bool = False,
    show_route_tag: bool = False,
) -> str:
    """Render an MtrResult in either Markdown or clean plain-text format."""
    if result.status == "blocked":
        lines = [_header("MTR 路由追踪已拦截", result.target, use_markdown)]
        if result.dns_server:
            lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status in {"dns_failed", "permission_denied", "tool_missing", "error"}:
        lines = [_header("MTR 路由追踪失败", result.target, use_markdown)]
        if result.dns_server:
            lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
        if result.resolved_ip:
            lines.append(
                _field(
                    "解析 IP",
                    f"{_code(result.resolved_ip, use_markdown)} ({result.ip_version})",
                    use_markdown,
                )
            )
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": "MTR 路由追踪结果",
        "partial": "MTR 路由追踪结果（未直达目标）",
        "timeout": "MTR 路由追踪超时",
    }
    title = title_map.get(result.status, "MTR 路由追踪结果")
    lines = [_header(title, result.target, use_markdown)]
    lines.append(
        _field(
            "目标 IP",
            f"{_code(result.resolved_ip, use_markdown)} ({result.ip_version})",
            use_markdown,
        )
    )
    if result.dns_server:
        lines.append(_field("使用 DNS", _code(result.dns_server, use_markdown), use_markdown))
    if show_ip_location:
        if result.geo is not None:
            lines.append(
                _field(
                    "目标位置",
                    result.geo.format_summary(
                        use_markdown=use_markdown,
                        show_isp=show_hop_isp or show_ip_isp,
                        show_asn=show_hop_asn or show_ip_isp,
                    ),
                    use_markdown,
                )
            )
        elif result.geo_failed:
            lines.append(_field("目标位置", "查询失败或超时", use_markdown))

    backend_label = {
        "builtin": "内置纯 Python MTR",
        "mtr": "系统 mtr",
        "tracert": "系统 tracert",
        "traceroute": "系统 traceroute",
    }.get(result.backend, result.backend or "自动")
    if result.reached_target:
        reach_str = "已到达目标"
    elif result.early_stopped:
        reach_str = "连续静默跳点提前停止"
    else:
        reach_str = "未在最大跳数内到达目标"
    lines.append(
        _field(
            "追踪信息",
            f"共 {_code(str(len(result.hops)), use_markdown)} 跳（{reach_str}）| 每跳 {result.probes_per_hop} 包 | 引擎：{backend_label}",
            use_markdown,
        )
    )
    if show_route_tag and result.route_summary:
        lines.append(_field("线路识别", result.route_summary, use_markdown))

    if not result.hops:
        lines.append(_field("状态", result.error_message or "未获取到有效路由跳点。", use_markdown))
        return "\n".join(lines)

    table_lines = _build_mtr_table_lines(
        result.hops,
        show_ip_location=show_ip_location,
        show_latency=show_latency,
        show_loss=show_loss,
        show_hop_isp=show_hop_isp,
        show_hop_asn=show_hop_asn,
        show_route_tag=show_route_tag,
    )

    if use_markdown:
        lines.append("```text")
        lines.extend(table_lines)
        lines.append("```")
    else:
        lines.extend(table_lines)

    return "\n".join(lines)


# ----------------------------------------------------------------------
# Multi-Node Public API Ping / TCPing / MTR / HTTP
# ----------------------------------------------------------------------
def format_multiping_result(
    result: MultiPingResult,
    *,
    use_markdown: bool = True,
    city_name_zh: bool = True,
    show_carrier: bool = False,
    show_asn: bool = False,
) -> str:
    """Render a MultiPingResult (including structured 3x3 CnMatrix reports) cleanly."""
    target_disp = f"{result.target}:{result.port}" if result.port is not None else result.target
    prefix_mode = "国内三网多节点" if (result.group_by_carrier or result.cn_matrix is not None) else "多节点"
    mode_name = f"{prefix_mode} TCPing" if result.port is not None else f"{prefix_mode} Ping"
    effective_show_carrier = True if result.group_by_carrier else show_carrier

    if result.status == "blocked":
        lines = [_header(f"{mode_name} 已拦截", target_disp, use_markdown)]
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status == "error" or (not result.nodes and result.cn_matrix is None):
        lines = [_header(f"{mode_name} 失败", target_disp, use_markdown)]
        if result.provider:
            lines.append(_field("数据源", _code(result.provider, use_markdown), use_markdown))
        lines.append(_field("原因", result.error_message or "未获取到节点返回数据。", use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": f"{mode_name} 结果",
        "partial": f"{mode_name} 结果（部分可达）",
        "timeout": f"{mode_name} 全部超时",
    }
    title = title_map.get(result.status, f"{mode_name} 结果")
    provider_label = {
        "globalping": "Globalping API",
        "check-host": "Check-Host API",
    }.get(result.provider, result.provider or "公共 API")

    lines = [_header(title, target_disp, use_markdown)]
    matrix = result.cn_matrix
    multi_ip = len(result.unique_ips) > 1

    if matrix is not None:
        reach_part = (
            f"可达 {_code(f'{matrix.reachable_slots}/{matrix.covered_slots}', use_markdown)}"
            if matrix.covered_slots > 0
            else f"可达 {_code('0', use_markdown)}"
        )
        if matrix.is_sampled:
            sample_extra = (
                f" | 在线探针 {_code(str(matrix.planned_slots), use_markdown)}"
                if matrix.planned_slots < matrix.target_slots
                else ""
            )
            overview = (
                f"接口 {_code(provider_label, use_markdown)} | "
                f"快速抽样 {_code(f'{matrix.target_slots}/9', use_markdown)}{sample_extra} | "
                f"覆盖 {_code(f'{matrix.covered_slots}/{matrix.target_slots}', use_markdown)} | "
                f"{reach_part}"
            )
        else:
            overview = (
                f"接口 {_code(provider_label, use_markdown)} | "
                f"覆盖 {_code(f'{matrix.covered_slots}/9', use_markdown)} 槽位 | "
                f"{reach_part}"
            )
        lines.append(_field("探测概览", overview, use_markdown))

        ok_slot_avgs = [
            s.avg_ms for s in matrix.slots.values() if s.ok and s.avg_ms is not None
        ]
        if ok_slot_avgs:
            lines.append(
                _field(
                    "全局延迟",
                    f"最快 {_code(_fmt_ms(min(ok_slot_avgs)), use_markdown)} / "
                    f"均值 {_code(_fmt_ms(sum(ok_slot_avgs) / len(ok_slot_avgs)), use_markdown)} / "
                    f"最慢 {_code(_fmt_ms(max(ok_slot_avgs)), use_markdown)}",
                    use_markdown,
                )
            )
    else:
        ok_nodes = [n for n in result.nodes if n.ok and n.avg_ms is not None]
        total_nodes = len(result.nodes)
        lines.append(
            _field(
                "探测概览",
                f"接口 {_code(provider_label, use_markdown)} | 可达节点 {_code(f'{len(ok_nodes)}/{total_nodes}', use_markdown)}",
                use_markdown,
            )
        )
        if ok_nodes:
            avgs = [n.avg_ms for n in ok_nodes if n.avg_ms is not None]
            if avgs:
                lines.append(
                    _field(
                        "全局延迟",
                        f"最快 {_code(_fmt_ms(min(avgs)), use_markdown)} / "
                        f"均值 {_code(_fmt_ms(sum(avgs) / len(avgs)), use_markdown)} / "
                        f"最慢 {_code(_fmt_ms(max(avgs)), use_markdown)}",
                        use_markdown,
                    )
                )

    if result.unique_ips:
        shown = result.unique_ips[:4]
        sep = "、" if use_markdown else ", "
        ip_str = sep.join(_code(ip, use_markdown) for ip in shown)
        if len(result.unique_ips) > 4:
            ip_str += f" 等 {len(result.unique_ips)} 个 IP"
        lines.append(_field("解析 IP", ip_str, use_markdown))

    note_text = result.note or (matrix.note if matrix is not None else "")
    if note_text:
        lines.append(_field("提示", note_text, use_markdown))

    def _render_node_metric(node) -> str:
        if node.ok and node.avg_ms is not None:
            metric = f"平均 {_code(_fmt_ms(node.avg_ms), use_markdown)}"
            if node.loss_pct > 0:
                metric += f"（丢包 {node.loss_pct:.0f}%）"
            if multi_ip and node.resolved_ip:
                metric += f" [{_code(node.resolved_ip, use_markdown)}]"
            return metric
        return node.error_message or "超时"

    if matrix is not None:
        for car in CN_CARRIERS:
            car_slots = [matrix.slots[(reg, car)] for reg in CN_REGIONS]
            # In sampled mode, skip unrequested slots; in full 9 mode, display all 3 regions transparently
            visible_slots = [
                s for s in car_slots if (not matrix.is_sampled) or s.status != "not_sampled"
            ]
            if not visible_slots:
                continue
            measured = [s for s in visible_slots if s.measured]
            reachable = [s for s in visible_slots if s.ok and s.avg_ms is not None]
            c_name = CN_CARRIER_FULL[car]
            missing_cnt = len(visible_slots) - len(measured)
            cov_prefix = (
                f"覆盖 {_code(f'{len(measured)}/{len(visible_slots)}', use_markdown)} | "
                if missing_cnt > 0 and measured
                else ""
            )
            if reachable:
                mean_ms = sum(s.avg_ms for s in reachable if s.avg_ms is not None) / len(reachable)
                summary = f"{cov_prefix}可达 {_code(f'{len(reachable)}/{len(measured)}', use_markdown)} | 均值 {_code(_fmt_ms(mean_ms), use_markdown)}"
            elif measured:
                summary = f"{cov_prefix}可达 {_code(f'0/{len(measured)}', use_markdown)}"
            else:
                summary = "暂无合格探针"

            if use_markdown:
                lines.append("")
                lines.append(f"**【{c_name}】**（{summary}）")
            else:
                lines.append(f"【{c_name}】{summary}")

            for slot in visible_slots:
                city_disp = (
                    localize_city(slot.probe_city, use_zh=city_name_zh)
                    if slot.probe_city
                    else ""
                )
                if city_disp:
                    reg_label = get_cn_city_region_label(slot.probe_city, fallback_bucket=slot.region)
                    slot_label = f"{reg_label}·{city_disp}" if reg_label else city_disp
                else:
                    slot_label = CN_REGION_LABELS[slot.region]
                if show_asn and slot.probe_asn:
                    slot_label = f"{slot_label} ({slot.probe_asn})"

                if slot.ok and slot.avg_ms is not None:
                    metric = _code(_fmt_ms(slot.avg_ms), use_markdown)
                    if slot.loss_pct > 0:
                        metric += f"（丢包 {slot.loss_pct:.0f}%）"
                    if multi_ip and slot.resolved_ip:
                        metric += f" [{_code(slot.resolved_ip, use_markdown)}]"
                elif slot.status == "timeout":
                    metric = "超时（100% 丢包）"
                elif slot.status == "failed":
                    metric = slot.error_message or "探测失败"
                elif slot.status == "not_sampled":
                    metric = "未抽样"
                else:
                    reason = slot.error_message or "暂无在线探针"
                    metric = f"缺测（{reason}）"

                if use_markdown:
                    lines.append(f"- **{slot_label}**：{metric}")
                else:
                    lines.append(f"  {slot_label}：{metric}")
    elif result.group_by_carrier:
        grouped: dict[str, list] = {k: [] for k in _CN_CARRIER_ORDER}
        for node in result.nodes:
            grouped[_node_cn_carrier_key(node)].append(node)
        group_names = {
            "ct": "中国电信",
            "cu": "中国联通",
            "cm": "中国移动",
            "other": "其他运营商",
        }
        for gkey in _CN_CARRIER_ORDER:
            g_nodes = grouped[gkey]
            if not g_nodes:
                continue
            g_nodes.sort(key=_node_cn_sort_key)
            g_ok = [n for n in g_nodes if n.ok and n.avg_ms is not None]
            g_avgs = [n.avg_ms for n in g_ok if n.avg_ms is not None]
            g_name = group_names[gkey]
            if g_avgs:
                g_mean = sum(g_avgs) / len(g_avgs)
                summary = f"可达 {_code(f'{len(g_ok)}/{len(g_nodes)}', use_markdown)} | 均值 {_code(_fmt_ms(g_mean), use_markdown)}"
            else:
                summary = f"可达 {_code(f'0/{len(g_nodes)}', use_markdown)}"
            if use_markdown:
                lines.append("")
                lines.append(f"**【{g_name}】**（{summary}）")
            else:
                lines.append(f"【{g_name}】{summary}")
            for node in g_nodes:
                # Inside known 3-ISP groups, omit redundant "(中国电信)" suffix unless group is "other"
                is_known_cn_group = gkey in CN_CARRIER_LABELS
                if is_known_cn_group and node.city:
                    city_disp = localize_city(node.city, use_zh=city_name_zh)
                    reg_label = get_cn_city_region_label(node.city)
                    label = f"{reg_label}·{city_disp}" if reg_label else city_disp
                    if show_asn and node.asn:
                        label = f"{label} ({node.asn})"
                else:
                    label = _format_node_label(
                        node.location,
                        node.country,
                        node.city,
                        node.network,
                        node.asn,
                        city_name_zh=city_name_zh,
                        show_carrier=effective_show_carrier,
                        show_asn=show_asn,
                    )
                if node.ok and node.avg_ms is not None:
                    metric = _code(_fmt_ms(node.avg_ms), use_markdown)
                    if node.loss_pct > 0:
                        metric += f"（丢包 {node.loss_pct:.0f}%）"
                    if multi_ip and node.resolved_ip:
                        metric += f" [{_code(node.resolved_ip, use_markdown)}]"
                else:
                    metric = node.error_message or "超时"
                if use_markdown:
                    lines.append(f"- **{label}**：{metric}")
                else:
                    lines.append(f"  {label}：{metric}")
    else:
        for node in result.nodes:
            label = _format_node_label(
                node.location,
                node.country,
                node.city,
                node.network,
                node.asn,
                city_name_zh=city_name_zh,
                show_carrier=effective_show_carrier,
                show_asn=show_asn,
            )
            lines.append(_field(label, _render_node_metric(node), use_markdown))

    if result.report_url:
        lines.append(_field("在线报告", result.report_url, use_markdown))

    return "\n".join(lines)


def format_multimtr_result(
    result: MultiMtrResult,
    *,
    use_markdown: bool = True,
    city_name_zh: bool = True,
    show_carrier: bool = False,
    show_asn: bool = False,
    show_ip_location: bool = True,
    show_latency: bool = False,
    show_loss: bool = False,
    show_hop_isp: bool = False,
    show_hop_asn: bool = False,
    show_route_tag: bool = False,
) -> str:
    """Render a MultiMtrResult across remote Globalping nodes, separating trace completion from target reach."""
    target_disp = f"{result.target}:{result.port}" if result.port is not None else result.target
    if result.status == "blocked":
        lines = [_header("多节点 MTR 已拦截", target_disp, use_markdown)]
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status == "error" or not result.nodes:
        lines = [_header("多节点 MTR 失败", target_disp, use_markdown)]
        lines.append(_field("原因", result.error_message or "未获取到多节点 MTR 返回数据。", use_markdown))
        return "\n".join(lines)

    completed_nodes = [n for n in result.nodes if n.ok]
    reached_nodes = [n for n in result.nodes if n.ok and n.reached_target]
    proto = f"TCP {result.port}" if result.port is not None else "ICMP"
    effective_show_carrier = True if result.group_by_carrier else show_carrier
    title = "国内三网多节点 MTR 路由追踪结果" if result.group_by_carrier else "多节点 MTR 路由追踪结果"
    lines = [_header(title, target_disp, use_markdown)]
    lines.append(
        _field(
            "探测概览",
            (
                f"接口 {_code('Globalping API', use_markdown)} | 协议 {_code(proto, use_markdown)} | "
                f"追踪完成 {_code(f'{len(completed_nodes)}/{len(result.nodes)}', use_markdown)} | "
                f"到达目标 {_code(f'{len(reached_nodes)}/{len(result.nodes)}', use_markdown)}"
            ),
            use_markdown,
        )
    )
    if result.note:
        lines.append(_field("提示", result.note, use_markdown))

    ordered_nodes = list(result.nodes)
    if result.group_by_carrier:
        carrier_rank = {k: i for i, k in enumerate(_CN_CARRIER_ORDER)}
        ordered_nodes.sort(
            key=lambda n: (carrier_rank.get(_node_cn_carrier_key(n), 9), _node_cn_sort_key(n))
        )

    for idx, node in enumerate(ordered_nodes, start=1):
        label = _format_node_label(
            node.location,
            node.country,
            node.city,
            node.network,
            node.asn,
            city_name_zh=city_name_zh,
            show_carrier=effective_show_carrier,
            show_asn=show_asn,
        )
        if not node.ok or not node.hops:
            lines.append(_field(f"节点 {idx} · {label}", node.error_message or "追踪失败", use_markdown))
            continue

        reach = "已达目标" if node.reached_target else "未达目标"
        summary_parts = [f"共 {len(node.hops)} 跳（{reach}）"]
        if node.resolved_ip:
            summary_parts.append(f"解析 {_code(node.resolved_ip, use_markdown)}")
        if show_route_tag and node.route_summary:
            summary_parts.append(f"线路：{node.route_summary}")
        lines.append(_field(f"节点 {idx} · {label}", " | ".join(summary_parts), use_markdown))

        table_lines = _build_mtr_table_lines(
            node.hops,
            show_ip_location=show_ip_location,
            show_latency=show_latency,
            show_loss=show_loss,
            show_hop_isp=show_hop_isp,
            show_hop_asn=show_hop_asn,
            show_route_tag=show_route_tag,
        )
        if use_markdown:
            lines.append("```text")
            lines.extend(table_lines)
            lines.append("```")
        else:
            lines.extend(table_lines)

    return "\n".join(lines)


def format_multihttp_result(
    result: MultiHttpResult,
    *,
    use_markdown: bool = True,
    city_name_zh: bool = True,
    show_carrier: bool = False,
    show_asn: bool = False,
) -> str:
    """Render a MultiHttpResult (status code + DNS/TCP/TLS/TTFB/Total breakdown)."""
    disp_url, query_redacted = _redact_http_url(result.url)
    if result.status == "blocked":
        lines = [_header("多节点 HTTP 测速已拦截", disp_url, use_markdown)]
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status == "error" or not result.nodes:
        lines = [_header("多节点 HTTP 测速失败", disp_url, use_markdown)]
        if result.provider:
            lines.append(_field("数据源", _code(result.provider, use_markdown), use_markdown))
        lines.append(_field("原因", result.error_message or "未获取到节点返回数据。", use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": "多节点 HTTP 测速结果",
        "partial": "多节点 HTTP 测速结果（部分成功）",
        "http_error": "多节点 HTTP 测速异常（目标返回错误状态码）",
        "timeout": "多节点 HTTP 测速全部超时",
    }
    provider_label = {
        "globalping": "Globalping API",
        "check-host": "Check-Host API",
    }.get(result.provider, result.provider or "公共 API")

    ok_nodes = [n for n in result.nodes if n.ok and n.total_ms is not None]
    lines = [_header(title_map.get(result.status, "多节点 HTTP 测速结果"), disp_url, use_markdown)]
    lines.append(
        _field(
            "探测概览",
            f"接口 {_code(provider_label, use_markdown)} | 成功节点 {_code(f'{len(ok_nodes)}/{len(result.nodes)}', use_markdown)}",
            use_markdown,
        )
    )

    totals = [n.total_ms for n in ok_nodes if n.total_ms is not None]
    if totals:
        lines.append(
            _field(
                "总耗时统计",
                f"最快 {_code(_fmt_ms(min(totals)), use_markdown)} / "
                f"均值 {_code(_fmt_ms(sum(totals) / len(totals)), use_markdown)} / "
                f"最慢 {_code(_fmt_ms(max(totals)), use_markdown)}",
                use_markdown,
            )
        )

    if result.unique_ips:
        shown = result.unique_ips[:4]
        sep = "、" if use_markdown else ", "
        ip_str = sep.join(_code(ip, use_markdown) for ip in shown)
        if len(result.unique_ips) > 4:
            ip_str += f" 等 {len(result.unique_ips)} 个 IP"
        lines.append(_field("解析 IP", ip_str, use_markdown))

    notes: list[str] = []
    if result.note:
        notes.append(result.note)
    if query_redacted:
        notes.append("为保护隐私，展示中已隐藏 URL 查询参数（远程探测已按原始链接发起）")
    if notes:
        lines.append(_field("提示", "；".join(notes), use_markdown))

    for node in result.nodes:
        label = _format_node_label(
            node.location,
            node.country,
            node.city,
            node.network,
            node.asn,
            city_name_zh=city_name_zh,
            show_carrier=show_carrier,
            show_asn=show_asn,
        )
        if node.total_ms is None or (not node.ok and node.status_code is None):
            lines.append(_field(label, node.error_message or "请求失败", use_markdown))
            continue

        if node.status_code is not None:
            code_part = f"HTTP {_code(str(node.status_code), use_markdown)}"
            if not node.ok and node.status_text:
                code_part += f" {node.status_text}"
        else:
            code_part = "OK"
        segs: list[str] = [f"总计 {_code(_fmt_ms(node.total_ms), use_markdown)}"]
        if node.ttfb_ms is not None:
            segs.append(f"TTFB {_fmt_ms_compact(node.ttfb_ms)}")
        if node.dns_ms is not None:
            segs.append(f"DNS {_fmt_ms_compact(node.dns_ms)}")
        if node.tcp_ms is not None:
            segs.append(f"TCP {_fmt_ms_compact(node.tcp_ms)}")
        if node.tls_ms is not None:
            segs.append(f"TLS {_fmt_ms_compact(node.tls_ms)}")
        lines.append(_field(label, f"{code_part} | {' / '.join(segs)}", use_markdown))

    if result.report_url:
        lines.append(_field("在线报告", result.report_url, use_markdown))

    return "\n".join(lines)


# ----------------------------------------------------------------------
# Help Output
# ----------------------------------------------------------------------
def format_help_message(
    primary_cmd: str,
    *,
    default_count: int = 4,
    max_count: int = 10,
    allow_custom_dns: bool = True,
    default_dns_label: str = "",
    use_markdown: bool = True,
    mode: PingMode = "ping",
    detailed: bool = True,
    mtr_cmd: str = "/mtr",
    dns_cmd: str = "/dns",
    tcping_cmd: str = "/tcping",
    multiping_cmd: str = "/mping",
    mtcping_cmd: str = "/mtcping",
    cnping_cmd: str = "/cnping",
    multimtr_cmd: str = "/mmtr",
    cnmtr_cmd: str = "/cnmtr",
    http_cmd: str = "/http",
    default_tcp_port: int = 80,
    default_max_hops: int = 20,
    default_nodes: int = 6,
) -> str:
    """Format usage instructions reflecting the currently configured trigger command and mode."""
    cmd = primary_cmd.strip() or "/ping"

    if mode == "ping" and not detailed:
        cn_disp = cnping_cmd.strip() or f"{cmd} cn"
        tcp_disp = tcping_cmd.strip() or f"{cmd} tcp"
        dns_disp = dns_cmd.strip() or f"{cmd} dns"
        mtr_disp = mtr_cmd.strip() or f"{cmd} mtr"
        if use_markdown:
            return "\n".join(
                [
                    "**网络诊断快捷上手**",
                    f"- `{cmd} example.com`：本地 ICMP Ping（支持直接粘贴 `https://...` 自动裁切域名）",
                    f"- `{cn_disp} example.com`：国内华北 / 华东 / 华南 × 电信 / 联通 / 移动三网对比",
                    f"- `{tcp_disp} example.com:443`：TCP 端口连通与握手测速",
                    f"- `{dns_disp} example.com`：多 DNS 对比（支持 `AAAA`/`MX` 与 IP 反查 PTR）",
                    f"- `{mtr_disp} example.com`：路由追踪（更多模式与参数请发 `{cmd} --help`）",
                ]
            )
        return "\n".join(
            [
                "网络诊断快捷上手：",
                f"  {cmd} example.com        本地 Ping（支持直接粘贴网址自动裁切域名）",
                f"  {cn_disp} example.com    国内三区三网（电信 / 联通 / 移动）对比",
                f"  {tcp_disp} example.com:443  TCP 端口握手测速",
                f"  {dns_disp} example.com   多 DNS 解析对比（支持 IP 自动反查 PTR）",
                f"  {mtr_disp} example.com   路由追踪（完整用法请发 {cmd} --help）",
            ]
        )

    if mode == "mtr":
        target_cmd = mtr_cmd.strip() or f"{cmd} mtr"
        if use_markdown:
            return "\n".join(
                [
                    "**MTR 路由追踪用法**",
                    f"- `{target_cmd} <域名或IP>`：默认追踪最多 `{default_max_hops}` 跳",
                    f"- `{target_cmd} -H <最大跳数> -c <每跳次数> <目标>`：自定义最大跳数与每跳发包数",
                    f"- `{target_cmd} -4 / -6 <目标>`：强制 IPv4 或 IPv6 路由追踪",
                    f"- 示例：`{target_cmd} -H 15 -c 4 1.1.1.1`",
                ]
            )
        return "\n".join(
            [
                "MTR 路由追踪用法：",
                f"  {target_cmd} <域名或IP>  默认追踪最多 {default_max_hops} 跳",
                f"  {target_cmd} -H <最大跳数> -c <每跳次数> <目标>  自定义跳数与发包数",
                f"  {target_cmd} -4 / -6 <目标>  强制 IPv4 或 IPv6 追踪",
                f"示例：{target_cmd} -H 15 -c 4 1.1.1.1",
            ]
        )

    if mode == "dns":
        target_cmd = dns_cmd.strip() or f"{cmd} dns"
        if use_markdown:
            return "\n".join(
                [
                    "**仅 DNS 解析模式用法**",
                    f"- `{target_cmd} <域名>`：并发使用默认多组 DNS 解析并对比一致性",
                    f"- `{target_cmd} -d ali,cf,google <域名>`（或 `@ali @cf` / `-d all`）：同时向多个 DNS 查询",
                    f"- `{target_cmd} -c <次数> <域名>`：每个 DNS 连续解析多次（测试延迟抖动与轮询变化）",
                    f"- `{target_cmd} -4 / -6 / -t <A|AAAA|CNAME|MX|TXT|NS|PTR> <域名或IP>`：指定记录类型（也可直接写 `{target_cmd} baidu.com AAAA` 或 `{target_cmd} 1.1.1.1` 反查 PTR）",
                    f"- 示例：`{target_cmd} -c 3 -d ali,dnspod,cf,google baidu.com`",
                ]
            )
        return "\n".join(
            [
                "仅 DNS 解析模式用法：",
                f"  {target_cmd} <域名>  并发使用默认多组 DNS 解析并对比一致性",
                f"  {target_cmd} -d ali,cf,google <域名>（或 @ali @cf / -d all）  指定多个 DNS",
                f"  {target_cmd} -c <次数> <域名>  每个 DNS 连续解析多次（1 ~ {max_count}）",
                f"  {target_cmd} -4 / -6 / -t <A|AAAA|CNAME|MX|TXT|NS|PTR> <域名或IP>  指定记录类型（支持直接写 AAAA/MX 或 IP 自动反查 PTR）",
                f"示例：{target_cmd} -c 3 -d ali,dnspod,cf,google baidu.com",
            ]
        )

    if mode == "tcping":
        target_cmd = tcping_cmd.strip() or f"{cmd} tcp"
        if use_markdown:
            return "\n".join(
                [
                    "**TCPing 端口测速用法**",
                    f"- `{target_cmd} <目标>:<端口>` 或 `{target_cmd} <目标> <端口>`（默认端口 `{default_tcp_port}`）",
                    f"- `{target_cmd} -p <端口> -c <次数> -4/-6 <目标>`：自定义端口、次数与协议族",
                    f"- 示例：`{target_cmd} github.com:443` 或 `{target_cmd} -c 5 1.1.1.1 443`",
                ]
            )
        return "\n".join(
            [
                "TCPing 端口测速用法：",
                f"  {target_cmd} <目标>:<端口> 或 {target_cmd} <目标> <端口>（默认端口 {default_tcp_port}）",
                f"  {target_cmd} -p <端口> -c <次数> -4/-6 <目标>  自定义端口、次数与协议族",
                f"示例：{target_cmd} github.com:443 或 {target_cmd} -c 5 1.1.1.1 443",
            ]
        )

    if mode == "multiping":
        target_cmd = multiping_cmd.strip() or f"{cmd} multi"
        if use_markdown:
            return "\n".join(
                [
                    "**多节点公共 API Ping / TCPing 用法**",
                    f"- `{target_cmd} <域名或IP>`：调用公共接口从全球多节点并发 Ping（默认 `{default_nodes}` 个节点）",
                    f"- `{target_cmd} -p <端口> <目标>`（或 `<目标>:<端口>`）：全球多节点 TCP 端口连通测速",
                    f"- `{target_cmd} -l <地区列表> --nodes <数量> <目标>`：指定地区（如 `CN,HK,JP,SG,US,DE`）与节点数",
                    f"- `{target_cmd} --provider <auto|globalping|check-host> <目标>`：选择公共接口源",
                    f"- 示例：`{target_cmd} -l CN,HK,JP,US,DE --nodes 6 cloudflare.com`",
                ]
            )
        return "\n".join(
            [
                "多节点公共 API Ping / TCPing 用法：",
                f"  {target_cmd} <域名或IP>  调用公共接口从全球多节点 Ping（默认 {default_nodes} 节点）",
                f"  {target_cmd} -p <端口> <目标>（或 <目标>:<端口>）  全球多节点 TCP 端口测速",
                f"  {target_cmd} -l <地区列表> --nodes <数量> <目标>  指定地区（如 CN,HK,JP,SG,US,DE）",
                f"  {target_cmd} --provider <auto|globalping|check-host> <目标>  指定公共接口",
                f"示例：{target_cmd} -l CN,HK,JP,US,DE --nodes 6 cloudflare.com",
            ]
        )

    if mode == "multimtr":
        target_cmd = multimtr_cmd.strip() or f"{cmd} mmtr"
        if use_markdown:
            return "\n".join(
                [
                    "**多节点远程 MTR 路由追踪用法**",
                    f"- `{target_cmd} <域名或IP>`：通过 Globalping 从多地节点发起路由追踪与线路识别",
                    f"- `{target_cmd} -l <地区列表> --nodes <数量> -p <端口> <目标>`：指定节点地区、数量与 TCP MTR 端口",
                    f"- 示例：`{target_cmd} -l CN,HK,JP --nodes 3 1.1.1.1`",
                ]
            )
        return "\n".join(
            [
                "多节点远程 MTR 路由追踪用法：",
                f"  {target_cmd} <域名或IP>  通过 Globalping 从多地节点发起路由追踪与线路识别",
                f"  {target_cmd} -l <地区列表> --nodes <数量> -p <端口> <目标>  指定地区、数量与 TCP 端口",
                f"示例：{target_cmd} -l CN,HK,JP --nodes 3 1.1.1.1",
            ]
        )

    if mode == "mtcping":
        target_cmd = mtcping_cmd.strip() or f"{cmd} mtcp"
        if use_markdown:
            return "\n".join(
                [
                    "**多节点 TCPing 端口测速用法（支持任意 TCP 端口，非仅 HTTP）**",
                    f"- `{target_cmd} <目标>:<端口>` 或 `{target_cmd} <目标> <端口>`（默认端口 `{default_tcp_port}`）",
                    f"- `{target_cmd} -l <地区列表> --nodes <数量> -p <端口> <目标>`：指定全球或国内地区（如 `三网`、`CN,HK,JP,US`）",
                    f"- 示例：`{target_cmd} github.com:22` 或 `{target_cmd} -l 三网 cloudflare.com 443`",
                ]
            )
        return "\n".join(
            [
                "多节点 TCPing 端口测速用法（支持任意 TCP 端口，非仅 HTTP）：",
                f"  {target_cmd} <目标>:<端口> 或 {target_cmd} <目标> <端口>（默认端口 {default_tcp_port}）",
                f"  {target_cmd} -l <地区列表> --nodes <数量> -p <端口> <目标>  指定地区与端口",
                f"示例：{target_cmd} github.com:22 或 {target_cmd} -l 三网 cloudflare.com 443",
            ]
        )

    if mode == "cnping":
        target_cmd = cnping_cmd.strip() or f"{cmd} cn"
        if use_markdown:
            return "\n".join(
                [
                    "**国内三区三网多节点 Ping / TCPing 用法**",
                    f"- `{target_cmd} <域名或IP>`：默认按华北 / 华东 / 华南三大出口区 × 电信 / 联通 / 移动三网并发 Ping，并按运营商分组展示",
                    f"- `{target_cmd} -p <端口> <目标>`（或 `<目标>:<端口>`）：国内三网并发 TCPing（支持任意端口）",
                    f"- `{target_cmd} --nodes <数量> <目标>`：自定义节点数量（自动兼顾三大出口区与三网）",
                    f"- 示例：`{target_cmd} cloudflare.com` 或 `{target_cmd} github.com:443`",
                ]
            )
        return "\n".join(
            [
                "国内三区三网多节点 Ping / TCPing 用法：",
                f"  {target_cmd} <域名或IP>  默认按华北/华东/华南 × 电信/联通/移动并发 Ping 并按运营商分组展示",
                f"  {target_cmd} -p <端口> <目标>（或 <目标>:<端口>）  国内三网并发 TCPing",
                f"  {target_cmd} --nodes <数量> <目标>  自定义节点数量（均衡覆盖三区三网）",
                f"示例：{target_cmd} cloudflare.com 或 {target_cmd} github.com:443",
            ]
        )

    if mode == "cnmtr":
        target_cmd = cnmtr_cmd.strip() or f"{cmd} cnmtr"
        if use_markdown:
            return "\n".join(
                [
                    "**国内三网远程 MTR 路由追踪用法**",
                    f"- `{target_cmd} <域名或IP>`：默认从华北/华东/华南 × 电信/联通/移动三网探针发起远程 MTR（默认 3 节点覆盖三区三网）",
                    f"- `{target_cmd} -p <端口> <目标>`：使用 TCP MTR 追踪指定端口路由",
                    f"- 示例：`{target_cmd} 1.1.1.1`",
                ]
            )
        return "\n".join(
            [
                "国内三网远程 MTR 路由追踪用法：",
                f"  {target_cmd} <域名或IP>  默认从华北/华东/华南 × 电信/联通/移动探针发起远程 MTR（默认 3 节点）",
                f"  {target_cmd} -p <端口> <目标>  使用 TCP MTR 追踪指定端口",
                f"示例：{target_cmd} 1.1.1.1",
            ]
        )

    if mode == "http":
        target_cmd = http_cmd.strip() or f"{cmd} http"
        if use_markdown:
            return "\n".join(
                [
                    "**多节点 HTTP/HTTPS 测速用法**",
                    f"- `{target_cmd} <URL或域名>`：全球多节点并发测试状态码、DNS、TCP、TLS、TTFB 与总耗时",
                    f"- `{target_cmd} -l <地区列表> --nodes <数量> <URL>`：指定地区与节点数",
                    f"- 示例：`{target_cmd} -l CN,HK,JP,US https://www.cloudflare.com`",
                ]
            )
        return "\n".join(
            [
                "多节点 HTTP/HTTPS 测速用法：",
                f"  {target_cmd} <URL或域名>  全球多节点测试状态码与 DNS/TCP/TLS/TTFB 耗时",
                f"  {target_cmd} -l <地区列表> --nodes <数量> <URL>  指定地区与节点数",
                f"示例：{target_cmd} -l CN,HK,JP,US https://www.cloudflare.com",
            ]
        )

    # Default comprehensive help for /ping
    shortcut_hints: list[str] = []
    for sc in (
        mtr_cmd,
        dns_cmd,
        tcping_cmd,
        multiping_cmd,
        mtcping_cmd,
        cnping_cmd,
        multimtr_cmd,
        cnmtr_cmd,
        http_cmd,
    ):
        if sc:
            shortcut_hints.append(f"`{sc}`" if use_markdown else sc)

    if use_markdown:
        lines = [
            "**网络诊断（Ping / MTR / DNS / TCPing / 国内三网 / 全球多节点 / HTTP）插件用法**",
            f"- `{cmd} <域名或IP>`：本地 ICMP Ping（默认 `{default_count}` 次，支持 `-4`/`-6`、`-c 1~{max_count}`）",
            f"- `{cmd} tcp <目标>:<端口>`（或 `-p <端口>`）：本地 TCPing 端口握手测速（默认端口 `{default_tcp_port}`）",
            f"- `{cmd} mtr <目标>`（支持 `-H <跳数>`、`-c <次数>`）：本地 MTR 路由追踪",
            f"- `{cmd} dns <域名>`（支持 `-d ali,cf,google` / `-c <次数>` / `-t <记录类型>`）：仅 DNS 多节点/多次解析",
            f"- `{cmd} multi <目标>` / `{cmd} mtcp <目标>:<端口>`：全球多节点 Ping 与任意端口 TCPing（支持 `-l 三网` / `CN,HK,JP,US`）",
            f"- `{cmd} cn <目标>` / `{cmd} cnmtr <目标>`：国内电信/联通/移动三网 Ping 与远程 MTR",
            f"- `{cmd} mmtr <目标>` / `{cmd} http <URL>`：全球多节点远程 MTR 与 HTTP 测速",
        ]
        if allow_custom_dns:
            lines.append(
                f"- `{cmd} -d <DNS> <目标>`（也支持 `--dns` / `@<DNS>`）：单次指定 DNS"
                "（支持 IP、DoH URL 或预设 `ali`/`dnspod`/`cf`/`google`/`system`）"
            )
        if shortcut_hints:
            lines.append(f"- 快捷指令：{' / '.join(shortcut_hints)}")
        if default_dns_label:
            lines.append(f"- 当前默认 DNS：`{default_dns_label}`")
        example = (
            f"`{cmd} -4 -c 5 -d 223.5.5.5 example.com`"
            if allow_custom_dns
            else f"`{cmd} -4 -c 5 example.com`"
        )
        lines.append(f"- 示例：{example}")
        return "\n".join(lines)

    lines = [
        "网络诊断（Ping / MTR / DNS / TCPing / 国内三网 / 全球多节点 / HTTP）插件用法：",
        f"  {cmd} <域名或IP>  本地 ICMP Ping（默认 {default_count} 次，支持 -4/-6、-c 1~{max_count}）",
        f"  {cmd} tcp <目标>:<端口>（或 -p <端口>）  本地 TCPing 端口测速（默认端口 {default_tcp_port}）",
        f"  {cmd} mtr <目标>（支持 -H <跳数> -c <次数>）  本地 MTR 路由追踪",
        f"  {cmd} dns <域名>（支持 -d ali,cf -c <次数> -t <类型>）  仅 DNS 多节点/多次解析",
        f"  {cmd} multi <目标> / {cmd} mtcp <目标>:<端口>  全球多节点 Ping 与任意端口 TCPing（支持 -l 三网 / CN,HK,JP）",
        f"  {cmd} cn <目标> / {cmd} cnmtr <目标>  国内电信/联通/移动三网 Ping 与远程 MTR",
        f"  {cmd} mmtr <目标> / {cmd} http <URL>  全球多节点远程 MTR 与 HTTP 测速",
    ]
    if allow_custom_dns:
        lines.append(
            f"  {cmd} -d <DNS> <目标>（或 --dns / @DNS）  单次指定 DNS"
            "（支持 IP、DoH 或 ali/dnspod/cf/google/system）"
        )
    if shortcut_hints:
        lines.append(f"快捷指令：{' / '.join(shortcut_hints)}")
    if default_dns_label:
        lines.append(f"当前默认 DNS：{default_dns_label}")
    example = (
        f"{cmd} -4 -c 5 -d 223.5.5.5 example.com"
        if allow_custom_dns
        else f"{cmd} -4 -c 5 example.com"
    )
    lines.append(f"示例：{example}")
    return "\n".join(lines)
