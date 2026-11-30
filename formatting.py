"""Unified plain-text and Markdown formatting for Ping, TCPing, DNS, MTR, Multi-node API Ping, and help output."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .multiping_service import MultiPingResult
    from .ping_service import DnsLookupResult, MtrResult, PingMode, PingResult, TcpPingResult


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
    show_resolved_ip_list: bool = False,
    show_per_packet_rtt: bool = False,
) -> str:
    """Render a PingResult in either Markdown or clean plain-text format."""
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
                _field("IP 位置", result.geo.format_summary(use_markdown=use_markdown), use_markdown)
            )
        elif result.geo_failed:
            lines.append(_field("IP 位置", "查询失败或超时", use_markdown))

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
    if result.received > 0 and result.avg_ms is not None:
        rtt_val = (
            f"最小 {_code(_fmt_ms(result.min_ms), use_markdown)} / "
            f"平均 {_code(_fmt_ms(result.avg_ms), use_markdown)} / "
            f"最大 {_code(_fmt_ms(result.max_ms), use_markdown)}"
        )
        if result.ttl is not None:
            rtt_val += f"（TTL {_code(str(result.ttl), use_markdown)}）"
        lines.append(_field("往返延迟", rtt_val, use_markdown))
        if show_per_packet_rtt and result.rtts_ms:
            detail = ", ".join(_code(_fmt_ms(v), use_markdown) for v in result.rtts_ms)
            lines.append(_field("逐包延迟", detail, use_markdown))
    else:
        reason = result.error_message or "全部请求超时（目标可能禁 Ping 或网络不可达）"
        lines.append(_field("状态", reason, use_markdown))
    return "\n".join(lines)


# ----------------------------------------------------------------------
# TCPing
# ----------------------------------------------------------------------
def format_tcping_result(
    result: TcpPingResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
    show_resolved_ip_list: bool = False,
    show_per_packet_rtt: bool = False,
) -> str:
    """Render a TcpPingResult in either Markdown or clean plain-text format."""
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
                _field("IP 位置", result.geo.format_summary(use_markdown=use_markdown), use_markdown)
            )
        elif result.geo_failed:
            lines.append(_field("IP 位置", "查询失败或超时", use_markdown))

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
    if result.received > 0 and result.avg_ms is not None:
        rtt_val = (
            f"最小 {_code(_fmt_ms(result.min_ms), use_markdown)} / "
            f"平均 {_code(_fmt_ms(result.avg_ms), use_markdown)} / "
            f"最大 {_code(_fmt_ms(result.max_ms), use_markdown)}"
        )
        lines.append(_field("握手延迟", rtt_val, use_markdown))
        if result.error_message:
            lines.append(_field("异常说明", result.error_message, use_markdown))
        if show_per_packet_rtt and result.rtts_ms:
            detail = ", ".join(_code(_fmt_ms(v), use_markdown) for v in result.rtts_ms)
            lines.append(_field("逐次延迟", detail, use_markdown))
    else:
        reason = result.error_message or f"目标端口 TCP {result.port} 无法连接"
        lines.append(_field("状态", reason, use_markdown))
    return "\n".join(lines)


# ----------------------------------------------------------------------
# DNS-Only Mode (Multi-DNS / Multi-Attempt)
# ----------------------------------------------------------------------
def format_dns_result(
    result: DnsLookupResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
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
            f"{_code(ip, use_markdown)}: {geo.format_summary(use_markdown=use_markdown)}"
            for ip, geo in result.ip_geos.items()
        ]
        lines.append(_field("归属地参考", "；".join(geo_items), use_markdown))

    return "\n".join(lines)


# ----------------------------------------------------------------------
# MTR Route Trace
# ----------------------------------------------------------------------
def format_mtr_result(
    result: MtrResult,
    *,
    use_markdown: bool = False,
    show_ip_location: bool = True,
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
                _field("目标位置", result.geo.format_summary(use_markdown=use_markdown), use_markdown)
            )
        elif result.geo_failed:
            lines.append(_field("目标位置", "查询失败或超时", use_markdown))

    backend_label = {
        "builtin": "内置纯 Python MTR",
        "mtr": "系统 mtr",
        "tracert": "系统 tracert",
        "traceroute": "系统 traceroute",
    }.get(result.backend, result.backend or "自动")
    reach_str = "已到达目标" if result.reached_target else "未在最大跳数内到达目标"
    lines.append(
        _field(
            "追踪信息",
            f"共 {_code(str(len(result.hops)), use_markdown)} 跳（{reach_str}）| 每跳 {result.probes_per_hop} 包 | 引擎：{backend_label}",
            use_markdown,
        )
    )

    if not result.hops:
        lines.append(_field("状态", result.error_message or "未获取到有效路由跳点。", use_markdown))
        return "\n".join(lines)

    table_lines = ["跳数  节点 IP                  丢包    平均/最小/最大(ms)"]
    for hop in result.hops:
        ip_disp = hop.ip if hop.ip else "*"
        if hop.received > 0 and hop.avg_ms is not None:
            rtt_part = f"{_fmt_ms_compact(hop.avg_ms)}/{_fmt_ms_compact(hop.best_ms)}/{_fmt_ms_compact(hop.worst_ms)}"
        else:
            rtt_part = "*"
        loss_part = f"{hop.loss_pct:5.1f}%"
        table_lines.append(f"{hop.hop:>2d}    {ip_disp:<23s} {loss_part}  {rtt_part}")

    if use_markdown:
        lines.append("```text")
        lines.extend(table_lines)
        lines.append("```")
    else:
        lines.extend(table_lines)

    return "\n".join(lines)


# ----------------------------------------------------------------------
# Multi-Node Public API Ping
# ----------------------------------------------------------------------
def format_multiping_result(
    result: MultiPingResult,
    *,
    use_markdown: bool = False,
) -> str:
    """Render a MultiPingResult from public APIs in Markdown or clean plain-text format."""
    if result.status == "blocked":
        lines = [_header("多节点 Ping 已拦截", result.target, use_markdown)]
        lines.append(_field("原因", result.error_message, use_markdown))
        return "\n".join(lines)

    if result.status == "error" or not result.nodes:
        lines = [_header("多节点 Ping 失败", result.target, use_markdown)]
        if result.provider:
            lines.append(_field("数据源", _code(result.provider, use_markdown), use_markdown))
        lines.append(_field("原因", result.error_message or "未获取到节点返回数据。", use_markdown))
        return "\n".join(lines)

    title_map = {
        "ok": "多节点 Ping 结果",
        "partial": "多节点 Ping 结果（部分可达）",
        "timeout": "多节点 Ping 全部超时",
    }
    title = title_map.get(result.status, "多节点 Ping 结果")
    provider_label = {
        "globalping": "Globalping API",
        "check-host": "Check-Host API",
    }.get(result.provider, result.provider or "公共 API")

    ok_nodes = [n for n in result.nodes if n.ok and n.avg_ms is not None]
    total_nodes = len(result.nodes)
    lines = [_header(title, result.target, use_markdown)]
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
            min_node = min(avgs)
            max_node = max(avgs)
            mean_node = sum(avgs) / len(avgs)
            lines.append(
                _field(
                    "全局延迟",
                    f"最快 {_code(_fmt_ms(min_node), use_markdown)} / "
                    f"均值 {_code(_fmt_ms(mean_node), use_markdown)} / "
                    f"最慢 {_code(_fmt_ms(max_node), use_markdown)}",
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

    multi_ip = len(result.unique_ips) > 1
    for node in result.nodes:
        label = node.location
        if node.network:
            net_short = node.network[:24]
            label = f"{label} ({net_short})"
        if node.ok and node.avg_ms is not None:
            metric = f"平均 {_code(_fmt_ms(node.avg_ms), use_markdown)}"
            if node.loss_pct > 0:
                metric += f"（丢包 {node.loss_pct:.0f}%）"
            if multi_ip and node.resolved_ip:
                metric += f" [{_code(node.resolved_ip, use_markdown)}]"
        else:
            metric = node.error_message or "超时"
        lines.append(_field(label, metric, use_markdown))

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
    use_markdown: bool = False,
    mode: PingMode = "ping",
    mtr_cmd: str = "/mtr",
    dns_cmd: str = "/dns",
    tcping_cmd: str = "/tcping",
    multiping_cmd: str = "/mping",
    default_tcp_port: int = 80,
    default_max_hops: int = 20,
    default_nodes: int = 6,
) -> str:
    """Format usage instructions reflecting the currently configured trigger command and mode."""
    cmd = primary_cmd.strip() or "/ping"

    if mode == "mtr":
        target_cmd = mtr_cmd.strip() or f"{cmd} mtr"
        if use_markdown:
            return "\n".join(
                [
                    "**MTR 路由追踪用法**",
                    f"- `{target_cmd} <域名或IP>`：默认追踪最多 `{default_max_hops}` 跳",
                    f"- `{target_cmd} -H <最大跳数> -c <每跳次数> <目标>`：自定义最大跳数与每跳发包数",
                    f"- `{target_cmd} -4 / -6 <目标>`：强制 IPv4 或 IPv6 路由追踪",
                    f"- 示例：`{target_cmd} -H 15 -c 3 1.1.1.1`",
                ]
            )
        return "\n".join(
            [
                "MTR 路由追踪用法：",
                f"  {target_cmd} <域名或IP>  默认追踪最多 {default_max_hops} 跳",
                f"  {target_cmd} -H <最大跳数> -c <每跳次数> <目标>  自定义跳数与发包数",
                f"  {target_cmd} -4 / -6 <目标>  强制 IPv4 或 IPv6 追踪",
                f"示例：{target_cmd} -H 15 -c 3 1.1.1.1",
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
                    f"- `{target_cmd} -4 / -6 / -t <A|AAAA|CNAME|MX|TXT|NS> <域名>`：指定记录类型",
                    f"- 示例：`{target_cmd} -c 3 -d ali,dnspod,cf,google baidu.com`",
                ]
            )
        return "\n".join(
            [
                "仅 DNS 解析模式用法：",
                f"  {target_cmd} <域名>  并发使用默认多组 DNS 解析并对比一致性",
                f"  {target_cmd} -d ali,cf,google <域名>（或 @ali @cf / -d all）  指定多个 DNS",
                f"  {target_cmd} -c <次数> <域名>  每个 DNS 连续解析多次（1 ~ {max_count}）",
                f"  {target_cmd} -4 / -6 / -t <A|AAAA|CNAME|MX|TXT|NS> <域名>  指定记录类型",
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
                    "**多节点公共 API Ping 用法**",
                    f"- `{target_cmd} <域名或IP>`：调用公共接口从全球多节点并发 Ping（默认 `{default_nodes}` 个节点）",
                    f"- `{target_cmd} -l <地区列表> --nodes <数量> <目标>`：指定地区（如 `HK,JP,SG,US,DE`）与节点数",
                    f"- `{target_cmd} --provider <auto|globalping|check-host> <目标>`：选择公共接口源",
                    f"- 示例：`{target_cmd} -l HK,JP,US,DE --nodes 6 cloudflare.com`",
                ]
            )
        return "\n".join(
            [
                "多节点公共 API Ping 用法：",
                f"  {target_cmd} <域名或IP>  调用公共接口从全球多节点 Ping（默认 {default_nodes} 节点）",
                f"  {target_cmd} -l <地区列表> --nodes <数量> <目标>  指定地区（如 HK,JP,SG,US,DE）",
                f"  {target_cmd} --provider <auto|globalping|check-host> <目标>  指定公共接口",
                f"示例：{target_cmd} -l HK,JP,US,DE --nodes 6 cloudflare.com",
            ]
        )

    # Default comprehensive help for /ping
    shortcut_hints: list[str] = []
    if mtr_cmd:
        shortcut_hints.append(f"`{mtr_cmd}`" if use_markdown else mtr_cmd)
    if dns_cmd:
        shortcut_hints.append(f"`{dns_cmd}`" if use_markdown else dns_cmd)
    if tcping_cmd:
        shortcut_hints.append(f"`{tcping_cmd}`" if use_markdown else tcping_cmd)
    if multiping_cmd:
        shortcut_hints.append(f"`{multiping_cmd}`" if use_markdown else multiping_cmd)

    if use_markdown:
        lines = [
            "**网络诊断（Ping / MTR / DNS / TCPing / 多节点）插件用法**",
            f"- `{cmd} <域名或IP>`：本地 ICMP Ping（默认 `{default_count}` 次，支持 `-4`/`-6`、`-c 1~{max_count}`）",
            f"- `{cmd} tcp <目标>:<端口>`（或 `-p <端口>`）：TCPing 端口握手测速（默认端口 `{default_tcp_port}`）",
            f"- `{cmd} mtr <目标>`（支持 `-H <跳数>`、`-c <次数>`）：MTR 路由追踪",
            f"- `{cmd} dns <域名>`（支持 `-d ali,cf,google` / `-c <次数>` / `-t <记录类型>`）：仅 DNS 多节点/多次解析",
            f"- `{cmd} multi <目标>`（支持 `-l HK,JP,US` / `--nodes <数量>` / `--provider`）：公共 API 全球多节点 Ping",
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
        "网络诊断（Ping / MTR / DNS / TCPing / 多节点）插件用法：",
        f"  {cmd} <域名或IP>  本地 ICMP Ping（默认 {default_count} 次，支持 -4/-6、-c 1~{max_count}）",
        f"  {cmd} tcp <目标>:<端口>（或 -p <端口>）  TCPing 端口测速（默认端口 {default_tcp_port}）",
        f"  {cmd} mtr <目标>（支持 -H <跳数> -c <次数>）  MTR 路由追踪",
        f"  {cmd} dns <域名>（支持 -d ali,cf -c <次数> -t <类型>）  仅 DNS 多节点/多次解析",
        f"  {cmd} multi <目标>（支持 -l HK,JP,US --nodes <数量>）  公共 API 多节点 Ping",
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
