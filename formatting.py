"""Unified plain-text and Markdown formatting for ping results and help output."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .ping_service import PingResult


def _fmt_ms(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.1f} ms" if val < 100 else f"{val:.0f} ms"


def _code(val: str, use_markdown: bool) -> str:
    return f"`{val}`" if use_markdown else val


def _field(label: str, value: str, use_markdown: bool) -> str:
    return f"- **{label}**：{value}" if use_markdown else f"{label}：{value}"


def _header(title: str, target: str, use_markdown: bool) -> str:
    return f"**{title}**：`{target}`" if use_markdown else f"{title}：{target}"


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


def format_help_message(
    primary_cmd: str,
    *,
    default_count: int = 4,
    max_count: int = 10,
    allow_custom_dns: bool = True,
    default_dns_label: str = "",
    use_markdown: bool = False,
) -> str:
    """Format usage instructions reflecting the currently configured trigger command."""
    cmd = primary_cmd.strip() or "/ping"
    if use_markdown:
        lines = [
            "**本地 Ping 插件用法**",
            f"- `{cmd} <域名或IP>`：默认 Ping `{default_count}` 次",
            f"- `{cmd} -4 <目标>` / `{cmd} v4 <目标>`：仅解析并 Ping IPv4 地址",
            f"- `{cmd} -6 <目标>` / `{cmd} v6 <目标>`：仅解析并 Ping IPv6 地址",
            f"- `{cmd} -c <次数> <目标>`（或 `{cmd} <目标> <次数>`）：指定次数（范围 `1 ~ {max_count}`）",
        ]
        if allow_custom_dns:
            lines.append(
                f"- `{cmd} -d <DNS> <目标>`（也支持 `--dns` / `-dns` / `@<DNS>`）：单次指定 DNS"
                "（支持 IP、DoH URL 或预设 `ali`/`dnspod`/`cf`/`google`/`system`）"
            )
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
        "本地 Ping 插件用法：",
        f"  {cmd} <域名或IP>  默认 Ping {default_count} 次",
        f"  {cmd} -4 <目标> / {cmd} v4 <目标>  仅解析并 Ping IPv4 地址",
        f"  {cmd} -6 <目标> / {cmd} v6 <目标>  仅解析并 Ping IPv6 地址",
        f"  {cmd} -c <次数> <目标>（或 {cmd} <目标> <次数>）  指定次数（1 ~ {max_count}）",
    ]
    if allow_custom_dns:
        lines.append(
            f"  {cmd} -d <DNS> <目标>（或 --dns / -dns / @DNS）  单次指定 DNS"
            "（支持 IP、DoH 或 ali/dnspod/cf/google/system）"
        )
    if default_dns_label:
        lines.append(f"当前默认 DNS：{default_dns_label}")
    example = (
        f"{cmd} -4 -c 5 -d 223.5.5.5 example.com"
        if allow_custom_dns
        else f"{cmd} -4 -c 5 example.com"
    )
    lines.append(f"示例：{example}")
    return "\n".join(lines)
