"""MTR route tracing engine: pure-Python ICMP/ICMPv6 MTR + system mtr/tracert/traceroute fallback."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import errno
import ipaddress
import json
import os
import re
import secrets
import selectors
import shutil
import socket
import struct
import sys
import time
from typing import Any, Literal

from .geo_lookup import IpGeoInfo
from .icmp_probe import build_icmp_echo_packet, decode_process_output
from .security import classify_blocked_ip, strip_ip_zone

MtrBackendMode = Literal["auto", "builtin", "system"]

_ICMP_V4_ECHO_REQUEST = 8
_ICMP_V4_ECHO_REPLY = 0
_ICMP_V4_DEST_UNREACH = 3
_ICMP_V4_TIME_EXCEEDED = 11

_ICMP_V6_ECHO_REQUEST = 128
_ICMP_V6_ECHO_REPLY = 129
_ICMP_V6_DEST_UNREACH = 1
_ICMP_V6_TIME_EXCEEDED = 3

_PERM_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EPERM", None),
        getattr(errno, "EACCES", None),
        getattr(errno, "EPROTONOSUPPORT", None),
        getattr(errno, "ESOCKTNOSUPPORT", None),
        getattr(errno, "EAFNOSUPPORT", None),
        10013,  # WSAEACCES
        10043,  # WSAEPROTONOSUPPORT
        10044,  # WSAESOCKTNOSUPPORT
        10047,  # WSAEAFNOSUPPORT
    )
    if code is not None
)

_MTR_LINE_RE = re.compile(
    r"^\s*(\d+)\.\|--\s+(\S+)\s+([\d.]+)%?\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)"
)
_HOP_PREFIX_RE = re.compile(r"^\s*(\d+)\s+(.+)$")
_TRACERT_RTT_TOKEN_RE = re.compile(r"(?:(<\s*1|[\d.]+)\s*ms)|(\*)")
_IP_CANDIDATE_RE = re.compile(r"((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{2,39})")


@dataclass
class MtrHop:
    """Statistics for a single hop along an MTR route trace."""

    hop: int
    ip: str = ""
    sent: int = 0
    received: int = 0
    loss_pct: float = 100.0
    last_ms: float | None = None
    avg_ms: float | None = None
    best_ms: float | None = None
    worst_ms: float | None = None
    stdev_ms: float | None = None
    rtts_ms: list[float] = field(default_factory=list)
    masked: bool = False
    geo: IpGeoInfo | None = None
    asn: str = ""
    route_tag: str = ""


def _compute_hop_stats(hop_num: int, ip: str, sent: int, rtts_ms: list[float]) -> MtrHop:
    received = len(rtts_ms)
    safe_sent = max(sent, received)
    lost = max(0, safe_sent - received)
    loss_pct = round((lost / safe_sent) * 100.0, 1) if safe_sent > 0 else 100.0
    if rtts_ms:
        best_ms = round(min(rtts_ms), 2)
        worst_ms = round(max(rtts_ms), 2)
        avg_ms = round(sum(rtts_ms) / len(rtts_ms), 2)
        last_ms = round(rtts_ms[-1], 2)
        stdev_ms = (
            round((sum((x - avg_ms) ** 2 for x in rtts_ms) / len(rtts_ms)) ** 0.5, 2)
            if len(rtts_ms) > 1
            else 0.0
        )
    else:
        best_ms = worst_ms = avg_ms = last_ms = stdev_ms = None
    return MtrHop(
        hop=hop_num,
        ip=ip,
        sent=safe_sent,
        received=received,
        loss_pct=loss_pct,
        last_ms=last_ms,
        avg_ms=avg_ms,
        best_ms=best_ms,
        worst_ms=worst_ms,
        stdev_ms=stdev_ms,
        rtts_ms=list(rtts_ms),
    )


def mask_private_hops(
    hops: list[MtrHop],
    *,
    target_ip: str,
    hide_private_hops: bool,
) -> list[MtrHop]:
    """Optionally hide intermediate private/LAN hop IPs while preserving hop latency stats."""
    if not hide_private_hops:
        return hops
    target_norm = strip_ip_zone(target_ip).lower()
    result: list[MtrHop] = []
    for hop in hops:
        if (
            hop.ip
            and strip_ip_zone(hop.ip).lower() != target_norm
            and classify_blocked_ip(hop.ip, block_local_ip=True) is not None
        ):
            result.append(
                MtrHop(
                    hop=hop.hop,
                    ip="<内网跳点>",
                    sent=hop.sent,
                    received=hop.received,
                    loss_pct=hop.loss_pct,
                    last_ms=hop.last_ms,
                    avg_ms=hop.avg_ms,
                    best_ms=hop.best_ms,
                    worst_ms=hop.worst_ms,
                    stdev_ms=hop.stdev_ms,
                    rtts_ms=list(hop.rtts_ms),
                    masked=True,
                )
            )
        else:
            result.append(hop)
    return result


# ----------------------------------------------------------------------
# Pure-Python ICMP / ICMPv6 MTR packet parsing & probe engine
# ----------------------------------------------------------------------
def parse_mtr_icmp_packet(
    data: bytes,
    *,
    is_ipv6: bool,
    expect_ident: int,
) -> tuple[str | None, int | None]:
    """Parse an incoming ICMP/ICMPv6 packet for MTR; return (kind, orig_seq) or (None, None)."""
    ident_16 = expect_ident & 0xFFFF
    if not is_ipv6:
        if len(data) >= 28 and (data[0] >> 4) == 4 and data[9] == socket.IPPROTO_ICMP:
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or len(data) < ihl + 8:
                return None, None
            icmp_part = data[ihl:]
        else:
            icmp_part = data

        if len(icmp_part) < 8:
            return None, None
        icmp_type, icmp_code = icmp_part[0], icmp_part[1]
        if icmp_type == _ICMP_V4_ECHO_REPLY and icmp_code == 0:
            reply_id, reply_seq = struct.unpack("!HH", icmp_part[4:8])
            if reply_id == ident_16:
                return "echo_reply", reply_seq
            return None, None

        if icmp_type in {_ICMP_V4_TIME_EXCEEDED, _ICMP_V4_DEST_UNREACH}:
            inner = icmp_part[8:]
            if len(inner) < 28 or (inner[0] >> 4) != 4 or inner[9] != socket.IPPROTO_ICMP:
                return None, None
            orig_ihl = (inner[0] & 0x0F) * 4
            if orig_ihl < 20 or len(inner) < orig_ihl + 8:
                return None, None
            orig_icmp = inner[orig_ihl : orig_ihl + 8]
            if orig_icmp[0] != _ICMP_V4_ECHO_REQUEST:
                return None, None
            orig_id, orig_seq = struct.unpack("!HH", orig_icmp[4:8])
            if orig_id == ident_16:
                kind = "time_exceeded" if icmp_type == _ICMP_V4_TIME_EXCEEDED else "dest_unreach"
                return kind, orig_seq
        return None, None

    # IPv6
    if len(data) < 8:
        return None, None
    icmp_type, icmp_code = data[0], data[1]
    if icmp_type == _ICMP_V6_ECHO_REPLY and icmp_code == 0:
        reply_id, reply_seq = struct.unpack("!HH", data[4:8])
        if reply_id == ident_16:
            return "echo_reply", reply_seq
        return None, None

    if icmp_type in {_ICMP_V6_TIME_EXCEEDED, _ICMP_V6_DEST_UNREACH}:
        inner = data[8:]
        if len(inner) < 48 or (inner[0] >> 4) != 6 or inner[6] != socket.IPPROTO_ICMPV6:
            return None, None
        orig_icmp = inner[40:48]
        if orig_icmp[0] != _ICMP_V6_ECHO_REQUEST:
            return None, None
        orig_id, orig_seq = struct.unpack("!HH", orig_icmp[4:8])
        if orig_id == ident_16:
            kind = "time_exceeded" if icmp_type == _ICMP_V6_TIME_EXCEEDED else "dest_unreach"
            return kind, orig_seq
    return None, None


def _set_socket_ttl(sock: socket.socket, ttl: int, *, is_ipv6: bool) -> None:
    if is_ipv6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, int(ttl))
    else:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(ttl))


def _canonical_sender_ip(sender_addr: Any) -> str:
    if not sender_addr or not isinstance(sender_addr, tuple):
        return ""
    host = strip_ip_zone(str(sender_addr[0] or ""))
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def _run_builtin_mtr_sync(
    ip_str: str,
    *,
    is_ipv6: bool,
    max_hops: int,
    count: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    """Pure-Python pipelined ICMP/ICMPv6 MTR engine using a RAW ICMP socket."""
    family = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    proto = socket.IPPROTO_ICMPV6 if is_ipv6 else socket.IPPROTO_ICMP
    target_ip_obj = ipaddress.ip_address(strip_ip_zone(ip_str))
    target_sockaddr: tuple[Any, ...] = (ip_str, 0)
    ident = secrets.randbits(16)
    nonce = secrets.token_bytes(6)
    per_hop_timeout = min(float(max(1, timeout_seconds)), 2.0)

    try:
        sock = socket.socket(family, socket.SOCK_RAW, proto)
    except PermissionError as exc:
        return {
            "status": "permission_denied",
            "backend": "builtin",
            "error_message": f"内置 MTR 需要 RAW ICMP 套接字权限（CAP_NET_RAW / 管理员权限）：{exc}",
        }
    except OSError as exc:
        if exc.errno in _PERM_ERRNOS:
            return {
                "status": "permission_denied",
                "backend": "builtin",
                "error_message": f"当前环境无内置 MTR 原始套接字权限：{exc}",
            }
        return {
            "status": "error",
            "backend": "builtin",
            "error_message": f"创建内置 MTR 套接字失败：{exc}",
        }

    try:
        sock.setblocking(False)
        hop_ips: dict[int, str] = {}
        hop_sent: dict[int, int] = {}
        hop_rtts: dict[int, list[float]] = {}
        reached_hop: int | None = None
        stop_hop: int | None = None

        def _drain_ready_replies(pending: dict[int, tuple[int, float]]) -> None:
            nonlocal reached_hop, stop_hop
            while pending:
                try:
                    raw_data, sender_addr = sock.recvfrom(4096)
                except BlockingIOError:
                    break
                except OSError:
                    break
                recv_ts = time.perf_counter()
                kind, seq = parse_mtr_icmp_packet(raw_data, is_ipv6=is_ipv6, expect_ident=ident)
                if kind is None or seq is None or seq not in pending:
                    continue

                ttl, send_ts = pending.pop(seq)
                rtt_ms = max(0.01, round((recv_ts - send_ts) * 1000.0, 2))
                sender_ip = _canonical_sender_ip(sender_addr)
                if sender_ip and ttl not in hop_ips:
                    hop_ips[ttl] = sender_ip
                hop_rtts.setdefault(ttl, []).append(rtt_ms)

                sender_is_target = False
                if sender_ip:
                    try:
                        sender_is_target = ipaddress.ip_address(sender_ip) == target_ip_obj
                    except ValueError:
                        pass
                # Only an echo_reply or a reply from the target IP proves the target was reached.
                # Intermediate router dest_unreach stops discovery without claiming target reached.
                if kind == "echo_reply" or sender_is_target:
                    if reached_hop is None or ttl < reached_hop:
                        reached_hop = ttl
                    if stop_hop is None or ttl < stop_hop:
                        stop_hop = ttl
                elif kind == "dest_unreach":
                    if stop_hop is None or ttl < stop_hop:
                        stop_hop = ttl

        def _send_and_collect(probes: list[tuple[int, int]]) -> None:
            pending: dict[int, tuple[int, float]] = {}
            for ttl, round_idx in probes:
                seq = ((ttl & 0xFF) << 8) | (round_idx & 0xFF)
                payload = b"AMTR" + nonce + struct.pack("!HH", ttl, round_idx)
                pkt = build_icmp_echo_packet(
                    is_ipv6=is_ipv6,
                    ident=ident,
                    seq=seq,
                    payload=payload,
                )
                try:
                    _set_socket_ttl(sock, ttl, is_ipv6=is_ipv6)
                    send_ts = time.perf_counter()
                    sock.sendto(pkt, target_sockaddr)
                except OSError:
                    continue
                hop_sent[ttl] = hop_sent.get(ttl, 0) + 1
                pending[seq] = (ttl, send_ts)
                _drain_ready_replies(pending)
                time.sleep(0.008)

            if not pending:
                return

            deadline = time.perf_counter() + per_hop_timeout
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(sock, selectors.EVENT_READ)
                    while pending:
                        remaining = deadline - time.perf_counter()
                        if remaining <= 0:
                            break
                        events = sel.select(timeout=remaining)
                        if not events:
                            break
                        _drain_ready_replies(pending)
            except OSError:
                pass

        # Phase 1: Discovery in small batches of 5 TTLs
        batch_size = 5
        last_responsive_ttl = 0
        consecutive_silent = 0
        discovered_limit = max_hops
        early_stopped = False

        for start_ttl in range(1, max_hops + 1, batch_size):
            batch = [(ttl, 1) for ttl in range(start_ttl, min(start_ttl + batch_size, max_hops + 1))]
            _send_and_collect(batch)
            for ttl, _ in batch:
                if ttl in hop_ips:
                    last_responsive_ttl = ttl
                    consecutive_silent = 0
                else:
                    consecutive_silent += 1
            if stop_hop is not None:
                discovered_limit = stop_hop
                break
            if consecutive_silent >= 5 and start_ttl >= 6:
                discovered_limit = min(max_hops, max(last_responsive_ttl + 2, 5))
                early_stopped = True
                break

        # Phase 2: Pipeline all remaining rounds across discovered hops in one collect pass
        remaining_probes = [
            (ttl, round_idx)
            for round_idx in range(2, count + 1)
            for ttl in range(1, discovered_limit + 1)
        ]
        if remaining_probes:
            _send_and_collect(remaining_probes)

        hops: list[MtrHop] = []
        for ttl in range(1, discovered_limit + 1):
            hops.append(
                _compute_hop_stats(
                    ttl,
                    hop_ips.get(ttl, ""),
                    hop_sent.get(ttl, count),
                    hop_rtts.get(ttl, []),
                )
            )

        # Trim excessive trailing silent hops if destination was not reached
        if reached_hop is None:
            while len(hops) > 1 and not hops[-1].ip and not hops[-2].ip and len(hops) > last_responsive_ttl + 2:
                hops.pop()

        any_reply = any(h.received > 0 for h in hops)
        status = "ok" if reached_hop is not None else ("partial" if any_reply else "timeout")
        return {
            "status": status,
            "backend": "builtin",
            "reached_target": reached_hop is not None,
            "early_stopped": early_stopped,
            "probes_per_hop": count,
            "hops": hops,
            "error_message": "" if any_reply else "路由追踪全部跳点超时，未收到任何中间节点或目标响应。",
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ----------------------------------------------------------------------
# System mtr / tracert / traceroute output parsers & subprocess runners
# ----------------------------------------------------------------------
def parse_mtr_json_output(raw_json: str, *, target_ip: str = "") -> dict[str, Any] | None:
    """Parse `mtr --json` output into structured hop list."""
    try:
        data = json.loads(raw_json)
    except Exception:
        return None
    report = data.get("report") if isinstance(data, dict) else None
    hubs = report.get("hubs") if isinstance(report, dict) else None
    if not isinstance(hubs, list):
        return None

    target_norm = strip_ip_zone(target_ip).lower() if target_ip else ""
    hops: list[MtrHop] = []
    reached = False
    for idx, hub in enumerate(hubs, start=1):
        if not isinstance(hub, dict):
            continue
        hop_num = int(hub.get("count") or idx)
        host_raw = str(hub.get("host") or "").strip()
        ip = "" if host_raw in {"", "???", "*"} else host_raw
        sent = int(hub.get("Snt") or 0)
        loss_pct = float(hub.get("Loss%") if hub.get("Loss%") is not None else 100.0)
        received = max(0, round(sent * (100.0 - loss_pct) / 100.0)) if sent > 0 else 0
        if ip and received > 0:
            hops.append(
                MtrHop(
                    hop=hop_num,
                    ip=ip,
                    sent=sent,
                    received=received,
                    loss_pct=round(loss_pct, 1),
                    last_ms=float(hub.get("Last") or 0.0),
                    avg_ms=float(hub.get("Avg") or 0.0),
                    best_ms=float(hub.get("Best") or 0.0),
                    worst_ms=float(hub.get("Wrst") or 0.0),
                    stdev_ms=float(hub.get("StDev") or 0.0),
                )
            )
            if target_norm and strip_ip_zone(ip).lower() == target_norm:
                reached = True
        else:
            hops.append(MtrHop(hop=hop_num, ip="", sent=sent, received=0, loss_pct=100.0))

    any_reply = any(h.received > 0 for h in hops)
    status = "ok" if reached else ("partial" if any_reply else "timeout")
    return {
        "status": status,
        "backend": "mtr",
        "reached_target": reached,
        "hops": hops,
        "error_message": "" if any_reply else "MTR 未收到任何跳点响应。",
    }


def parse_mtr_report_output(text: str, *, target_ip: str = "") -> dict[str, Any]:
    """Parse `mtr -r -w -n` text report output."""
    target_norm = strip_ip_zone(target_ip).lower() if target_ip else ""
    hops: list[MtrHop] = []
    reached = False

    for line in text.splitlines():
        match = _MTR_LINE_RE.match(line)
        if not match:
            continue
        hop_num = int(match.group(1))
        host_raw = match.group(2).strip()
        loss_pct = float(match.group(3))
        sent = int(match.group(4))
        last_ms = float(match.group(5))
        avg_ms = float(match.group(6))
        best_ms = float(match.group(7))
        worst_ms = float(match.group(8))
        stdev_ms = float(match.group(9))

        ip = "" if host_raw in {"???", "*", "(waiting"} else host_raw
        received = max(0, round(sent * (100.0 - loss_pct) / 100.0)) if (ip and sent > 0) else 0
        if ip and received > 0:
            hops.append(
                MtrHop(
                    hop=hop_num,
                    ip=ip,
                    sent=sent,
                    received=received,
                    loss_pct=round(loss_pct, 1),
                    last_ms=last_ms,
                    avg_ms=avg_ms,
                    best_ms=best_ms,
                    worst_ms=worst_ms,
                    stdev_ms=stdev_ms,
                )
            )
            if target_norm and strip_ip_zone(ip).lower() == target_norm:
                reached = True
        else:
            hops.append(MtrHop(hop=hop_num, ip="", sent=sent, received=0, loss_pct=100.0))

    any_reply = any(h.received > 0 for h in hops)
    status = "ok" if reached else ("partial" if any_reply else "timeout")
    return {
        "status": status,
        "backend": "mtr",
        "reached_target": reached,
        "hops": hops,
        "error_message": "" if any_reply else "MTR 未收到任何跳点响应。",
    }


def _extract_ip_from_line(rest: str) -> str:
    for match in _IP_CANDIDATE_RE.finditer(rest):
        cand = match.group(1).strip("[]()")
        if cand.count(":") == 1:
            continue
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return ""


def parse_tracert_output(
    text: str,
    *,
    target_ip: str = "",
    probes_per_hop: int = 3,
    backend_name: str = "tracert",
) -> dict[str, Any]:
    """Parse Windows `tracert -d` and Unix `traceroute -n` output into MtrHop list."""
    target_norm = strip_ip_zone(target_ip).lower() if target_ip else ""
    hops: list[MtrHop] = []
    reached = False

    for line in text.splitlines():
        m = _HOP_PREFIX_RE.match(line)
        if not m:
            continue
        hop_num = int(m.group(1))
        rest = m.group(2).strip()
        if not rest:
            continue
        # Ignore header/footer lines that happen to start with a number (e.g. "30 hops")
        if "ms" not in rest.lower() and "*" not in rest:
            continue

        ip = _extract_ip_from_line(rest)
        rtts_ms: list[float] = []
        star_count = 0
        for tok_match in _TRACERT_RTT_TOKEN_RE.finditer(rest):
            if tok_match.group(1) is not None:
                val_raw = tok_match.group(1).replace(" ", "")
                rtts_ms.append(0.5 if val_raw.startswith("<") else float(val_raw))
            elif tok_match.group(2) is not None:
                star_count += 1

        sent = max(len(rtts_ms) + star_count, probes_per_hop if (rtts_ms or star_count) else 0)
        if sent == 0:
            continue
        hops.append(_compute_hop_stats(hop_num, ip, sent, rtts_ms))
        if ip and target_norm and strip_ip_zone(ip).lower() == target_norm:
            reached = True

    any_reply = any(h.received > 0 for h in hops)
    status = "ok" if reached else ("partial" if any_reply else "timeout")
    return {
        "status": status,
        "backend": backend_name,
        "reached_target": reached,
        "probes_per_hop": probes_per_hop,
        "hops": hops,
        "error_message": "" if any_reply else "路由追踪未收到任何跳点响应。",
    }


async def _run_system_mtr_binary(
    ip_str: str,
    *,
    is_ipv6: bool,
    max_hops: int,
    count: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    if not shutil.which("mtr"):
        return {"status": "tool_missing", "backend": "mtr", "error_message": "系统未安装 `mtr` 命令。"}

    env = os.environ.copy()
    if sys.platform != "win32":
        env["LC_ALL"] = "C"
        env["LANG"] = "C"

    cmd = [
        "mtr",
        "-r",
        "-w",
        "-n",
        "-6" if is_ipv6 else "-4",
        "-c",
        str(max(1, count)),
        "-m",
        str(max(1, max_hops)),
        ip_str,
    ]
    overall_timeout = max(max_hops * 1.5 + count * timeout_seconds + 8, 25)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        raw_out, raw_err = await asyncio.wait_for(proc.communicate(), timeout=overall_timeout)
    except TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        return {
            "status": "timeout",
            "backend": "mtr",
            "error_message": f"系统 mtr 执行超过 {int(overall_timeout)} 秒超时。",
        }
    except FileNotFoundError:
        return {"status": "tool_missing", "backend": "mtr", "error_message": "系统未安装 `mtr` 命令。"}
    except PermissionError:
        return {"status": "permission_denied", "backend": "mtr", "error_message": "无权限执行系统 mtr 命令。"}
    except OSError as exc:
        return {"status": "error", "backend": "mtr", "error_message": f"启动 mtr 进程失败：{exc}"}

    stdout = decode_process_output(raw_out)
    stderr = decode_process_output(raw_err)
    combined_low = f"{stdout}\n{stderr}".lower()
    if any(k in combined_low for k in ("operation not permitted", "permission denied", "cap_net_raw")):
        return {
            "status": "permission_denied",
            "backend": "mtr",
            "error_message": "系统 mtr 缺少网络套接字权限（需要 CAP_NET_RAW）。",
        }
    parsed = parse_mtr_report_output(stdout, target_ip=ip_str)
    if not parsed.get("hops") and stderr.strip():
        return {"status": "error", "backend": "mtr", "error_message": stderr.strip()[:140]}
    return parsed


async def _run_system_traceroute(
    ip_str: str,
    *,
    is_ipv6: bool,
    max_hops: int,
    count: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    if sys.platform == "win32":
        binary = "tracert"
        if not shutil.which(binary):
            return {"status": "tool_missing", "backend": "tracert", "error_message": "系统未找到 tracert 命令。"}
        per_hop_ms = min(max(1, timeout_seconds), 2) * 1000
        cmd = [
            binary,
            "-d",
            "-6" if is_ipv6 else "-4",
            "-h",
            str(max(1, max_hops)),
            "-w",
            str(per_hop_ms),
            ip_str,
        ]
        probes_per_hop = 3
        backend_name = "tracert"
    else:
        binary = "traceroute6" if (is_ipv6 and shutil.which("traceroute6")) else "traceroute"
        if not shutil.which(binary):
            return {
                "status": "tool_missing",
                "backend": "traceroute",
                "error_message": "系统未找到 `mtr` 或 `traceroute` 命令。",
            }
        per_hop_s = min(max(1, timeout_seconds), 2)
        cmd = [binary, "-n"]
        if binary == "traceroute":
            cmd.append("-6" if is_ipv6 else "-4")
        cmd.extend(["-m", str(max(1, max_hops)), "-q", str(max(1, min(count, 5))), "-w", str(per_hop_s), ip_str])
        probes_per_hop = max(1, min(count, 5))
        backend_name = "traceroute"

    env = os.environ.copy()
    if sys.platform != "win32":
        env["LC_ALL"] = "C"
        env["LANG"] = "C"

    overall_timeout = max(max_hops * 2.5 + 8, 30)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        raw_out, raw_err = await asyncio.wait_for(proc.communicate(), timeout=overall_timeout)
    except TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        return {
            "status": "timeout",
            "backend": backend_name,
            "error_message": f"{backend_name} 执行超过 {int(overall_timeout)} 秒超时。",
        }
    except FileNotFoundError:
        return {
            "status": "tool_missing",
            "backend": backend_name,
            "error_message": f"系统未找到 `{backend_name}` 命令。",
        }
    except PermissionError:
        return {
            "status": "permission_denied",
            "backend": backend_name,
            "error_message": f"无权限执行 {backend_name} 命令。",
        }
    except OSError as exc:
        return {"status": "error", "backend": backend_name, "error_message": f"启动 {backend_name} 失败：{exc}"}

    stdout = decode_process_output(raw_out)
    stderr = decode_process_output(raw_err)
    combined_low = f"{stdout}\n{stderr}".lower()
    if any(k in combined_low for k in ("operation not permitted", "permission denied")):
        return {
            "status": "permission_denied",
            "backend": backend_name,
            "error_message": f"执行 {backend_name} 权限不足。",
        }
    parsed = parse_tracert_output(
        stdout,
        target_ip=ip_str,
        probes_per_hop=probes_per_hop,
        backend_name=backend_name,
    )
    if not parsed.get("hops") and stderr.strip():
        return {"status": "error", "backend": backend_name, "error_message": stderr.strip()[:140]}
    return parsed


async def run_builtin_mtr(
    ip_str: str,
    *,
    is_ipv6: bool,
    max_hops: int = 20,
    count: int = 4,
    timeout_seconds: int = 2,
) -> dict[str, Any]:
    """Run the pure-Python MTR engine in a worker thread with an overall timeout cap."""
    overall_timeout = max(max_hops * 2 + count * 4 + 6, 25)
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(
                _run_builtin_mtr_sync,
                ip_str,
                is_ipv6=is_ipv6,
                max_hops=max_hops,
                count=count,
                timeout_seconds=timeout_seconds,
            ),
            timeout=overall_timeout,
        )
    except TimeoutError:
        return {
            "status": "timeout",
            "backend": "builtin",
            "reached_target": False,
            "hops": [],
            "error_message": f"内置 MTR 执行超过 {overall_timeout} 秒仍未完成。",
        }


async def run_mtr_probe(
    ip_str: str,
    *,
    is_ipv6: bool,
    max_hops: int = 20,
    count: int = 4,
    timeout_seconds: int = 2,
    mtr_backend: MtrBackendMode = "auto",
) -> dict[str, Any]:
    """Dispatch MTR trace across builtin pure-Python engine and system mtr/tracert/traceroute."""
    mode = (mtr_backend or "auto").strip().lower()
    if mode == "builtin":
        return await run_builtin_mtr(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
        )
    if mode == "system":
        mtr_res = await _run_system_mtr_binary(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
        )
        if mtr_res.get("status") != "tool_missing":
            return mtr_res
        return await _run_system_traceroute(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
        )

    # Auto mode:
    # 1. If native `mtr` is installed and works, use it
    if shutil.which("mtr"):
        mtr_res = await _run_system_mtr_binary(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
        )
        if mtr_res.get("status") not in {"tool_missing", "permission_denied"}:
            return mtr_res

    # 2. On Windows, native `tracert` works without Admin privileges; try it before raw sockets
    if sys.platform == "win32":
        tr_res = await _run_system_traceroute(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
        )
        if tr_res.get("status") not in {"tool_missing", "permission_denied"}:
            return tr_res
        return await run_builtin_mtr(
            ip_str,
            is_ipv6=is_ipv6,
            max_hops=max_hops,
            count=count,
            timeout_seconds=timeout_seconds,
        )

    # 3. On Linux/macOS/Docker, prefer built-in pure-Python MTR (zero extra packages needed)
    builtin_res = await run_builtin_mtr(
        ip_str,
        is_ipv6=is_ipv6,
        max_hops=max_hops,
        count=count,
        timeout_seconds=timeout_seconds,
    )
    if builtin_res.get("status") != "permission_denied":
        return builtin_res

    # 4. Fallback to system traceroute if raw socket permission denied
    tr_res = await _run_system_traceroute(
        ip_str,
        is_ipv6=is_ipv6,
        max_hops=max_hops,
        count=count,
        timeout_seconds=timeout_seconds,
    )
    if tr_res.get("status") != "tool_missing":
        return tr_res

    return {
        "status": "permission_denied",
        "backend": "builtin",
        "error_message": (
            "内置 MTR 需要 RAW ICMP 套接字权限（CAP_NET_RAW），且系统未安装 `mtr` / `traceroute`。"
            "如在 Docker 中运行，请授予 `--cap-add=NET_RAW`。"
        ),
    }
