"""Built-in pure-Python ICMP/ICMPv6 ping probe and cross-platform system ping fallback."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import locale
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

from .security import strip_ip_zone

PingBackendMode = Literal["auto", "builtin", "system"]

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


# ----------------------------------------------------------------------
# Pure-Python ICMP / ICMPv6 implementation
# ----------------------------------------------------------------------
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
        # RAW sockets (and macOS DGRAM ICMP sockets) prepend the IPv4 header.
        # Linux DGRAM ICMP sockets strip the IPv4 header, starting directly at type=0.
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
        for t in (getattr(socket, "IP_TTL", None), getattr(socket, "IP_RECVTTL", None), 2, 12)
        if t is not None
    }
    v6_hop_types = {
        t
        for t in (getattr(socket, "IPV6_HOPLIMIT", None), getattr(socket, "IPV6_RECVHOPLIMIT", None))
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
    if is_ipv6 and "%" in ip_str:
        infos = socket.getaddrinfo(ip_str, 0, socket.AF_INET6, socket.SOCK_DGRAM)
        if infos:
            return infos[0][4]
    return (ip_str, 0)


def _sender_matches_target(
    sender_addr: Any,
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if not sender_addr or not isinstance(sender_addr, tuple):
        return False
    sender_host = strip_ip_zone(str(sender_addr[0] or ""))
    try:
        return ipaddress.ip_address(sender_host) == target_ip
    except ValueError:
        return False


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
    target_ip_obj = ipaddress.ip_address(strip_ip_zone(ip_str))
    target_sockaddr = _build_icmp_target_sockaddr(ip_str, is_ipv6=is_ipv6)

    ident = secrets.randbits(16)
    nonce = secrets.token_bytes(8)
    last_perm_error = ""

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
                            "loss_pct": 100.0
                            if not rtts_ms
                            else round(((seq - len(rtts_ms)) / seq) * 100.0, 1),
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
                        with selectors.DefaultSelector() as sel:
                            sel.register(sock, selectors.EVENT_READ)
                            events = sel.select(timeout=remaining)
                    except OSError:
                        break
                    if not events:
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

            status = "timeout" if received == 0 else ("partial_loss" if lost > 0 else "ok")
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


# ----------------------------------------------------------------------
# System ping subprocess utilities
# ----------------------------------------------------------------------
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
        return [
            "ping",
            "-6" if is_ipv6 else "-4",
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


def _extract_short_error(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return "未知错误"


def parse_ping_output(
    stdout: str,
    stderr: str,
    *,
    sent_fallback: int,
    returncode: int | None = None,
) -> dict[str, Any]:
    """Parse cross-platform ping output into packet loss, RTT stats, TTL, and status."""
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


async def run_builtin_icmp(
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


async def run_ping_subprocess(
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
            return {"status": "tool_missing", "error_message": f"未找到可执行文件 `{cmd[0]}`。"}
        except PermissionError:
            return {"status": "permission_denied", "error_message": "当前运行环境无权限执行系统 ping 命令。"}
        except OSError as exc:
            return {"status": "error", "error_message": f"启动 ping 进程失败：{exc}"}

        try:
            raw_out, raw_err = await asyncio.wait_for(proc.communicate(), timeout=overall_timeout)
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
