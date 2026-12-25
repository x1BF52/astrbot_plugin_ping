"""Pure-Python asynchronous TCPing probe measuring TCP three-way handshake RTT."""

from __future__ import annotations

import asyncio
import time
from typing import Any

_TCP_PING_INTERVAL_SECONDS = 0.25


async def run_tcp_probe(
    ip_str: str,
    *,
    port: int,
    count: int = 4,
    timeout_seconds: int = 3,
    interval_seconds: float = _TCP_PING_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Perform repeated TCP handshake probes against a resolved IP and port."""
    safe_count = max(1, int(count))
    safe_timeout = max(1, int(timeout_seconds))
    safe_port = int(port)
    if not (1 <= safe_port <= 65535):
        return {
            "status": "error",
            "port": safe_port,
            "sent": 0,
            "received": 0,
            "lost": 0,
            "loss_pct": 100.0,
            "error_message": f"无效的 TCP 端口：{safe_port}（范围 1 ~ 65535）。",
        }

    rtts_ms: list[float] = []
    refused_count = 0
    timeout_count = 0
    other_error = ""
    sent = 0

    for seq in range(1, safe_count + 1):
        sent += 1
        t0 = time.perf_counter()
        got_connected = False
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip_str, safe_port),
                timeout=float(safe_timeout),
            )
            rtt_ms = max(0.01, round((time.perf_counter() - t0) * 1000.0, 2))
            rtts_ms.append(rtt_ms)
            got_connected = True
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:
                pass
        except ConnectionRefusedError:
            refused_count += 1
        except TimeoutError:
            timeout_count += 1
        except OSError as exc:
            other_error = str(exc)

        if seq < safe_count and (got_connected or refused_count > 0):
            elapsed = time.perf_counter() - t0
            sleep_for = interval_seconds - elapsed
            if sleep_for > 0:
                await asyncio.sleep(min(sleep_for, interval_seconds))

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

    error_message = ""
    if received == 0:
        if refused_count > 0 and timeout_count == 0:
            status = "refused"
            error_message = f"目标端口 TCP {safe_port} 连接被拒绝 (Connection Refused)，端口未开放或服务未监听。"
        elif refused_count > 0 and timeout_count > 0:
            status = "refused"
            error_message = (
                f"目标端口 TCP {safe_port} 连接失败（{refused_count} 次被拒绝，{timeout_count} 次超时）。"
            )
        elif timeout_count > 0:
            status = "timeout"
            error_message = f"目标端口 TCP {safe_port} 连接全部超时（可能被防火墙丢弃或目标不可达）。"
        else:
            status = "error"
            error_message = f"TCP 连接失败：{other_error or '目标网络或主机不可达'}"
    elif lost > 0:
        status = "partial_loss"
        if refused_count > 0 and timeout_count > 0:
            error_message = f"部分失败（拒绝 {refused_count} 次，超时 {timeout_count} 次）"
        elif refused_count > 0:
            error_message = f"部分连接被拒绝（{refused_count} 次）"
        elif timeout_count > 0:
            error_message = f"部分连接超时（{timeout_count} 次）"
    else:
        status = "ok"

    return {
        "status": status,
        "port": safe_port,
        "sent": sent,
        "received": received,
        "lost": lost,
        "loss_pct": loss_pct,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "mdev_ms": mdev_ms,
        "rtts_ms": rtts_ms,
        "refused_count": refused_count,
        "timeout_count": timeout_count,
        "error_message": error_message,
    }
