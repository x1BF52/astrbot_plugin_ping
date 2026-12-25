"""Offline unit and mock AstrBot integration tests for astrbot_plugin_ping."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import AsyncMock, patch

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


def _ensure_aiohttp_stub() -> None:
    """Provide a minimal aiohttp stub when running offline tests in a bare Python environment."""
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        stub = types.ModuleType("aiohttp")

        class _ClientTimeout:
            def __init__(self, total=None):
                self.total = total

        class _ClientSession:
            def __init__(self, *args, **kwargs):
                self.closed = False

            async def close(self):
                self.closed = True

        stub.ClientTimeout = _ClientTimeout
        stub.ClientSession = _ClientSession
        sys.modules["aiohttp"] = stub


def _load_module(module_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


_ensure_aiohttp_stub()
_pkg = types.ModuleType("astrbot_plugin_ping")
_pkg.__path__ = [str(PLUGIN_ROOT)]
sys.modules["astrbot_plugin_ping"] = _pkg
ping_service = _load_module("astrbot_plugin_ping.ping_service", PLUGIN_ROOT / "ping_service.py")


class _FakeHttpResponse:
    def __init__(self, status: int, payload: dict):
        self.status = status
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def json(self, content_type=None):
        return self._payload


class _FakeHttpSession:
    def __init__(self, responses: list[_FakeHttpResponse]):
        self._responses = list(responses)
        self.requested_urls: list[str] = []

    def get(self, url: str, **kwargs):
        self.requested_urls.append(url)
        if not self._responses:
            raise RuntimeError("No more fake responses")
        return self._responses.pop(0)


class TestArgParsingAndTargetNormalization(unittest.TestCase):
    def test_normalize_target_variants(self):
        self.assertEqual(ping_service.normalize_target("example.com"), "example.com")
        self.assertEqual(
            ping_service.normalize_target("https://example.com:8443/a/b?q=1"),
            "example.com",
        )
        self.assertEqual(ping_service.normalize_target("example.com:443"), "example.com")
        self.assertEqual(
            ping_service.normalize_target("[2606:4700:4700::1111]:443"),
            "2606:4700:4700::1111",
        )
        self.assertEqual(
            ping_service.normalize_target("2606:4700:4700::1111"),
            "2606:4700:4700::1111",
        )
        self.assertEqual(ping_service.normalize_target("baidu.com."), "baidu.com")
        self.assertEqual(ping_service.normalize_target("-badflag"), "")
        self.assertEqual(ping_service.normalize_target("foo;rm -rf /"), "")

    def test_parse_ping_args_basic_and_flags(self):
        req, err = ping_service.parse_ping_args("example.com", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.host, "example.com")
        self.assertEqual(req.ip_version, "auto")
        self.assertEqual(req.count, 4)

        req, err = ping_service.parse_ping_args("-4 -c 6 example.com", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.ip_version, "v4")
        self.assertEqual(req.count, 6)

        req, err = ping_service.parse_ping_args("v6 example.com 3", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.ip_version, "v6")
        self.assertEqual(req.host, "example.com")
        self.assertEqual(req.count, 3)

        req, err = ping_service.parse_ping_args("-c5 1.1.1.1", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.count, 5)
        self.assertEqual(req.host, "1.1.1.1")

    def test_parse_ping_args_help_and_errors(self):
        req, err = ping_service.parse_ping_args("", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertTrue(req.help_requested)

        req, err = ping_service.parse_ping_args("--help", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertTrue(req.help_requested)

        req, err = ping_service.parse_ping_args("-4 -6 example.com", default_count=4, max_count=10)
        self.assertIsNone(req)
        self.assertIn("参数冲突", err or "")

        req, err = ping_service.parse_ping_args("-c 99 example.com", default_count=4, max_count=10)
        self.assertIsNone(req)
        self.assertIn("1 ~ 10", err or "")

        req, err = ping_service.parse_ping_args("--unknown example.com", default_count=4, max_count=10)
        self.assertIsNone(req)
        self.assertIn("不支持的参数", err or "")

        # Large decimal integer (like 2130706433 = 127.0.0.1) is treated as target, not count
        req, err = ping_service.parse_ping_args("2130706433", default_count=4, max_count=10)
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.host, "2130706433")

        # Short hostnames starting with 'c' + digits (e.g. 'c1') must be treated as target, not -c 1
        req_c1, err_c1 = ping_service.parse_ping_args("c1", default_count=4, max_count=10)
        self.assertIsNone(err_c1)
        assert req_c1 is not None
        self.assertEqual(req_c1.host, "c1")
        self.assertEqual(req_c1.count, 4)


class TestLocalIpSecurity(unittest.TestCase):
    def test_blocks_local_private_reserved_and_mapped_ips(self):
        blocked_samples = [
            "127.0.0.1",
            "127.0.1.1",
            "::1",
            "0.0.0.0",
            "::",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "224.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.10",
        ]
        for ip in blocked_samples:
            reason = ping_service.classify_blocked_ip(ip, block_local_ip=True)
            self.assertIsNotNone(reason, f"Expected {ip} to be blocked")

    def test_allows_public_ips(self):
        public_samples = [
            "1.1.1.1",
            "8.8.8.8",
            "110.242.68.66",
            "2606:4700:4700::1111",
            "2400:3200::1",
        ]
        for ip in public_samples:
            reason = ping_service.classify_blocked_ip(ip, block_local_ip=True)
            self.assertIsNone(reason, f"Expected {ip} to be allowed, got {reason}")

    def test_local_hostnames_and_whitelist_and_extra_cidrs(self):
        self.assertIsNotNone(
            ping_service.is_blocked_local_hostname("localhost", block_local_ip=True)
        )
        self.assertIsNotNone(
            ping_service.is_blocked_local_hostname("router.local", block_local_ip=True)
        )
        self.assertIsNone(
            ping_service.is_blocked_local_hostname(
                "nas.local", block_local_ip=True, allowed_targets=["nas.local"]
            )
        )
        self.assertIsNone(
            ping_service.classify_blocked_ip(
                "192.168.1.1",
                block_local_ip=True,
                allowed_targets=["192.168.1.0/24"],
            )
        )
        self.assertIsNotNone(
            ping_service.classify_blocked_ip(
                "1.1.1.1",
                block_local_ip=False,
                extra_blocked_cidrs=["1.1.1.0/24"],
            )
        )
        self.assertIsNone(
            ping_service.classify_blocked_ip("192.168.1.1", block_local_ip=False)
        )


class TestPingOutputParsing(unittest.TestCase):
    def test_parse_windows_zh_output(self):
        sample = """
正在 Ping 1.1.1.1 具有 32 字节的数据:
来自 1.1.1.1 的回复: 字节=32 时间=12ms TTL=56
来自 1.1.1.1 的回复: 字节=32 时间<1ms TTL=56
来自 1.1.1.1 的回复: 字节=32 时间=14ms TTL=56
请求超时。

1.1.1.1 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 3，丢失 = 1 (25% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 0ms，最长 = 14ms，平均 = 8ms
"""
        parsed = ping_service.parse_ping_output(sample, "", sent_fallback=4, returncode=0)
        self.assertEqual(parsed["status"], "partial_loss")
        self.assertEqual(parsed["sent"], 4)
        self.assertEqual(parsed["received"], 3)
        self.assertEqual(parsed["lost"], 1)
        self.assertAlmostEqual(parsed["loss_pct"], 25.0)
        self.assertAlmostEqual(parsed["min_ms"], 0.0)
        self.assertAlmostEqual(parsed["avg_ms"], 8.0)
        self.assertAlmostEqual(parsed["max_ms"], 14.0)
        self.assertEqual(parsed["ttl"], 56)
        self.assertEqual(len(parsed["rtts_ms"]), 3)

    def test_parse_linux_iputils_output(self):
        sample = """
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=10.2 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=11.4 ms

--- 1.1.1.1 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
rtt min/avg/max/mdev = 10.200/10.800/11.400/0.600 ms
"""
        parsed = ping_service.parse_ping_output(sample, "", sent_fallback=2, returncode=0)
        self.assertEqual(parsed["status"], "ok")
        self.assertEqual(parsed["sent"], 2)
        self.assertEqual(parsed["received"], 2)
        self.assertEqual(parsed["lost"], 0)
        self.assertAlmostEqual(parsed["loss_pct"], 0.0)
        self.assertAlmostEqual(parsed["avg_ms"], 10.8)
        self.assertEqual(parsed["ttl"], 57)

    def test_parse_busybox_and_timeout(self):
        busybox = """
PING 8.8.8.8 (8.8.8.8): 56 data bytes
64 bytes from 8.8.8.8: seq=0 ttl=115 time=22.500 ms
--- 8.8.8.8 ping statistics ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max = 22.500/22.500/22.500 ms
"""
        parsed = ping_service.parse_ping_output(busybox, "", sent_fallback=1, returncode=0)
        self.assertEqual(parsed["status"], "ok")
        self.assertAlmostEqual(parsed["avg_ms"], 22.5)

        timeout_out = """
PING 198.51.100.1 (198.51.100.1) 56(84) bytes of data.
--- 198.51.100.1 ping statistics ---
4 packets transmitted, 0 received, 100% packet loss, time 3060ms
"""
        parsed_to = ping_service.parse_ping_output(timeout_out, "", sent_fallback=4, returncode=1)
        self.assertEqual(parsed_to["status"], "timeout")
        self.assertEqual(parsed_to["received"], 0)
        self.assertAlmostEqual(parsed_to["loss_pct"], 100.0)

    def test_parse_permission_denied(self):
        parsed = ping_service.parse_ping_output(
            "", "ping: socket: Operation not permitted", sent_fallback=4, returncode=2
        )
        self.assertEqual(parsed["status"], "permission_denied")
        self.assertIn("CAP_NET_RAW", parsed["error_message"])


class TestPingServiceFlowAndFormatting(unittest.IsolatedAsyncioTestCase):
    async def test_literal_ip_family_mismatch(self):
        service = ping_service.PingService(AsyncMock())
        ips, err = await service.resolve_target("1.1.1.1", ip_version="v6")
        self.assertEqual(ips, [])
        self.assertIn("IPv4 地址", err or "")

        ips, err = await service.resolve_target("2606:4700:4700::1111", ip_version="v4")
        self.assertEqual(ips, [])
        self.assertIn("IPv6 地址", err or "")

    async def test_execute_ping_blocks_dns_resolving_to_private_ip(self):
        service = ping_service.PingService(AsyncMock())
        req = ping_service.PingRequest(
            raw_target="rebind.example.com",
            host="rebind.example.com",
            ip_version="auto",
            count=2,
        )
        with patch.object(service, "resolve_target", AsyncMock(return_value=(["127.0.0.1"], None))):
            res = await service.execute_ping(req, block_local_ip=True)
        self.assertFalse(res.ok)
        self.assertEqual(res.status, "blocked")
        self.assertIn("回环地址", res.block_reason)

    async def test_execute_ping_dns_failure(self):
        service = ping_service.PingService(AsyncMock())
        req = ping_service.PingRequest(
            raw_target="nonexistent.invalid",
            host="nonexistent.invalid",
            ip_version="v6",
            count=2,
        )
        with patch.object(
            service,
            "resolve_target",
            AsyncMock(return_value=([], "DNS 解析失败：未找到 nonexistent.invalid 的 IPv6 (AAAA) 记录。")),
        ):
            res = await service.execute_ping(req)
        self.assertFalse(res.ok)
        self.assertEqual(res.status, "dns_failed")
        plain = ping_service.format_ping_result(res, use_markdown=False)
        md = ping_service.format_ping_result(res, use_markdown=True)
        self.assertIn("Ping 失败", plain)
        self.assertIn("**Ping 失败**", md)

    async def test_geo_lookup_fallback_and_cache(self):
        fake_session = _FakeHttpSession(
            [
                _FakeHttpResponse(429, {"status": "fail"}),
                _FakeHttpResponse(
                    200,
                    {
                        "success": True,
                        "country": "United States",
                        "region": "California",
                        "city": "San Francisco",
                        "connection": {"isp": "Cloudflare, Inc.", "asn": 13335},
                    },
                ),
            ]
        )
        service = ping_service.PingService(AsyncMock(return_value=fake_session))
        geo1, failed1 = await service.lookup_ip_location("1.1.1.1", provider="auto")
        self.assertFalse(failed1)
        assert geo1 is not None
        self.assertEqual(geo1.provider, "ipwho")
        self.assertEqual(geo1.asn, "AS13335")
        self.assertEqual(len(fake_session.requested_urls), 2)

        # Second call hits cache without extra HTTP calls
        geo2, failed2 = await service.lookup_ip_location("1.1.1.1", provider="auto")
        self.assertFalse(failed2)
        self.assertEqual(geo2, geo1)
        self.assertEqual(len(fake_session.requested_urls), 2)

    async def test_execute_ping_success_with_and_without_geo_and_markdown(self):
        service = ping_service.PingService(AsyncMock())
        req = ping_service.PingRequest(
            raw_target="example.com",
            host="example.com",
            ip_version="v4",
            count=4,
        )
        fake_ping_data = {
            "status": "ok",
            "sent": 4,
            "received": 4,
            "lost": 0,
            "loss_pct": 0.0,
            "min_ms": 10.1,
            "avg_ms": 12.3,
            "max_ms": 15.6,
            "ttl": 55,
            "rtts_ms": [10.1, 11.2, 12.3, 15.6],
            "error_message": "",
        }
        fake_geo = ping_service.IpGeoInfo(
            location="美国", isp="Cloudflare", asn="AS13335", provider="ip-api"
        )
        with (
            patch.object(service, "resolve_target", AsyncMock(return_value=(["1.1.1.1"], None))),
            patch.object(service, "_run_ping_probe", AsyncMock(return_value=fake_ping_data)),
            patch.object(service, "lookup_ip_location", AsyncMock(return_value=(fake_geo, False))),
        ):
            res = await service.execute_ping(req, show_ip_location=True)

        self.assertTrue(res.ok)
        # Default: show_ip_isp=True displays ISP and ASN for Ping
        plain = ping_service.format_ping_result(res, use_markdown=False, show_ip_location=True)
        self.assertIn("解析 IP：1.1.1.1 (IPv4)", plain)
        self.assertIn("IP 位置：美国 | Cloudflare (AS13335)", plain)
        self.assertNotIn("**", plain)

        # Explicit show_ip_isp=False hides ISP and ASN
        plain_no_isp = ping_service.format_ping_result(
            res, use_markdown=False, show_ip_location=True, show_ip_isp=False
        )
        self.assertIn("IP 位置：美国", plain_no_isp)
        self.assertNotIn("Cloudflare", plain_no_isp)
        self.assertNotIn("AS13335", plain_no_isp)

        plain_no_geo = ping_service.format_ping_result(res, use_markdown=False, show_ip_location=False)
        self.assertNotIn("IP 位置", plain_no_geo)

        md = ping_service.format_ping_result(res, use_markdown=True, show_ip_location=True)
        self.assertIn("**Ping 结果**：`example.com`", md)
        self.assertIn("- **IP 位置**：美国 · Cloudflare (`AS13335`)", md)

        md_no_isp = ping_service.format_ping_result(
            res, use_markdown=True, show_ip_location=True, show_ip_isp=False
        )
        self.assertIn("- **IP 位置**：美国", md_no_isp)
        self.assertNotIn("Cloudflare", md_no_isp)


class TestBuiltinIcmpAndBackendDispatch(unittest.IsolatedAsyncioTestCase):
    def test_build_and_parse_icmp_v4_reply_raw_and_dgram(self):
        import socket
        import struct

        payload = b"ASTP12345678payload-data"
        req_pkt = ping_service.build_icmp_echo_packet(
            is_ipv6=False,
            ident=0x1234,
            seq=2,
            payload=payload,
        )
        # RFC 1071 checksum over entire ICMPv4 packet must validate to 0
        self.assertEqual(ping_service._icmp_checksum(req_pkt), 0)

        # Build matching ICMPv4 Echo Reply (type=0, code=0)
        reply_hdr = struct.pack("!BBHHH", 0, 0, 0, 0x1234, 2)
        reply_csum = ping_service._icmp_checksum(reply_hdr + payload)
        icmp_reply = struct.pack("!BBHHH", 0, 0, reply_csum, 0x1234, 2) + payload

        # 1) Linux DGRAM ICMP socket strips IPv4 header
        matched, ttl = ping_service.parse_icmp_echo_reply(
            icmp_reply,
            is_ipv6=False,
            expect_ident=None,
            expect_seq=2,
            expect_payload=payload,
        )
        self.assertTrue(matched)
        self.assertIsNone(ttl)

        # 2) RAW socket (and macOS DGRAM) prepends 20-byte IPv4 header with TTL at byte 8
        fake_ipv4_hdr = bytearray(20)
        fake_ipv4_hdr[0] = 0x45  # version=4, IHL=5 (20 bytes)
        fake_ipv4_hdr[8] = 54  # TTL=54
        fake_ipv4_hdr[9] = socket.IPPROTO_ICMP
        raw_reply = bytes(fake_ipv4_hdr) + icmp_reply

        matched, ttl = ping_service.parse_icmp_echo_reply(
            raw_reply,
            is_ipv6=False,
            expect_ident=0x1234,
            expect_seq=2,
            expect_payload=payload,
        )
        self.assertTrue(matched)
        self.assertEqual(ttl, 54)

        # 3) Mismatched ident or payload must be rejected
        matched_bad_id, _ = ping_service.parse_icmp_echo_reply(
            raw_reply,
            is_ipv6=False,
            expect_ident=0x9999,
            expect_seq=2,
            expect_payload=payload,
        )
        self.assertFalse(matched_bad_id)

        matched_bad_payload, _ = ping_service.parse_icmp_echo_reply(
            raw_reply,
            is_ipv6=False,
            expect_ident=0x1234,
            expect_seq=2,
            expect_payload=b"other",
        )
        self.assertFalse(matched_bad_payload)

    def test_build_and_parse_icmp_v6_reply_and_ancillary_ttl(self):
        import socket
        import struct

        payload = b"ASTP_V6_NONCE"
        req_pkt = ping_service.build_icmp_echo_packet(
            is_ipv6=True,
            ident=0xABCD,
            seq=3,
            payload=payload,
        )
        self.assertEqual(req_pkt[0], 128)  # ICMPv6 Echo Request

        v6_reply = struct.pack("!BBHHH", 129, 0, 0, 0xABCD, 3) + payload
        matched, ttl = ping_service.parse_icmp_echo_reply(
            v6_reply,
            is_ipv6=True,
            expect_ident=0xABCD,
            expect_seq=3,
            expect_payload=payload,
        )
        self.assertTrue(matched)
        self.assertIsNone(ttl)

        anc_v4 = [(socket.IPPROTO_IP, 2, struct.pack("=i", 61))]
        self.assertEqual(ping_service._extract_ttl_from_ancdata(anc_v4, is_ipv6=False), 61)

    async def test_probe_auto_prefers_builtin_on_linux_and_falls_back_on_perm_error(self):
        service = ping_service.PingService(AsyncMock())
        ok_data = {"status": "ok", "sent": 2, "received": 2, "lost": 0, "loss_pct": 0.0}
        perm_data = {"status": "permission_denied", "error_message": "Operation not permitted"}
        missing_data = {"status": "tool_missing", "error_message": "ping not found"}

        # On Linux, auto mode uses builtin directly without requiring system ping binary
        with (
            patch.object(ping_service.sys, "platform", "linux"),
            patch.object(service, "_run_builtin_icmp", AsyncMock(return_value=ok_data)) as m_bi,
            patch.object(service, "_run_ping_subprocess", AsyncMock(return_value=missing_data)) as m_sys,
        ):
            res = await service._run_ping_probe("1.1.1.1", is_ipv6=False, count=2, timeout_seconds=3)
            self.assertEqual(res["status"], "ok")
            m_bi.assert_awaited_once()
            m_sys.assert_not_awaited()

        # On Linux, if builtin lacks socket permission, auto falls back to system ping
        with (
            patch.object(ping_service.sys, "platform", "linux"),
            patch.object(service, "_run_builtin_icmp", AsyncMock(return_value=perm_data)),
            patch.object(service, "_run_ping_subprocess", AsyncMock(return_value=ok_data)) as m_sys,
        ):
            res = await service._run_ping_probe("1.1.1.1", is_ipv6=False, count=2, timeout_seconds=3)
            self.assertEqual(res["status"], "ok")
            m_sys.assert_awaited_once()

        # On Linux, if both builtin has no permission and system ping is missing, return clear guidance
        with (
            patch.object(ping_service.sys, "platform", "linux"),
            patch.object(service, "_run_builtin_icmp", AsyncMock(return_value=perm_data)),
            patch.object(service, "_run_ping_subprocess", AsyncMock(return_value=missing_data)),
        ):
            res = await service._run_ping_probe("1.1.1.1", is_ipv6=False, count=2, timeout_seconds=3)
            self.assertEqual(res["status"], "permission_denied")
            self.assertIn("CAP_NET_RAW", res["error_message"])
            self.assertIn("ping_group_range", res["error_message"])

        # Explicit builtin / system overrides
        with (
            patch.object(service, "_run_builtin_icmp", AsyncMock(return_value=ok_data)) as m_bi,
            patch.object(service, "_run_ping_subprocess", AsyncMock(return_value=missing_data)) as m_sys,
        ):
            res = await service._run_ping_probe(
                "1.1.1.1", is_ipv6=False, count=2, timeout_seconds=3, ping_backend="builtin"
            )
            self.assertEqual(res["status"], "ok")
            m_bi.assert_awaited_once()
            m_sys.assert_not_awaited()

    async def test_fatal_ping_error_cancels_slow_geo_lookup(self):
        import asyncio
        import time

        service = ping_service.PingService(AsyncMock())
        req = ping_service.PingRequest(raw_target="example.com", host="example.com", count=2)
        cancelled = False

        async def slow_geo(*args, **kwargs):
            nonlocal cancelled
            try:
                await asyncio.sleep(5.0)
                return ping_service.IpGeoInfo(location="never"), False
            except asyncio.CancelledError:
                cancelled = True
                raise

        async def fast_perm_fail(*args, **kwargs):
            await asyncio.sleep(0)
            return {"status": "permission_denied", "error_message": "no perm"}

        start = time.monotonic()
        with (
            patch.object(service, "resolve_target", AsyncMock(return_value=(["1.1.1.1"], None))),
            patch.object(service, "_run_ping_probe", side_effect=fast_perm_fail),
            patch.object(service, "lookup_ip_location", side_effect=slow_geo),
        ):
            res = await service.execute_ping(req, show_ip_location=True)

        self.assertEqual(res.status, "permission_denied")
        self.assertTrue(cancelled)
        self.assertLess(time.monotonic() - start, 1.0)


class TestCustomDnsParsingWireAndSecurity(unittest.IsolatedAsyncioTestCase):
    def test_parse_ping_args_dns_flags_and_at_syntax(self):
        for raw, expected_dns in (
            ("-d 223.5.5.5 example.com", "223.5.5.5"),
            ("-dns ali -4 -c 3 example.com", "ali"),
            ("--dns=8.8.8.8 example.com", "8.8.8.8"),
            ("-d=https://dns.alidns.com/dns-query example.com", "https://dns.alidns.com/dns-query"),
            ("@1.1.1.1 example.com", "1.1.1.1"),
            ("example.com @cf", "cf"),
        ):
            req, err = ping_service.parse_ping_args(raw, default_count=4, max_count=10)
            self.assertIsNone(err, msg=f"Failed for {raw}: {err}")
            assert req is not None
            self.assertEqual(req.host, "example.com")
            self.assertEqual(req.dns_override, expected_dns)

        # Disabled by admin
        req, err = ping_service.parse_ping_args(
            "-d 8.8.8.8 example.com",
            allow_custom_dns=False,
        )
        self.assertIsNone(req)
        self.assertIn("禁用", err or "")

        # Duplicate DNS
        req, err = ping_service.parse_ping_args("-d 8.8.8.8 @1.1.1.1 example.com")
        self.assertIsNone(req)
        self.assertIn("重复", err or "")

        # Missing DNS value
        req, err = ping_service.parse_ping_args("-d -4 example.com")
        self.assertIsNone(req)
        self.assertIn("缺少", err or "")

    def test_parse_dns_spec_presets_ips_and_doh(self):
        spec, err = ping_service.parse_dns_spec("ali")
        self.assertIsNone(err)
        assert spec is not None
        self.assertEqual(spec.transport, "udp")
        self.assertEqual(spec.host, "223.5.5.5")
        self.assertEqual(spec.port, 53)
        self.assertTrue(spec.is_custom)

        spec, err = ping_service.parse_dns_spec("tcp://8.8.8.8:5353")
        self.assertIsNone(err)
        assert spec is not None
        self.assertEqual(spec.transport, "tcp")
        self.assertEqual(spec.host, "8.8.8.8")
        self.assertEqual(spec.port, 5353)

        spec, err = ping_service.parse_dns_spec("[2400:3200::1]:53")
        self.assertIsNone(err)
        assert spec is not None
        self.assertEqual(spec.host, "2400:3200::1")
        self.assertEqual(spec.port, 53)

        spec, err = ping_service.parse_dns_spec("https://dns.alidns.com/dns-query")
        self.assertIsNone(err)
        assert spec is not None
        self.assertEqual(spec.transport, "doh")
        self.assertEqual(spec.host, "dns.alidns.com")

        # Reject plain HTTP DoH
        spec, err = ping_service.parse_dns_spec("http://127.0.0.1/dns-query")
        self.assertIsNone(spec)
        self.assertIn("不支持", err or "")

        # resolve_dns_preset helper
        self.assertEqual(ping_service.resolve_dns_preset("alidns", ""), "223.5.5.5")
        self.assertEqual(ping_service.resolve_dns_preset("custom", "192.168.1.2:5353"), "192.168.1.2:5353")

    def test_dns_wire_query_and_response_parser(self):
        import ipaddress
        import struct

        txid, query = ping_service.build_dns_query("example.com", 1, txid=0x4321)
        self.assertEqual(txid, 0x4321)
        self.assertEqual(query[:2], b"\x43\x21")

        # Construct a valid DNS response with pointer-compressed answer pointing to offset 12
        q_section = query[12:]
        resp_header = struct.pack("!HHHHHH", 0x4321, 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.IPv4Address("93.184.216.34").packed
        ips, rcode, truncated = ping_service.parse_dns_response(
            resp_header + q_section + answer,
            expected_txid=0x4321,
            expected_qtype=1,
        )
        self.assertEqual(ips, ["93.184.216.34"])
        self.assertEqual(rcode, 0)
        self.assertFalse(truncated)

        # NXDOMAIN response
        nx_header = struct.pack("!HHHHHH", 0x4321, 0x8183, 1, 0, 0, 0)
        ips, rcode, _ = ping_service.parse_dns_response(
            nx_header + q_section,
            expected_txid=0x4321,
            expected_qtype=1,
        )
        self.assertEqual(ips, [])
        self.assertEqual(rcode, 3)

    async def test_user_dns_ssrf_blocked_but_backend_lan_dns_allowed(self):
        service = ping_service.PingService(AsyncMock())

        # User trying to override DNS with a local/private IP must be blocked
        req_user = ping_service.PingRequest(
            raw_target="example.com",
            host="example.com",
            dns_override="192.168.1.1",
            count=2,
        )
        res_blocked = await service.execute_ping(req_user, block_local_ip=True, show_ip_location=False)
        self.assertEqual(res_blocked.status, "blocked")
        self.assertIn("DNS", res_blocked.error_message)

        # Admin-configured LAN DNS in backend is trusted and allowed, and shows DNS label
        req_admin = ping_service.PingRequest(raw_target="example.com", host="example.com", count=2)
        fake_ok = {
            "status": "ok",
            "sent": 2,
            "received": 2,
            "lost": 0,
            "loss_pct": 0.0,
            "min_ms": 10.0,
            "avg_ms": 11.0,
            "max_ms": 12.0,
            "ttl": 55,
            "rtts_ms": [10.0, 12.0],
            "error_message": "",
        }
        with (
            patch.object(service, "resolve_target", AsyncMock(return_value=(["93.184.216.34"], None))),
            patch.object(service, "_run_ping_probe", AsyncMock(return_value=fake_ok)),
        ):
            res_ok = await service.execute_ping(
                req_admin,
                block_local_ip=True,
                show_ip_location=False,
                default_dns_server="192.168.1.2:5353",
            )
        self.assertTrue(res_ok.ok)
        self.assertEqual(res_ok.dns_server, "192.168.1.2:5353")
        plain = ping_service.format_ping_result(res_ok, use_markdown=False, show_ip_location=False)
        md = ping_service.format_ping_result(res_ok, use_markdown=True, show_ip_location=False)
        self.assertIn("使用 DNS：192.168.1.2:5353", plain)
        self.assertIn("- **使用 DNS**：`192.168.1.2:5353`", md)


class TestMockAstrBotPluginIntegration(unittest.IsolatedAsyncioTestCase):
    """Verify main.py loads cleanly with stubbed AstrBot modules and respects config toggles."""

    @classmethod
    def setUpClass(cls):
        cls._saved_modules = {
            k: v for k, v in sys.modules.items() if k == "astrbot" or k.startswith("astrbot.")
        }

        class FakeResult:
            def __init__(self, text: str):
                self.text = text
                self.use_markdown_flag = None

            def use_markdown(self, val: bool):
                self.use_markdown_flag = val
                return self

        class FakePlain:
            def __init__(self, text: str):
                self.text = text

        class FakeEvent:
            def __init__(self, msg: str, raw: str | None = None, is_wake: bool = True):
                self._msg = msg
                self._raw = raw if raw is not None else msg
                self.is_at_or_wake_command = is_wake
                self.unified_msg_origin = "test:group:1"
                self._extras: dict = {}

            def get_message_str(self) -> str:
                return self._msg

            def get_messages(self):
                return [FakePlain(self._raw)]

            def get_extra(self, key: str, default=None):
                return self._extras.get(key, default)

            def set_extra(self, key: str, value):
                self._extras[key] = value

            def plain_result(self, text: str):
                return FakeResult(text)

        class FakeContext:
            def get_config(self, umo=None):
                return {"wake_prefix": ["/"]}

        class FakeStar:
            def __init__(self, context):
                self.context = context

        class FakeFilterModule:
            class CustomFilter:
                pass

            @staticmethod
            def command(*args, **kwargs):
                return lambda fn: fn

            @staticmethod
            def custom_filter(cls_obj):
                return lambda fn: fn

        astrbot_mod = types.ModuleType("astrbot")
        api_mod = types.ModuleType("astrbot.api")
        api_mod.AstrBotConfig = dict
        api_mod.logger = types.SimpleNamespace(
            info=lambda *a, **k: None,
            warning=lambda *a, **k: None,
            error=lambda *a, **k: None,
            debug=lambda *a, **k: None,
        )
        event_mod = types.ModuleType("astrbot.api.event")
        event_mod.AstrMessageEvent = FakeEvent
        event_mod.filter = FakeFilterModule
        star_mod = types.ModuleType("astrbot.api.star")
        star_mod.Context = FakeContext
        star_mod.Star = FakeStar
        comp_mod = types.ModuleType("astrbot.api.message_components")
        comp_mod.Plain = FakePlain
        core_mod = types.ModuleType("astrbot.core")
        core_star_mod = types.ModuleType("astrbot.core.star")
        core_filter_mod = types.ModuleType("astrbot.core.star.filter")
        core_cmd_mod = types.ModuleType("astrbot.core.star.filter.command")
        core_cmd_mod.GreedyStr = str

        for name, mod in {
            "astrbot": astrbot_mod,
            "astrbot.api": api_mod,
            "astrbot.api.event": event_mod,
            "astrbot.api.star": star_mod,
            "astrbot.api.message_components": comp_mod,
            "astrbot.core": core_mod,
            "astrbot.core.star": core_star_mod,
            "astrbot.core.star.filter": core_filter_mod,
            "astrbot.core.star.filter.command": core_cmd_mod,
        }.items():
            sys.modules[name] = mod

        pkg = types.ModuleType("astrbot_plugin_ping")
        pkg.__path__ = [str(PLUGIN_ROOT)]
        sys.modules["astrbot_plugin_ping"] = pkg
        sys.modules["astrbot_plugin_ping.ping_service"] = ping_service

        cls.main_mod = _load_module("astrbot_plugin_ping.main", PLUGIN_ROOT / "main.py")
        cls.FakeEvent = FakeEvent
        cls.FakeContext = FakeContext

    @classmethod
    def tearDownClass(cls):
        for k in list(sys.modules):
            if k == "astrbot" or k.startswith("astrbot."):
                sys.modules.pop(k, None)
        sys.modules.update(cls._saved_modules)

    async def test_custom_trigger_and_markdown_toggle(self):
        plugin = self.main_mod.PingPlugin(
            self.FakeContext(),
            config={
                "trigger_commands": ["!p", "/测速"],
                "output_markdown": True,
                "block_local_ip": True,
                "show_ip_location": False,
            },
        )
        wake_filter = self.main_mod._DynamicWakeFilter()

        # Default /ping should NOT match when user replaced trigger_commands
        evt_old = self.FakeEvent("ping 1.1.1.1", raw="/ping 1.1.1.1")
        self.assertFalse(wake_filter.filter(evt_old, {"wake_prefix": ["/"]}))
        old_outputs = [r async for r in plugin.ping_command(evt_old, "1.1.1.1")]
        self.assertEqual(old_outputs, [])

        # Custom !p trigger SHOULD match and block local IP with Markdown output
        evt_custom = self.FakeEvent("!p 127.0.0.1", raw="!p 127.0.0.1", is_wake=False)
        self.assertTrue(wake_filter.filter(evt_custom, {"wake_prefix": ["/"]}))

        outputs = [r async for r in plugin.custom_wake_ping(evt_custom)]
        self.assertEqual(len(outputs), 1)
        self.assertTrue(outputs[0].use_markdown_flag)
        self.assertIn("**Ping 已拦截**", outputs[0].text)

        await plugin.terminate()

    async def test_default_ping_works_with_at_mention_without_slash(self):
        plugin = self.main_mod.PingPlugin(
            self.FakeContext(),
            config={
                "trigger_commands": ["/ping"],
                "output_markdown": False,
                "block_local_ip": True,
            },
        )
        evt_at = self.FakeEvent("ping localhost", raw="ping localhost", is_wake=True)
        outputs = [r async for r in plugin.ping_command(evt_at, "localhost")]
        self.assertEqual(len(outputs), 1)
        self.assertFalse(outputs[0].use_markdown_flag)
        self.assertIn("Ping 已拦截", outputs[0].text)
        await plugin.terminate()

    async def test_shortcut_commands_and_subcommands_in_plugin(self):
        plugin = self.main_mod.PingPlugin(
            self.FakeContext(),
            config={
                "trigger_commands": ["/ping"],
                "mtr_commands": ["/mtr"],
                "dns_commands": ["/dns"],
                "tcping_commands": ["/tcping", "!tcp"],
                "multiping_commands": [],  # Explicitly disabled standalone /mping
                "mmtr_commands": ["/mmtr"],
                "http_commands": ["/http"],
                "output_markdown": False,
                "block_local_ip": True,
                "show_ip_location": False,
                "advanced": {"command_cooldown_seconds": 0},
            },
        )
        wake_filter = self.main_mod._DynamicWakeFilter()

        # Disabled /mping standalone should not trigger
        evt_mp = self.FakeEvent("mping example.com", raw="/mping example.com")
        mp_outputs = [r async for r in plugin.multiping_command(evt_mp, "example.com")]
        self.assertEqual(mp_outputs, [])

        # /ping multi localhost SHOULD trigger and be blocked locally
        evt_sub_mp = self.FakeEvent("ping multi localhost", raw="/ping multi localhost")
        sub_outputs = [r async for r in plugin.ping_command(evt_sub_mp, "multi localhost")]
        self.assertEqual(len(sub_outputs), 1)
        self.assertIn("多节点 Ping 已拦截", sub_outputs[0].text)

        # Custom !tcp shortcut via _DynamicWakeFilter
        evt_tcp = self.FakeEvent("!tcp 127.0.0.1:443", raw="!tcp 127.0.0.1:443", is_wake=False)
        self.assertTrue(wake_filter.filter(evt_tcp, {"wake_prefix": ["/"]}))
        tcp_outputs = [r async for r in plugin.custom_wake_ping(evt_tcp)]
        self.assertEqual(len(tcp_outputs), 1)
        self.assertIn("TCPing 已拦截", tcp_outputs[0].text)

        # /mtr help output
        evt_mtr = self.FakeEvent("mtr", raw="/mtr")
        mtr_help = [r async for r in plugin.mtr_command(evt_mtr, "")]
        self.assertEqual(len(mtr_help), 1)
        self.assertIn("MTR 路由追踪用法", mtr_help[0].text)

        # /dns blocks localhost
        evt_dns = self.FakeEvent("dns localhost", raw="/dns localhost")
        dns_out = [r async for r in plugin.dns_command(evt_dns, "localhost")]
        self.assertEqual(len(dns_out), 1)
        self.assertIn("DNS 解析已拦截", dns_out[0].text)

        # /mmtr and /http shortcuts block localhost
        evt_mmtr = self.FakeEvent("mmtr localhost", raw="/mmtr localhost")
        mmtr_out = [r async for r in plugin.multimtr_command(evt_mmtr, "localhost")]
        self.assertEqual(len(mmtr_out), 1)
        self.assertIn("多节点 MTR 已拦截", mmtr_out[0].text)

        evt_http = self.FakeEvent("http http://127.0.0.1/test", raw="/http http://127.0.0.1/test")
        http_out = [r async for r in plugin.http_command(evt_http, "http://127.0.0.1/test")]
        self.assertEqual(len(http_out), 1)
        self.assertIn("多节点 HTTP 测速已拦截", http_out[0].text)

        await plugin.terminate()

    async def test_default_markdown_enabled_and_user_cooldown(self):
        plugin = self.main_mod.PingPlugin(
            self.FakeContext(),
            config={
                "trigger_commands": ["/ping"],
                "block_local_ip": True,
            },
        )
        # Default output_markdown should be True
        evt1 = self.FakeEvent("ping localhost", raw="/ping localhost")
        out1 = [r async for r in plugin.ping_command(evt1, "localhost")]
        self.assertEqual(len(out1), 1)
        self.assertTrue(out1[0].use_markdown_flag)
        self.assertIn("**Ping 已拦截**", out1[0].text)

        # Immediate second request from same sender should be rate-limited
        evt2 = self.FakeEvent("ping 127.0.0.1", raw="/ping 127.0.0.1")
        out2 = [r async for r in plugin.ping_command(evt2, "127.0.0.1")]
        self.assertEqual(len(out2), 1)
        self.assertIn("请求过于频繁", out2[0].text)

        # --help should bypass cooldown
        evt_help = self.FakeEvent("ping --help", raw="/ping --help")
        out_help = [r async for r in plugin.ping_command(evt_help, "--help")]
        self.assertEqual(len(out_help), 1)
        self.assertIn("网络诊断", out_help[0].text)

        # Legacy 1.4.0 saved cn_default_locations should auto-migrate to ['cn9']
        plugin_legacy = self.main_mod.PingPlugin(
            self.FakeContext(),
            config={
                "advanced": {
                    "cn_default_locations": ["CN+AS4134", "CN+AS4837", "CN+AS9808"],
                }
            },
        )
        self.assertEqual(plugin_legacy._read_runtime_options().cn_default_locations, ["cn9"])
        await plugin_legacy.terminate()

        await plugin.terminate()


class TestNewModesArgParsing(unittest.TestCase):
    def test_extract_host_and_port_variants(self):
        self.assertEqual(ping_service.extract_host_and_port("example.com:443"), ("example.com", 443, None))
        self.assertEqual(
            ping_service.extract_host_and_port("[2606:4700:4700::1111]:8443"),
            ("2606:4700:4700::1111", 8443, None),
        )
        self.assertEqual(ping_service.extract_host_and_port("https://example.com/a"), ("example.com", 443, None))
        self.assertEqual(ping_service.extract_host_and_port("http://example.com/a"), ("example.com", 80, None))
        _, _, err = ping_service.extract_host_and_port("example.com:99999")
        self.assertIsNotNone(err)

    def test_parse_mtr_dns_tcping_multiping_args(self):
        # MTR
        req, err = ping_service.parse_ping_args("mtr -H 15 -c 3 -4 1.1.1.1")
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.mode, "mtr")
        self.assertEqual(req.max_hops, 15)
        self.assertEqual(req.count, 3)
        self.assertEqual(req.ip_version, "v4")
        self.assertEqual(req.host, "1.1.1.1")

        # DNS-only with multiple DNS servers & attempts & record type
        req, err = ping_service.parse_ping_args("dns -c 3 -d ali,cf @8.8.8.8 -t mx example.com")
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.mode, "dns")
        self.assertEqual(req.count, 3)
        self.assertEqual(req.dns_servers, ["ali,cf", "8.8.8.8"])
        self.assertEqual(req.dns_record_type, "MX")
        self.assertEqual(req.host, "example.com")

        # TCPing positional port & count, plus inline port
        req, err = ping_service.parse_ping_args("tcp github.com 443 5")
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.mode, "tcping")
        self.assertEqual(req.host, "github.com")
        self.assertEqual(req.port, 443)
        self.assertEqual(req.count, 5)

        req, err = ping_service.parse_ping_args("-p 8443 example.com")
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.mode, "tcping")
        self.assertEqual(req.port, 8443)

        # Port conflict
        req, err = ping_service.parse_ping_args("tcp -p 80 example.com:443")
        self.assertIsNone(req)
        self.assertIn("参数冲突", err or "")

        # Multi-node API Ping
        req, err = ping_service.parse_ping_args("multi -l HK,JP,US --nodes 6 --provider check-host cloudflare.com")
        self.assertIsNone(err)
        assert req is not None
        self.assertEqual(req.mode, "multiping")
        self.assertEqual(req.locations, ["HK", "JP", "US"])
        self.assertEqual(req.node_count, 6)
        self.assertEqual(req.api_provider, "check-host")
        self.assertEqual(req.host, "cloudflare.com")

        # Case-sensitive short flags: -N (nodes) vs -n (count), -D (dns-only) vs -d (dns), -T (tcp) vs -t (type), -H (hops) vs -h (help)
        req_n, err = ping_service.parse_ping_args("-g -N 5 example.com")
        self.assertIsNone(err)
        assert req_n is not None
        self.assertEqual(req_n.mode, "multiping")
        self.assertEqual(req_n.node_count, 5)

        req_d, err = ping_service.parse_ping_args("-D -d ali,cf example.com")
        self.assertIsNone(err)
        assert req_d is not None
        self.assertEqual(req_d.mode, "dns")
        self.assertEqual(req_d.dns_servers, ["ali,cf"])

        req_t, err = ping_service.parse_ping_args("-T example.com:443")
        self.assertIsNone(err)
        assert req_t is not None
        self.assertEqual(req_t.mode, "tcping")
        self.assertEqual(req_t.port, 443)

        req_h, err = ping_service.parse_ping_args("-h")
        self.assertIsNone(err)
        assert req_h is not None
        self.assertTrue(req_h.help_requested)


class TestTcpPingProbeAndFlow(unittest.IsolatedAsyncioTestCase):
    async def test_run_tcp_probe_success_and_refused(self):
        class _DummyWriter:
            def close(self):
                pass

            async def wait_closed(self):
                return None

        with patch(
            "asyncio.open_connection",
            AsyncMock(return_value=(object(), _DummyWriter())),
        ):
            res = await ping_service.run_tcp_probe(
                "1.1.1.1",
                port=443,
                count=2,
                timeout_seconds=2,
                interval_seconds=0.0,
            )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["received"], 2)
        self.assertEqual(res["loss_pct"], 0.0)
        self.assertIsNotNone(res["avg_ms"])

        with patch("asyncio.open_connection", AsyncMock(side_effect=ConnectionRefusedError())):
            res_ref = await ping_service.run_tcp_probe(
                "1.1.1.1",
                port=81,
                count=2,
                timeout_seconds=1,
                interval_seconds=0.0,
            )
        self.assertEqual(res_ref["status"], "refused")
        self.assertEqual(res_ref["refused_count"], 2)
        self.assertIn("拒绝", res_ref["error_message"])

    async def test_execute_tcping_and_formatting(self):
        service = ping_service.PingService(AsyncMock())
        req = ping_service.PingRequest(
            raw_target="example.com:443",
            host="example.com",
            mode="tcping",
            port=443,
            count=3,
        )
        fake_tcp = {
            "status": "ok",
            "port": 443,
            "sent": 3,
            "received": 3,
            "lost": 0,
            "loss_pct": 0.0,
            "min_ms": 15.1,
            "avg_ms": 16.4,
            "max_ms": 18.0,
            "rtts_ms": [15.1, 16.1, 18.0],
            "refused_count": 0,
            "timeout_count": 0,
            "error_message": "",
        }
        with (
            patch.object(service, "resolve_target", AsyncMock(return_value=(["93.184.216.34"], None))),
            patch.object(service, "_run_tcp_probe", AsyncMock(return_value=fake_tcp)),
        ):
            res = await service.execute_tcping(req, show_ip_location=False)
        self.assertTrue(res.ok)
        plain = ping_service.format_tcping_result(res, use_markdown=False, show_ip_location=False, show_per_packet_rtt=True)
        md = ping_service.format_tcping_result(res, use_markdown=True, show_ip_location=False)
        self.assertIn("TCPing 结果：example.com:443", plain)
        self.assertIn("握手延迟", plain)
        self.assertIn("逐次延迟", plain)
        self.assertIn("**TCPing 结果**：`example.com:443`", md)


class TestDnsOnlyMultiServerMode(unittest.IsolatedAsyncioTestCase):
    def test_parse_dns_response_detailed_cname_a_mx_txt(self):
        import ipaddress
        import struct

        txid, query = ping_service.build_dns_query("www.example.com", 1, txid=0x1234)
        q_sec = query[12:]
        # Answer 1: CNAME -> target.example.com (encoded inline)
        cname_rdata = b"\x06target\x07example\x03com\x00"
        ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 600, len(cname_rdata)) + cname_rdata
        # Answer 2: A -> 93.184.216.34
        ans2 = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.IPv4Address("93.184.216.34").packed
        header = struct.pack("!HHHHHH", txid, 0x8180, 1, 2, 0, 0)
        recs, rcode, tc = ping_service.parse_dns_response_detailed(
            header + q_sec + ans1 + ans2,
            expected_txid=txid,
            accept_qtypes={1, 5},
        )
        self.assertEqual(rcode, 0)
        self.assertFalse(tc)
        self.assertEqual([(r.rtype, r.value, r.ttl) for r in recs], [
            ("CNAME", "target.example.com", 600),
            ("A", "93.184.216.34", 300),
        ])

        # TXT record
        txid2, q_txt = ping_service.build_dns_query("example.com", 16, txid=0x2222)
        txt_bytes = b"v=spf1 -all"
        txt_rdata = bytes([len(txt_bytes)]) + txt_bytes
        ans_txt = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 120, len(txt_rdata)) + txt_rdata
        hdr2 = struct.pack("!HHHHHH", txid2, 0x8180, 1, 1, 0, 0)
        recs2, _, _ = ping_service.parse_dns_response_detailed(
            hdr2 + q_txt[12:] + ans_txt,
            expected_txid=txid2,
            accept_qtypes={16},
        )
        self.assertEqual(recs2[0].rtype, "TXT")
        self.assertEqual(recs2[0].value, "v=spf1 -all")

    def test_parse_multi_dns_specs_expansion_and_limit(self):
        specs, err = ping_service.parse_multi_dns_specs(["ali,cf", "ali", "8.8.8.8"], max_servers=8)
        self.assertIsNone(err)
        self.assertEqual(len(specs), 3)

        specs_all, err = ping_service.parse_multi_dns_specs(["all"], max_servers=8)
        self.assertIsNone(err)
        self.assertEqual(len(specs_all), len(ping_service.ALL_MULTI_DNS_PRESETS))

        _, err_over = ping_service.parse_multi_dns_specs(["all"], max_servers=3)
        self.assertIsNotNone(err_over)
        self.assertIn("最多", err_over or "")

    async def test_execute_dns_lookup_multi_server_and_ssrf_guard(self):
        service = ping_service.PingService(AsyncMock())

        # SSRF guard: user passing private DNS in dns-only mode must be blocked
        req_ssrf = ping_service.PingRequest(
            raw_target="example.com",
            host="example.com",
            mode="dns",
            dns_servers=["ali", "192.168.1.1"],
            count=2,
        )
        res_blk = await service.execute_dns_lookup(req_ssrf, block_local_ip=True, show_ip_location=False)
        self.assertEqual(res_blk.status, "blocked")

        # Multi-server with GeoDNS difference
        fake_results = [
            ping_service.DnsServerQueryResult(
                server_label="阿里 DNS (223.5.5.5)",
                ok=True,
                attempts=2,
                successes=2,
                records=[ping_service.DnsRecord(rtype="A", value="1.1.1.1", ttl=300)],
                ips=["1.1.1.1"],
                min_ms=10.0,
                avg_ms=12.0,
                max_ms=14.0,
                rtts_ms=[10.0, 14.0],
            ),
            ping_service.DnsServerQueryResult(
                server_label="Cloudflare (1.1.1.1)",
                ok=True,
                attempts=2,
                successes=2,
                records=[ping_service.DnsRecord(rtype="A", value="1.0.0.1", ttl=280)],
                ips=["1.0.0.1"],
                min_ms=25.0,
                avg_ms=27.0,
                max_ms=29.0,
                rtts_ms=[25.0, 29.0],
                result_varied=True,
            ),
        ]
        req_ok = ping_service.PingRequest(
            raw_target="example.com",
            host="example.com",
            mode="dns",
            dns_servers=["ali,cf"],
            count=2,
        )
        with patch.object(service._dns, "query_multi_servers", AsyncMock(return_value=fake_results)):
            res = await service.execute_dns_lookup(req_ok, show_ip_location=False)
        self.assertTrue(res.ok)
        self.assertFalse(res.consistent)
        self.assertEqual(res.unique_ips, ["1.1.1.1", "1.0.0.1"])
        plain = ping_service.format_dns_result(res, use_markdown=False, show_ip_location=False)
        md = ping_service.format_dns_result(res, use_markdown=True, show_ip_location=False)
        self.assertIn("DNS 解析结果：example.com", plain)
        self.assertIn("存在差异", plain)
        self.assertIn("多次解析结果有变化", plain)
        self.assertIn("**DNS 解析结果**：`example.com`", md)


class TestMtrRouteTracing(unittest.IsolatedAsyncioTestCase):
    def test_parse_mtr_icmp_v4_and_v6_packets(self):
        import socket
        import struct

        ident = 0x5678
        seq = (3 << 8) | 1
        orig_echo_v4 = ping_service.build_icmp_echo_packet(is_ipv6=False, ident=ident, seq=seq, payload=b"AMTR1234")
        # Build synthetic IPv4 Time Exceeded containing original IPv4 header + original ICMP echo
        inner_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(orig_echo_v4), 0, 0, 1, socket.IPPROTO_ICMP, 0, b"\x0a\x00\x00\x01", b"\x01\x01\x01\x01")
        icmp_te = struct.pack("!BBHI", 11, 0, 0, 0) + inner_ip + orig_echo_v4
        outer_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp_te), 0, 0, 64, socket.IPPROTO_ICMP, 0, b"\x08\x08\x08\x08", b"\x0a\x00\x00\x01")
        kind, parsed_seq = ping_service.parse_mtr_icmp_packet(outer_ip + icmp_te, is_ipv6=False, expect_ident=ident)
        self.assertEqual(kind, "time_exceeded")
        self.assertEqual(parsed_seq, seq)

        # Build synthetic IPv6 Time Exceeded containing original 40-byte IPv6 header + ICMPv6 echo
        orig_echo_v6 = ping_service.build_icmp_echo_packet(is_ipv6=True, ident=ident, seq=seq, payload=b"AMTR1234")
        inner_v6 = struct.pack("!IHBB16s16s", 0x60000000, len(orig_echo_v6), socket.IPPROTO_ICMPV6, 1, b"\x00" * 16, b"\x00" * 16)
        icmpv6_te = struct.pack("!BBHI", 3, 0, 0, 0) + inner_v6 + orig_echo_v6
        kind6, parsed_seq6 = ping_service.parse_mtr_icmp_packet(icmpv6_te, is_ipv6=True, expect_ident=ident)
        self.assertEqual(kind6, "time_exceeded")
        self.assertEqual(parsed_seq6, seq)

    def test_parse_mtr_report_json_and_tracert_and_private_mask(self):
        mtr_text = """
Start: 2026-11-30T19:00:00+0800
HOST: box                        Loss%   Snt   Last   Avg  Best  Wrst StDev
  1.|-- 192.168.1.1               0.0%     3    0.5   0.6   0.4   0.8   0.1
  2.|-- ???                      100.0     3    0.0   0.0   0.0   0.0   0.0
  3.|-- 1.1.1.1                   0.0%     3   12.3  12.1  11.8  12.5   0.3
"""
        parsed = ping_service.parse_mtr_report_output(mtr_text, target_ip="1.1.1.1")
        self.assertEqual(parsed["status"], "ok")
        self.assertTrue(parsed["reached_target"])
        self.assertEqual(len(parsed["hops"]), 3)
        self.assertEqual(parsed["hops"][1].ip, "")

        masked = ping_service.mask_private_hops(parsed["hops"], target_ip="1.1.1.1", hide_private_hops=True)
        self.assertEqual(masked[0].ip, "<内网跳点>")
        self.assertTrue(masked[0].masked)
        self.assertEqual(masked[2].ip, "1.1.1.1")

        win_tracert = """
通过最多 20 个跃点跟踪到 1.1.1.1 的路由:

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     请求超时。
  3    12 ms    11 ms    13 ms  1.1.1.1
"""
        tr = ping_service.parse_tracert_output(win_tracert, target_ip="1.1.1.1", probes_per_hop=3)
        self.assertEqual(tr["status"], "ok")
        self.assertTrue(tr["reached_target"])
        self.assertEqual(len(tr["hops"]), 3)
        self.assertAlmostEqual(tr["hops"][2].avg_ms, 12.0)

    async def test_execute_mtr_and_formatting(self):
        from astrbot_plugin_ping.formatting import _display_width

        service = ping_service.PingService(AsyncMock())
        # Verify default MTR probe count is 4
        parsed_req, parse_err = ping_service.parse_ping_args("mtr 1.1.1.1")
        self.assertIsNone(parse_err)
        assert parsed_req is not None
        self.assertEqual(parsed_req.count, 4)

        req = ping_service.PingRequest(raw_target="1.1.1.1", host="1.1.1.1", mode="mtr", count=4, max_hops=15)
        fake_mtr = {
            "status": "ok",
            "backend": "builtin",
            "reached_target": True,
            "hops": [
                ping_service.MtrHop(hop=1, ip="192.168.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=0.8, best_ms=0.6, worst_ms=1.0),
                ping_service.MtrHop(hop=2, ip="202.97.33.1", sent=4, received=4, loss_pct=0.0, avg_ms=6.5, best_ms=6.0, worst_ms=7.2),
                ping_service.MtrHop(hop=3, ip="", sent=4, received=0, loss_pct=100.0),
                ping_service.MtrHop(hop=4, ip="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=12.4, best_ms=11.9, worst_ms=13.1),
            ],
            "error_message": "",
        }
        geo_table = {
            "1.1.1.1": ping_service.IpGeoInfo(location="美国 加利福尼亚 洛杉矶", isp="Cloudflare, Inc.", asn="AS13335", provider="ip-api"),
            "202.97.33.1": ping_service.IpGeoInfo(location="中国 广东 广州", isp="China Telecom Backbone", asn="AS4134", provider="ip-api"),
        }

        async def _fake_geo_lookup(ip_str, **kwargs):
            return geo_table.get(ip_str), False

        with (
            patch.object(service, "_run_mtr_probe", AsyncMock(return_value=fake_mtr)),
            patch.object(service, "lookup_ip_location", AsyncMock(side_effect=_fake_geo_lookup)),
        ):
            res = await service.execute_mtr(req, show_ip_location=True, block_local_ip=True, hide_private_mtr_hops=True)

        self.assertTrue(res.ok)
        self.assertEqual(res.hops[0].ip, "<内网跳点>")
        self.assertIsNotNone(res.hops[1].geo)
        self.assertIsNotNone(res.hops[3].geo)

        # Default: latency=False, loss=False, hop_isp=False, hop_asn=False, route_tag=False (ONLY geo location)
        plain = ping_service.format_mtr_result(res, use_markdown=False, show_ip_location=True)
        self.assertIn("MTR 路由追踪结果：1.1.1.1", plain)
        self.assertIn("<内网跳点>", plain)
        self.assertIn("中国 广东 广州", plain)
        self.assertIn("美国 加利福尼亚 洛杉矶", plain)
        self.assertNotIn("线路识别", plain)
        self.assertNotIn("China Telecom", plain)
        self.assertNotIn("Cloudflare", plain)
        self.assertNotIn("AS4134", plain)
        self.assertNotIn("AS13335", plain)
        self.assertNotIn("丢包", plain)
        self.assertNotIn("平均/最小/最大", plain)

        # Check East-Asian display-width alignment of every column (default 3 columns)
        table_lines = [line for line in plain.splitlines() if line.startswith("跳数") or line.lstrip()[:1].isdigit()]
        self.assertEqual(len(table_lines), 5)
        col2_tokens = ["节点 IP", "<内网跳点>", "202.97.33.1", "*", "1.1.1.1"]
        col3_tokens = ["所在地", "内网", "中国 广东 广州", "-", "美国 加利福尼亚 洛杉矶"]
        col2_offsets = [
            _display_width(line[: line.index(tok)])
            for line, tok in zip(table_lines, col2_tokens, strict=True)
        ]
        col3_offsets = [
            _display_width(line[: line.rindex(tok)])
            for line, tok in zip(table_lines, col3_tokens, strict=True)
        ]
        self.assertEqual(len(set(col2_offsets)), 1, f"Column 2 not aligned: {col2_offsets} {table_lines}")
        self.assertEqual(len(set(col3_offsets)), 1, f"Column 3 not aligned: {col3_offsets} {table_lines}")

        # Toggle route tag explicitly
        plain_route = ping_service.format_mtr_result(
            res, use_markdown=False, show_ip_location=True, show_route_tag=True
        )
        self.assertIn("线路识别：电信 163 骨干", plain_route)
        self.assertIn("电信 163", plain_route)

        # Toggle loss only
        plain_loss = ping_service.format_mtr_result(
            res, use_markdown=False, show_ip_location=True, show_loss=True, show_latency=False
        )
        self.assertIn("丢包", plain_loss)
        self.assertIn("100.0%", plain_loss)
        self.assertNotIn("平均/最小/最大", plain_loss)

        # Toggle ASN only (must show ASN column without ISP name)
        plain_asn = ping_service.format_mtr_result(
            res, use_markdown=False, show_ip_location=True, show_hop_asn=True
        )
        self.assertIn("ASN", plain_asn)
        self.assertIn("AS4134", plain_asn)
        self.assertIn("AS13335", plain_asn)
        self.assertNotIn("China Telecom Backbone", plain_asn)

        # Toggle latency + hop ISP (without ASN)
        plain_lat_isp = ping_service.format_mtr_result(
            res, use_markdown=False, show_ip_location=True, show_loss=False, show_latency=True, show_hop_isp=True
        )
        self.assertNotIn("丢包", plain_lat_isp)
        self.assertIn("平均/最小/最大(ms)", plain_lat_isp)
        self.assertIn("12.4/11.9/13.1", plain_lat_isp)
        self.assertIn("China Telecom Backbone", plain_lat_isp)
        self.assertIn("Cloudflare, Inc.", plain_lat_isp)
        self.assertNotIn("AS4134", plain_lat_isp)

        md = ping_service.format_mtr_result(res, use_markdown=True, show_ip_location=True)
        self.assertIn("```text", md)


class TestMultiNodePublicApiPing(unittest.IsolatedAsyncioTestCase):
    async def test_globalping_success_and_checkhost_fallback(self):
        class _FakeMultiSession:
            def __init__(self, post_resps, get_resps):
                self._posts = list(post_resps)
                self._gets = list(get_resps)

            def post(self, url, **kwargs):
                return self._posts.pop(0)

            def get(self, url, **kwargs):
                return self._gets.pop(0)

        # 1. Globalping happy path (including CN node with carrier + city localization)
        gp_post = _FakeHttpResponse(202, {"id": "meas_123"})
        gp_get = _FakeHttpResponse(
            200,
            {
                "id": "meas_123",
                "status": "finished",
                "results": [
                    {
                        "probe": {"country": "CN", "city": "Beijing", "network": "China Telecom", "asn": 4134},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "1.1.1.1",
                            "stats": {"min": 2.1, "avg": 3.0, "max": 3.9, "total": 4, "rcv": 4, "loss": 0},
                        },
                    },
                    {
                        "probe": {"country": "JP", "city": "Tokyo", "network": "Linode", "asn": 63949},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "1.1.1.1",
                            "stats": {"min": 4.1, "avg": 5.2, "max": 6.3, "total": 4, "rcv": 4, "loss": 0},
                        },
                    },
                    {
                        "probe": {"country": "US", "city": "Chicago", "network": "DigitalOcean", "asn": 14061},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "1.1.1.1",
                            "stats": {"min": 18.0, "avg": 20.5, "max": 22.0, "total": 4, "rcv": 4, "loss": 0},
                        },
                    },
                ],
            },
        )
        sess1 = _FakeMultiSession([gp_post], [gp_get])

        async def _get_sess1():
            return sess1

        svc1 = ping_service.PingService(_get_sess1)
        req1 = ping_service.PingRequest(
            raw_target="cloudflare.com",
            host="cloudflare.com",
            mode="multiping",
            locations=["CN", "JP", "US"],
            node_count=3,
            count=4,
        )
        with patch("asyncio.sleep", AsyncMock()):
            res1 = await svc1.execute_multiping(req1)
        self.assertTrue(res1.ok)
        self.assertEqual(res1.provider, "globalping")
        self.assertEqual(len(res1.nodes), 3)
        self.assertEqual(res1.nodes[0].country, "CN")  # sorted fastest first

        # Default: show_carrier=False, show_asn=False -> location ONLY (with Chinese city names)
        plain = ping_service.format_multiping_result(res1, use_markdown=False)
        md = ping_service.format_multiping_result(res1, use_markdown=True)
        self.assertIn("多节点 Ping 结果：cloudflare.com", plain)
        self.assertIn("中国·北京：平均 3.0 ms", plain)
        self.assertIn("日本·东京：平均 5.2 ms", plain)
        self.assertIn("美国·芝加哥：平均 20.5 ms", plain)
        self.assertNotIn("中国电信", plain)
        self.assertNotIn("AS4134", plain)
        self.assertIn("**多节点 Ping 结果**：`cloudflare.com`", md)

        # Independent switches: show_carrier / show_asn
        plain_carrier = ping_service.format_multiping_result(
            res1, use_markdown=False, show_carrier=True, show_asn=False
        )
        self.assertIn("中国·北京 (中国电信)", plain_carrier)
        self.assertNotIn("AS4134", plain_carrier)

        plain_asn = ping_service.format_multiping_result(
            res1, use_markdown=False, show_carrier=False, show_asn=True
        )
        self.assertIn("中国·北京 (AS4134)", plain_asn)
        self.assertNotIn("中国电信", plain_asn)

        plain_both = ping_service.format_multiping_result(
            res1, use_markdown=False, show_carrier=True, show_asn=True
        )
        self.assertIn("中国·北京 (中国电信 / AS4134)", plain_both)

        # city_name_zh=False keeps English city & carrier names
        plain_en = ping_service.format_multiping_result(
            res1, use_markdown=False, city_name_zh=False, show_carrier=True
        )
        self.assertIn("中国·Beijing (China Telecom)", plain_en)
        self.assertIn("日本·Tokyo (Linode)", plain_en)
        self.assertIn("美国·Chicago (DigitalOcean)", plain_en)

        # 2. Globalping 429 triggers automatic fallback to Check-Host.net
        gp_429 = _FakeHttpResponse(429, {"error": {"message": "Rate limit"}})
        ch_init = _FakeHttpResponse(
            200,
            {
                "ok": 1,
                "request_id": "req_abc",
                "permanent_link": "https://check-host.net/check-report/req_abc",
                "nodes": {
                    "de1.node.check-host.net": ["de", "Germany", "Frankfurt", "1.2.3.4", "AS24940"],
                },
            },
        )
        ch_res = _FakeHttpResponse(
            200,
            {
                "de1.node.check-host.net": [
                    [
                        ["OK", 0.012, "93.184.216.34"],
                        ["OK", 0.014, "93.184.216.34"],
                        ["TIMEOUT", 3.0],
                    ]
                ]
            },
        )
        sess2 = _FakeMultiSession([gp_429], [ch_init, ch_res])

        async def _get_sess2():
            return sess2

        svc2 = ping_service.PingService(_get_sess2)
        with patch("asyncio.sleep", AsyncMock()):
            res2 = await svc2.execute_multiping(req1, multiping_provider="auto")
        self.assertTrue(res2.ok)
        self.assertEqual(res2.provider, "check-host")
        self.assertEqual(res2.nodes[0].location, "德国·法兰克福")
        self.assertAlmostEqual(res2.nodes[0].avg_ms, 13.0)
        self.assertIn("check-host.net", res2.report_url)

    async def test_multiping_blocks_local_ip_and_schema_json_is_valid(self):
        import json

        svc = ping_service.PingService(AsyncMock())
        req_local = ping_service.PingRequest(raw_target="192.168.1.1", host="192.168.1.1", mode="multiping")
        res_blk = await svc.execute_multiping(req_local, block_local_ip=True)
        self.assertEqual(res_blk.status, "blocked")

        schema_data = json.loads((PLUGIN_ROOT / "_conf_schema.json").read_text(encoding="utf-8"))
        for key in (
            "trigger_commands",
            "block_local_ip",
            "multiping_provider",
            "output_markdown",
            "show_ip_isp",
            "multiping_show_carrier",
            "multiping_show_asn",
            "city_name_zh",
            "shortcuts",
            "advanced",
        ):
            self.assertIn(key, schema_data)

        shortcut_items = schema_data["shortcuts"]["items"]
        for skey in (
            "mtr_commands",
            "dns_commands",
            "tcping_commands",
            "multiping_commands",
            "mtcping_commands",
            "cnping_commands",
            "mmtr_commands",
            "cnmtr_commands",
            "http_commands",
        ):
            self.assertIn(skey, shortcut_items)

        self.assertTrue(schema_data["output_markdown"]["default"])
        self.assertTrue(schema_data["show_ip_isp"]["default"])
        self.assertTrue(schema_data["multiping_show_carrier"]["default"])
        self.assertFalse(schema_data["multiping_show_asn"]["default"])
        self.assertTrue(schema_data["city_name_zh"]["default"])
        self.assertEqual(schema_data["multiping_default_nodes"]["default"], 0)
        self.assertIn("CN+eyeball-network", schema_data["multiping_default_locations"]["default"])
        self.assertNotIn("GB", schema_data["multiping_default_locations"]["default"])

        adv_items = schema_data["advanced"]["items"]
        self.assertEqual(adv_items["mtr_default_count"]["default"], 4)
        self.assertTrue(adv_items["mtr_show_latency"]["default"])
        self.assertFalse(adv_items["mtr_show_loss"]["default"])
        self.assertFalse(adv_items["mtr_show_hop_isp"]["default"])
        self.assertFalse(adv_items["mtr_show_hop_asn"]["default"])
        self.assertTrue(adv_items["mtr_show_route_tag"]["default"])
        self.assertEqual(adv_items["multimtr_default_nodes"]["default"], 3)
        self.assertEqual(
            adv_items["cn_default_locations"]["default"],
            ["cn9"],
        )
        self.assertEqual(adv_items["command_cooldown_seconds"]["default"], 3)

    async def test_globalping_cn_422_fallback_and_geo_batch(self):
        class _FakeBatchSession:
            def __init__(self, post_resps, get_resps):
                self._posts = list(post_resps)
                self._gets = list(get_resps)
                self.posted_payloads = []

            def post(self, url, **kwargs):
                self.posted_payloads.append((url, kwargs.get("json")))
                return self._posts.pop(0)

            def get(self, url, **kwargs):
                return self._gets.pop(0)

        # 1) Globalping 422 on CN+HK+JP falls back to HK+JP before world
        gp_422 = _FakeHttpResponse(422, {"error": {"message": "No suitable probes found"}})
        gp_ok_post = _FakeHttpResponse(202, {"id": "meas_fallback"})
        gp_ok_get = _FakeHttpResponse(
            200,
            {
                "id": "meas_fallback",
                "status": "finished",
                "results": [
                    {
                        "probe": {"country": "HK", "city": "Hong Kong", "network": "PCCW", "asn": 3491},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "1.1.1.1",
                            "stats": {"min": 3.0, "avg": 3.5, "max": 4.0, "total": 4, "rcv": 4, "loss": 0},
                        },
                    }
                ],
            },
        )
        sess = _FakeBatchSession([gp_422, gp_ok_post], [gp_ok_get])

        async def _get_sess():
            return sess

        svc = ping_service.PingService(_get_sess)
        req = ping_service.PingRequest(
            raw_target="1.1.1.1",
            host="1.1.1.1",
            mode="multiping",
            locations=["CN", "HK", "JP"],
            node_count=3,
            count=4,
        )
        with patch("asyncio.sleep", AsyncMock()):
            res = await svc.execute_multiping(req, multiping_provider="globalping")
        self.assertTrue(res.ok)
        self.assertEqual(len(sess.posted_payloads), 2)
        # First POST should distribute per-location limits cleanly without top-level limit conflict
        first_payload = sess.posted_payloads[0][1]
        self.assertNotIn("limit", first_payload)
        self.assertEqual(
            first_payload["locations"],
            [
                {"magic": "CN", "limit": 1},
                {"magic": "HK", "limit": 1},
                {"magic": "JP", "limit": 1},
            ],
        )
        # Second POST should fall back to HK+JP (not world)
        self.assertEqual(
            sess.posted_payloads[1][1]["locations"],
            [{"magic": "HK", "limit": 2}, {"magic": "JP", "limit": 1}],
        )
        plain = ping_service.format_multiping_result(res, use_markdown=False, city_name_zh=True)
        self.assertIn("中国香港：平均 3.5 ms", plain)
        plain_carrier = ping_service.format_multiping_result(
            res, use_markdown=False, city_name_zh=True, show_carrier=True
        )
        self.assertIn("中国香港 (电讯盈科)", plain_carrier)

        # 2) GeoLookupService.lookup_batch uses ip-api batch endpoint, localizes cities & deduplicates municipalities
        batch_resp = _FakeHttpResponse(
            200,
            [
                {
                    "status": "success",
                    "query": "8.8.8.8",
                    "country": "United States",
                    "regionName": "California",
                    "city": "Mountain View",
                    "isp": "Google LLC",
                    "as": "AS15169 Google LLC",
                },
                {
                    "status": "success",
                    "query": "223.5.5.5",
                    "country": "China",
                    "regionName": "Zhejiang",
                    "city": "Hangzhou",
                    "isp": "Alibaba",
                    "as": "AS37963 Hangzhou Alibaba Advertising Co.,Ltd.",
                },
                {
                    "status": "success",
                    "query": "114.114.114.114",
                    "country": "中国",
                    "regionName": "北京市",
                    "city": "北京",
                    "isp": "Nanjing Xinfeng",
                    "as": "",
                },
            ],
        )
        geo_sess = _FakeBatchSession([batch_resp], [])

        async def _get_geo_sess():
            return geo_sess

        geo_svc = ping_service.GeoLookupService(_get_geo_sess)
        found = await geo_svc.lookup_batch(["8.8.8.8", "223.5.5.5", "114.114.114.114"], city_name_zh=True)
        self.assertEqual(found["8.8.8.8"].location, "美国 加利福尼亚 山景城")
        self.assertEqual(found["223.5.5.5"].location, "中国 浙江 杭州")
        self.assertEqual(found["114.114.114.114"].location, "中国 北京")
        self.assertEqual(found["8.8.8.8"].format_summary(show_isp=False), "美国 加利福尼亚 山景城")
        self.assertIn("Google LLC", found["8.8.8.8"].format_summary(show_isp=True))

    async def test_route_classifier_multiping_tcp_mmtr_and_http(self):
        # 1) Route classifier (IP prefix + ASN)
        self.assertEqual(ping_service.classify_hop_route("59.43.130.1", "AS4134"), "电信 CN2")
        self.assertEqual(ping_service.classify_hop_route("202.97.33.1", "AS4134"), "电信 163")
        self.assertEqual(ping_service.classify_hop_route("218.105.2.1", "AS4837"), "联通 9929")
        self.assertEqual(ping_service.classify_hop_route("223.120.2.1", "AS58807"), "移动 CMIN2")
        self.assertEqual(ping_service.classify_hop_route("223.120.2.1", "AS58453"), "移动 CMI")
        self.assertEqual(
            ping_service.summarize_route_path(["电信 163", "电信 CN2"]),
            "电信 CN2（含 163 节点）",
        )
        self.assertEqual(
            ping_service.summarize_route_path(["电信 CN2", "电信 CN2"]),
            "电信 CN2（未见 163）",
        )

        # 2) Multi-node TCPing (-p 443) + Check-Host check-tcp fallback
        req_mtcp, err_mtcp = ping_service.parse_ping_args("multi -p 443 -l HK,JP cloudflare.com")
        self.assertIsNone(err_mtcp)
        assert req_mtcp is not None
        self.assertEqual(req_mtcp.mode, "multiping")
        self.assertEqual(req_mtcp.port, 443)

        class _FakeSession:
            def __init__(self, post_resps, get_resps):
                self._posts = list(post_resps)
                self._gets = list(get_resps)
                self.posted = []
                self.got = []

            def post(self, url, **kwargs):
                self.posted.append((url, kwargs.get("json")))
                return self._posts.pop(0)

            def get(self, url, **kwargs):
                self.got.append(url)
                return self._gets.pop(0)

        gp_429 = _FakeHttpResponse(429, {"error": {"message": "limit"}})
        ch_tcp_init = _FakeHttpResponse(
            200,
            {
                "ok": 1,
                "request_id": "tcp_req1",
                "permanent_link": "https://check-host.net/check-report/tcp_req1",
                "nodes": {"hk1.node.check-host.net": ["hk", "Hong Kong", "Hong Kong", "1.2.3.4", "AS3491"]},
            },
        )
        ch_tcp_res = _FakeHttpResponse(
            200,
            {"hk1.node.check-host.net": [{"time": 0.025, "address": "1.1.1.1"}]},
        )
        sess_tcp = _FakeSession([gp_429], [ch_tcp_init, ch_tcp_res])

        async def _get_sess_tcp():
            return sess_tcp

        svc_tcp = ping_service.PingService(_get_sess_tcp)
        with patch("asyncio.sleep", AsyncMock()):
            res_tcp = await svc_tcp.execute_multiping(req_mtcp, multiping_provider="auto")
        self.assertTrue(res_tcp.ok)
        self.assertEqual(res_tcp.port, 443)
        self.assertIn("check-tcp", sess_tcp.got[0])
        self.assertEqual(sess_tcp.posted[0][1]["measurementOptions"]["protocol"], "TCP")
        self.assertEqual(sess_tcp.posted[0][1]["measurementOptions"]["port"], 443)
        md_tcp = ping_service.format_multiping_result(res_tcp, use_markdown=True)
        self.assertIn("**多节点 TCPing 结果**：`cloudflare.com:443`", md_tcp)

        # 3) Multi-node MTR (/mmtr)
        req_mmtr, err_mmtr = ping_service.parse_ping_args("mmtr -l CN --nodes 1 1.1.1.1")
        self.assertIsNone(err_mmtr)
        assert req_mmtr is not None
        self.assertEqual(req_mmtr.mode, "multimtr")

        gp_mmtr_post = _FakeHttpResponse(202, {"id": "mtr_1"})
        gp_mmtr_get = _FakeHttpResponse(
            200,
            {
                "id": "mtr_1",
                "status": "finished",
                "results": [
                    {
                        "probe": {"country": "CN", "city": "Shanghai", "network": "China Telecom", "asn": 4134},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "1.1.1.1",
                            "hops": [
                                {"resolvedAddress": "59.43.130.1", "asn": [4809], "stats": {"total": 3, "rcv": 3, "loss": 0, "min": 2.0, "avg": 2.5, "max": 3.0}},
                                {"resolvedAddress": "1.1.1.1", "asn": [13335], "stats": {"total": 3, "rcv": 3, "loss": 0, "min": 18.0, "avg": 19.0, "max": 20.0}},
                            ],
                        },
                    }
                ],
            },
        )
        sess_mmtr = _FakeSession([gp_mmtr_post], [gp_mmtr_get])

        async def _get_sess_mmtr():
            return sess_mmtr

        svc_mmtr = ping_service.PingService(_get_sess_mmtr)
        with (
            patch("asyncio.sleep", AsyncMock()),
            patch.object(svc_mmtr, "lookup_ip_locations", AsyncMock(return_value={
                "59.43.130.1": ping_service.IpGeoInfo(location="中国 上海", isp="China Telecom", asn="AS4809"),
                "1.1.1.1": ping_service.IpGeoInfo(location="美国 洛杉矶", isp="Cloudflare", asn="AS13335"),
            })),
        ):
            res_mmtr = await svc_mmtr.execute_multimtr(req_mmtr)
        self.assertTrue(res_mmtr.ok)
        self.assertEqual(res_mmtr.nodes[0].route_summary, "电信 CN2（未见 163）")
        md_mmtr_default = ping_service.format_multimtr_result(res_mmtr, use_markdown=True)
        self.assertIn("**多节点 MTR 路由追踪结果**：`1.1.1.1`", md_mmtr_default)
        self.assertNotIn("电信 CN2（未见 163）", md_mmtr_default)
        self.assertNotIn("中国电信", md_mmtr_default)
        self.assertIn("```text", md_mmtr_default)

        md_mmtr = ping_service.format_multimtr_result(
            res_mmtr, use_markdown=True, show_route_tag=True, show_carrier=True, show_hop_asn=True
        )
        self.assertIn("电信 CN2（未见 163）", md_mmtr)
        self.assertIn("中国·上海 (中国电信)", md_mmtr)
        self.assertIn("AS4809", md_mmtr)

        # 5) Dynamic 3x3 non-IDC CN matrix selector (excludes IDC, skips offline slots cleanly)
        sample_probes = [
            {"location": {"country": "CN", "city": "Beijing", "asn": 37963, "network": "Alibaba"}, "tags": ["datacenter-network"]},
            {"location": {"country": "CN", "city": "Dalian", "asn": 134762, "network": "CHINANET"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Beijing", "asn": 4808, "network": "China Unicom Beijing"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Beijing", "asn": 56041, "network": "China Mobile"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Nanjing", "asn": 4134, "network": "Chinanet"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Shanghai", "asn": 4837, "network": "China Unicom"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Wuxi", "asn": 56046, "network": "China Mobile"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Dongguan", "asn": 4134, "network": "Chinanet"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Guilin", "asn": 4837, "network": "China Unicom"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Guangzhou", "asn": 56040, "network": "China Mobile"}, "tags": ["eyeball-network"]},
        ]
        matrix_9 = ping_service.select_cn_matrix_locations(sample_probes, max_slots=9)
        self.assertEqual(len(matrix_9), 9)
        self.assertNotIn("Beijing+AS37963+eyeball-network", matrix_9)
        self.assertIn("Beijing+AS4808+eyeball-network", matrix_9)
        self.assertIn("Shanghai+AS4837+eyeball-network", matrix_9)
        self.assertIn("Guangzhou+AS56040+eyeball-network", matrix_9)

        # Domestic presets & /mtcping arbitrary port (22) & auto node count matching
        self.assertEqual(
            ping_service.parse_location_list("三网"),
            [
                "CN+eyeball-network+AS4134",
                "CN+eyeball-network+AS4837",
                "CN+eyeball-network+AS9808",
            ],
        )
        self.assertEqual(ping_service.parse_location_list("北上广"), ["cn9"])
        req_mtcp22, err_mtcp22 = ping_service.parse_ping_args("mtcp github.com:22")
        self.assertIsNone(err_mtcp22)
        assert req_mtcp22 is not None
        self.assertEqual(req_mtcp22.mode, "mtcping")
        self.assertEqual(req_mtcp22.port, 22)

        # Order-independent -p + -l / -N inference
        req_order, err_order = ping_service.parse_ping_args("-p 443 -l CN,HK cloudflare.com")
        self.assertIsNone(err_order)
        assert req_order is not None
        self.assertEqual(req_order.mode, "multiping")
        self.assertEqual(req_order.port, 443)
        self.assertEqual(req_order.locations, ["CN", "HK"])

        # Pasting https://example.com into /mping stays ICMP (port=None), while /mtcping infers 443
        req_mp_url, err_mp_url = ping_service.parse_ping_args("https://example.com/a", default_mode="multiping")
        self.assertIsNone(err_mp_url)
        assert req_mp_url is not None
        self.assertIsNone(req_mp_url.port)

        req_mtcp_url, err_mtcp_url = ping_service.parse_ping_args("https://example.com/a", default_mode="mtcping")
        self.assertIsNone(err_mtcp_url)
        assert req_mtcp_url is not None
        self.assertEqual(req_mtcp_url.port, 443)

        req_cn, err_cn = ping_service.parse_ping_args("cn baidu.com")
        self.assertIsNone(err_cn)
        assert req_cn is not None
        self.assertEqual(req_cn.mode, "cnping")

        # CN-only probes failure directly falls back to strict nationwide 3-ISP (limit=1 per ISP, never foreign)
        probes_500 = _FakeHttpResponse(500, {})
        cn_ok_post = _FakeHttpResponse(202, {"id": "cn_fb"})
        cn_ok_get = _FakeHttpResponse(
            200,
            {
                "id": "cn_fb",
                "status": "finished",
                "results": [
                    {
                        "probe": {"country": "CN", "city": "Dongguan", "network": "Chinanet Backbone", "asn": 4134},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "110.242.74.102",
                            "stats": {"min": 30.0, "avg": 32.0, "max": 34.0, "total": 3, "rcv": 3, "loss": 0},
                        },
                    }
                ],
            },
        )
        sess_cn = _FakeSession([cn_ok_post], [probes_500, cn_ok_get])

        async def _get_sess_cn():
            return sess_cn

        svc_cn = ping_service.PingService(_get_sess_cn)
        with patch("asyncio.sleep", AsyncMock()):
            res_cn = await svc_cn.execute_multiping(
                req_cn,
                default_nodes=0,
                default_locations=ping_service.DEFAULT_CN_LOCATIONS,
            )
        self.assertTrue(res_cn.ok)
        self.assertEqual(len(sess_cn.posted), 1)
        # Direct 3-ISP fallback preserves strict carrier separation with limit=1 per ISP (never 5-city 422 loop)
        self.assertEqual(
            [loc["magic"] for loc in sess_cn.posted[0][1]["locations"]],
            list(ping_service.DEFAULT_CN_THREE_ISP),
        )
        self.assertTrue(all(loc["limit"] == 1 for loc in sess_cn.posted[0][1]["locations"]))

        # 4) Multi-node HTTP (/http)
        req_http, err_http = ping_service.parse_ping_args("http -l JP https://example.com/health")
        self.assertIsNone(err_http)
        assert req_http is not None
        self.assertEqual(req_http.mode, "http")
        self.assertEqual(req_http.http_url, "https://example.com/health")

        gp_http_post = _FakeHttpResponse(202, {"id": "http_1"})
        gp_http_get = _FakeHttpResponse(
            200,
            {
                "id": "http_1",
                "status": "finished",
                "results": [
                    {
                        "probe": {"country": "JP", "city": "Tokyo", "network": "Linode", "asn": 63949},
                        "result": {
                            "status": "finished",
                            "resolvedAddress": "93.184.216.34",
                            "statusCode": 200,
                            "statusCodeName": "OK",
                            "timings": {"dns": 5.0, "tcp": 12.0, "tls": 25.0, "firstByte": 30.0, "total": 75.0},
                        },
                    }
                ],
            },
        )
        sess_http = _FakeSession([gp_http_post], [gp_http_get])

        async def _get_sess_http():
            return sess_http

        svc_http = ping_service.PingService(_get_sess_http)
        with patch("asyncio.sleep", AsyncMock()):
            res_http = await svc_http.execute_http_probe(req_http, multiping_provider="globalping")
        self.assertTrue(res_http.ok)
        self.assertEqual(res_http.nodes[0].status_code, 200)
        md_http = ping_service.format_multihttp_result(res_http, use_markdown=True)
        self.assertIn("**多节点 HTTP 测速结果**：`https://example.com/health`", md_http)
        self.assertIn("HTTP `200`", md_http)
        self.assertIn("TTFB 30.0", md_http)


class TestV15OverhaulAndEdgeCases(unittest.IsolatedAsyncioTestCase):
    """Regression & architecture tests for v1.5.0 cnping carrier grouping, TriggerRouter, and core fixes."""

    def test_cn9_latin_square_two_tier_fallback_and_cn_location_recognition(self):
        # Mix of eyeball probes, native carrier datacenter-tagged probes (e.g. Beijing CT AS4811),
        # and cloud IDC probes (Alibaba AS37963, Tencent AS45090 — must still be excluded).
        probes = [
            {"location": {"country": "CN", "city": "Beijing", "asn": 37963, "network": "Alibaba"}, "tags": ["datacenter-network"]},
            {"location": {"country": "CN", "city": "Beijing", "asn": 4811, "network": "China Telecom (Group)"}, "tags": ["datacenter-network"]},
            {"location": {"country": "CN", "city": "Beijing", "asn": 4808, "network": "China Unicom Beijing"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Beijing", "asn": 9808, "network": "China Mobile"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Ningbo", "asn": 136188, "network": "NINGBO, ZHEJIANG Province, P.R.China."}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Shanghai", "asn": 9929, "network": "CHINA UNICOM Industrial"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Huzhou", "asn": 56041, "network": "China Mobile"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Dongguan", "asn": 4134, "network": "Chinanet Backbone"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Changsha", "asn": 4837, "network": "CHINA UNICOM China169"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Guangzhou", "asn": 56040, "network": "China Mobile"}, "tags": ["eyeball-network"]},
        ]

        # 1) Full 9 slots: North CT falls back to Tier-1 native carrier AS4811 (no +eyeball-network tag), Alibaba excluded
        locs_9 = ping_service.select_cn_matrix_locations(probes, max_slots=9)
        self.assertEqual(len(locs_9), 9)
        self.assertIn("Beijing+AS4811", locs_9)
        self.assertNotIn("Beijing+AS37963", locs_9)
        self.assertNotIn("Beijing+AS37963+eyeball-network", locs_9)

        # Every selected CN city (including Ningbo & Huzhou) MUST be recognized as a CN location
        from astrbot_plugin_ping.multiping_service import _is_cn_location
        for loc in locs_9:
            self.assertTrue(_is_cn_location(loc), f"{loc} must be classified as CN")
        # Pure CN ASN head is CN, while explicit non-CN head like HK+AS4134 is NOT CN
        self.assertTrue(_is_cn_location("AS4134"))
        self.assertTrue(_is_cn_location("AS4134+eyeball-network"))
        self.assertFalse(_is_cn_location("HK+AS4134"))

        # 2) max_slots=3 (Latin square): covers ALL 3 regions AND ALL 3 carriers (not North-only!)
        locs_3 = ping_service.select_cn_matrix_locations(probes, max_slots=3)
        self.assertEqual(len(locs_3), 3)
        self.assertIn("Beijing+AS4811", locs_3)            # north + ct
        self.assertIn("Shanghai+AS9929+eyeball-network", locs_3)   # east + cu
        self.assertIn("Guangzhou+AS56040+eyeball-network", locs_3)  # south + cm

        # 3) max_slots=6 (Latin square): covers 2 per region AND 2 per carrier (South is NOT dropped!)
        locs_6 = ping_service.select_cn_matrix_locations(probes, max_slots=6)
        self.assertEqual(len(locs_6), 6)
        south_count = sum(1 for x in locs_6 if x.startswith(("Guangzhou+", "Changsha+", "Dongguan+")))
        self.assertEqual(south_count, 2)

        # 4) Shenzhen preset includes +eyeball-network consistently
        self.assertEqual(ping_service.parse_location_list("深圳"), ["Shenzhen+eyeball-network"])

    def test_cnping_grouped_by_carrier_and_asn_fallback_localization(self):
        # Even when show_carrier=False is passed, group_by_carrier=True forces carrier display
        # and ASN fallback translates ambiguous network names like Ningbo AS136188 -> 中国电信.
        res = ping_service.MultiPingResult(
            ok=True,
            status="ok",
            target="cloudflare.com",
            provider="globalping",
            group_by_carrier=True,
            note="部分指定国内探针暂不可用，已自动降级为全国三网/国内在线节点",
            nodes=[
                ping_service.MultiPingNodeResult(
                    location="中国·广州", country="CN", city="Guangzhou",
                    network="China Mobile Communications", asn="AS56040",
                    ok=True, status="ok", avg_ms=40.0, loss_pct=0.0,
                ),
                ping_service.MultiPingNodeResult(
                    location="中国·宁波", country="CN", city="Ningbo",
                    network="NINGBO, ZHEJIANG Province, P.R.China.", asn="AS136188",
                    ok=True, status="ok", avg_ms=35.0, loss_pct=0.0,
                ),
                ping_service.MultiPingNodeResult(
                    location="中国·上海", country="CN", city="Shanghai",
                    network="", asn="AS9929",
                    ok=True, status="ok", avg_ms=28.0, loss_pct=0.0,
                ),
            ],
        )
        md = ping_service.format_multiping_result(res, use_markdown=True, show_carrier=False)
        self.assertIn("**国内三网多节点 Ping 结果**：`cloudflare.com`", md)
        self.assertIn("**【中国电信】**", md)
        self.assertIn("**【中国联通】**", md)
        self.assertIn("**【中国移动】**", md)
        # Inside known carrier groups, redundant "(中国电信)" is omitted in favor of concise "华东·宁波"
        self.assertIn("华东·宁波", md)
        self.assertIn("华东·上海", md)
        self.assertIn("华南·广州", md)
        self.assertNotIn("华东·宁波 (中国电信)", md)
        self.assertIn("提示", md)
        # Carrier order: Telecom before Unicom before Mobile
        self.assertLess(md.index("**【中国电信】**"), md.index("**【中国联通】**"))
        self.assertLess(md.index("**【中国联通】**"), md.index("**【中国移动】**"))

        plain = ping_service.format_multiping_result(res, use_markdown=False, show_carrier=False)
        self.assertIn("【中国电信】", plain)
        self.assertIn("【中国联通】", plain)
        self.assertIn("【中国移动】", plain)

    def test_parse_ping_args_fixes_N5_unicode_digits_and_positionals(self):
        # -N5 must set node_count=5, NOT count=5
        req_n5, err_n5 = ping_service.parse_ping_args("-N5 cloudflare.com", default_mode="multiping")
        self.assertIsNone(err_n5)
        assert req_n5 is not None
        self.assertEqual(req_n5.node_count, 5)
        self.assertEqual(req_n5.count, 4)

        # Unicode superscript digits must return graceful error, never crash with ValueError
        req_uni, err_uni = ping_service.parse_ping_args("-c ² example.com")
        self.assertIsNone(req_uni)
        self.assertIn("无效", err_uni or "")
        req_uni2, err_uni2 = ping_service.parse_ping_args("example.com ²", default_mode="tcping")
        self.assertIsNone(req_uni2)
        self.assertIsNotNone(err_uni2)

        # /mping https://example.com 443 must recognize 443 as port (not count)
        req_url_p, err_url_p = ping_service.parse_ping_args(
            "https://example.com 443", default_mode="multiping"
        )
        self.assertIsNone(err_url_p)
        assert req_url_p is not None
        self.assertEqual(req_url_p.port, 443)

        # /mping example.com 4 must treat 4 as count (not TCP port 4!)
        req_mp_c, err_mp_c = ping_service.parse_ping_args(
            "example.com 4", default_mode="multiping"
        )
        self.assertIsNone(err_mp_c)
        assert req_mp_c is not None
        self.assertIsNone(req_mp_c.port)
        self.assertEqual(req_mp_c.count, 4)

        # /tcping example.com 4 still treats 4 as port 4 (explicit TCPing mode)
        req_tcp_p, err_tcp_p = ping_service.parse_ping_args(
            "example.com 4", default_mode="tcping"
        )
        self.assertIsNone(err_tcp_p)
        assert req_tcp_p is not None
        self.assertEqual(req_tcp_p.port, 4)

        # -T=A must NOT match -t (short flag is case-sensitive)
        req_t_up, err_t_up = ping_service.parse_ping_args("-T=A example.com")
        self.assertIsNone(req_t_up)
        self.assertIn("不支持的参数", err_t_up or "")

        # -d= reports missing DNS value instead of unknown flag
        req_d_empty, err_d_empty = ping_service.parse_ping_args("-d= example.com")
        self.assertIsNone(req_d_empty)
        self.assertIn("缺少", err_d_empty or "")

        # /mping example.com 0 must be rejected (count must be >= 1, not silently count=0)
        req_zero, err_zero = ping_service.parse_ping_args(
            "example.com 0", default_mode="multiping"
        )
        self.assertIsNone(req_zero)
        self.assertIn("必须在 1", err_zero or "")

        # --curl maps to http mode
        req_curl, err_curl = ping_service.parse_ping_args("--curl https://example.com")
        self.assertIsNone(err_curl)
        assert req_curl is not None
        self.assertEqual(req_curl.mode, "http")

    async def test_dns_ptr_reverse_lookup_and_doh_invalid_port_safety(self):
        # Invalid DoH URL / port must return clean error instead of raising ValueError
        spec_bad1, err_bad1 = ping_service.parse_dns_spec("https://example.com:99999/dns-query")
        self.assertIsNone(spec_bad1)
        self.assertIn("无效", err_bad1 or "")
        spec_bad2, err_bad2 = ping_service.parse_dns_spec("https://[::1/dns-query")
        self.assertIsNone(spec_bad2)
        self.assertIn("无效", err_bad2 or "")
        spec_bad3, err_bad3 = ping_service.parse_dns_spec("https://example.com:0/dns-query")
        self.assertIsNone(spec_bad3)
        self.assertIn("超出有效范围", err_bad3 or "")

        # PTR lookup on public IP converts to in-addr.arpa; PTR on loopback is blocked
        service = ping_service.PingService(AsyncMock())
        req_ptr_local = ping_service.PingRequest(
            raw_target="127.0.0.1", host="127.0.0.1", mode="dns", dns_record_type="PTR"
        )
        res_blk = await service.execute_dns_lookup(req_ptr_local, block_local_ip=True)
        self.assertEqual(res_blk.status, "blocked")

        req_ptr_pub = ping_service.PingRequest(
            raw_target="1.1.1.1", host="1.1.1.1", mode="dns", dns_record_type="PTR", dns_servers=["cf"]
        )
        captured_hosts: list[str] = []

        async def _fake_query(host, **kwargs):
            captured_hosts.append(host)
            return [
                ping_service.DnsServerQueryResult(
                    server_label="Cloudflare (1.1.1.1)",
                    ok=True,
                    attempts=1,
                    successes=1,
                    records=[ping_service.DnsRecord(rtype="PTR", value="one.one.one.one", ttl=300)],
                    min_ms=5.0,
                    avg_ms=5.0,
                    max_ms=5.0,
                )
            ]

        with patch.object(service._dns, "query_multi_servers", side_effect=_fake_query):
            res_ptr = await service.execute_dns_lookup(req_ptr_pub, show_ip_location=False)
        self.assertTrue(res_ptr.ok)
        self.assertEqual(captured_hosts, ["1.1.1.1.in-addr.arpa"])
        self.assertEqual(res_ptr.unique_records, ["one.one.one.one"])

    async def test_checkhost_asn_http_error_and_cnping_rejects_checkhost(self):
        from astrbot_plugin_ping.multiping_service import (
            parse_checkhost_http_results,
            parse_checkhost_results,
        )

        # Check-Host meta[4] = "AS24940" must go to node.asn, not node.network
        nodes = parse_checkhost_results(
            {"de1": ["de", "Germany", "Frankfurt", "1.2.3.4", "AS24940"]},
            {"de1": [[["OK", 0.015, "93.184.216.34"]]]},
        )
        self.assertEqual(nodes[0].asn, "AS24940")
        self.assertEqual(nodes[0].network, "")

        # Check-Host HTTP 500 must be marked ok=False (status='http_error'), yet still rendered with status code
        http_nodes = parse_checkhost_http_results(
            {"de1": ["de", "Germany", "Frankfurt", "1.2.3.4", "AS24940"]},
            {"de1": [[1, 0.25, "Internal Server Error", "500", "93.184.216.34"]]},
        )
        self.assertFalse(http_nodes[0].ok)
        self.assertEqual(http_nodes[0].status, "http_error")
        self.assertEqual(http_nodes[0].status_code, 500)
        http_res = ping_service.MultiHttpResult(
            ok=False, status="http_error", target="example.com", url="https://example.com",
            provider="check-host", nodes=http_nodes,
        )
        txt = ping_service.format_multihttp_result(http_res, use_markdown=False)
        self.assertIn("多节点 HTTP 测速异常", txt)
        self.assertIn("成功节点 0/1", txt)
        self.assertIn("HTTP 500 Internal Server Error", txt)

        # /cnping --provider check-host returns a clear error instead of querying foreign nodes
        svc = ping_service.PingService(AsyncMock())
        req_cn_ch = ping_service.PingRequest(
            raw_target="example.com", host="example.com", mode="cnping", api_provider="check-host"
        )
        res_cn_ch = await svc.execute_multiping(req_cn_ch)
        self.assertFalse(res_cn_ch.ok)
        self.assertIn("Check-Host 不包含中国大陆节点", res_cn_ch.error_message)

    async def test_security_nat64_route_asn_geo_cache_and_multimtr_masking(self):
        # Security: NAT64, 6to4, and IPv4-compatible IPv6 wrapping loopback/private must be blocked
        for ip_val in ("64:ff9b::7f00:1", "2002:7f00:1::", "::7f00:1", "64:ff9b::10.0.0.1"):
            self.assertIsNotNone(
                ping_service.classify_blocked_ip(ip_val, block_local_ip=True),
                f"{ip_val} should be blocked",
            )

        # Route classifier: normalize_asn handles spaces/hyphens and rejects AS0
        self.assertEqual(ping_service.normalize_asn("AS 13335"), "AS13335")
        self.assertEqual(ping_service.normalize_asn("AS-4809"), "AS4809")
        self.assertEqual(ping_service.normalize_asn("AS0"), "")

        # Geo cache key includes provider & ipwho does not double-prefix ASAS
        from astrbot_plugin_ping.geo_lookup import GeoLookupService

        class _GeoSess:
            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append(url)
                if "ipwho.is" in url:
                    return _FakeHttpResponse(
                        200,
                        {
                            "success": True,
                            "country": "United States",
                            "region": "California",
                            "city": "Los Angeles",
                            "connection": {"isp": "Cloudflare", "asn": "AS13335"},
                        },
                    )
                return _FakeHttpResponse(
                    200,
                    {
                        "status": "success",
                        "country": "United States",
                        "regionName": "California",
                        "city": "Los Angeles",
                        "isp": "Cloudflare",
                        "as": "AS13335 Cloudflare",
                    },
                )

        gsess = _GeoSess()

        async def _get_gsess():
            return gsess

        geo = GeoLookupService(_get_gsess)
        info_ipapi, _ = await geo.lookup("1.1.1.1", provider="ip-api")
        info_ipwho, _ = await geo.lookup("1.1.1.1", provider="ipwho")
        assert info_ipapi is not None and info_ipwho is not None
        self.assertEqual(info_ipapi.provider, "ip-api")
        self.assertEqual(info_ipwho.provider, "ipwho")
        self.assertEqual(info_ipwho.asn, "AS13335")  # Not ASAS13335!

        # execute_multimtr masks private hops AND supports route_tag when show_ip_location=False
        svc = ping_service.PingService(AsyncMock())
        fake_mmtr = ping_service.MultiMtrResult(
            ok=True,
            status="ok",
            target="1.1.1.1",
            nodes=[
                ping_service.MultiMtrNodeResult(
                    location="中国·上海",
                    country="CN",
                    city="Shanghai",
                    network="China Telecom",
                    asn="AS4812",
                    resolved_ip="1.1.1.1",
                    ok=True,
                    status="ok",
                    reached_target=True,
                    hops=[
                        ping_service.MtrHop(hop=1, ip="10.0.0.1", sent=3, received=3, loss_pct=0.0, avg_ms=1.0),
                        ping_service.MtrHop(hop=2, ip="59.43.1.1", sent=3, received=3, loss_pct=0.0, avg_ms=10.0),
                    ],
                )
            ],
        )
        req_mmtr = ping_service.PingRequest(raw_target="1.1.1.1", host="1.1.1.1", mode="cnmtr")
        geo_mock = AsyncMock(
            return_value={"59.43.1.1": ping_service.IpGeoInfo(location="中国 上海", isp="China Telecom", asn="AS4809")}
        )
        with (
            patch.object(svc._multiping, "execute_mtr", AsyncMock(return_value=fake_mmtr)),
            patch.object(svc, "lookup_ip_locations", geo_mock),
        ):
            res_mmtr = await svc.execute_multimtr(
                req_mmtr,
                hide_private_mtr_hops=True,
                show_ip_location=False,
                need_hop_geo=True,
            )
        # Strict privacy contract: show_ip_location=False makes ZERO external geo calls,
        # while prefix/ASN route recognition still works offline!
        geo_mock.assert_not_called()
        self.assertTrue(res_mmtr.group_by_carrier)
        self.assertTrue(res_mmtr.nodes[0].hops[0].masked)
        self.assertEqual(res_mmtr.nodes[0].hops[0].ip, "<内网跳点>")
        self.assertEqual(res_mmtr.nodes[0].hops[1].route_tag, "电信 CN2")
        rendered = ping_service.format_multimtr_result(
            res_mmtr,
            use_markdown=False,
            show_ip_location=False,
            show_route_tag=True,
        )
        self.assertIn("线路", rendered)
        self.assertNotIn("所在地", rendered)

    async def test_trigger_router_respects_wake_prefix_and_prevents_double_reply(self):
        # Load main.py in isolation via TestMockAstrBotPluginIntegration's setup helper
        TestMockAstrBotPluginIntegration.setUpClass()
        try:
            main_mod = TestMockAstrBotPluginIntegration.main_mod
            FakeEvent = TestMockAstrBotPluginIntegration.FakeEvent

            class _BangContext:
                def get_config(self, umo=None):
                    return {"wake_prefix": ["!"]}

            plugin = main_mod.PingPlugin(
                _BangContext(),
                config={
                    "trigger_commands": ["/ping"],
                    "cnping_commands": ["/cnping"],
                    "output_markdown": False,
                    "block_local_ip": True,
                },
            )
            wake_filter = main_mod._DynamicWakeFilter()

            # When global wake_prefix is "!", default "/ping" must NOT hijack unawakened "/ping" in group chat!
            evt_slash_unawakened = FakeEvent("/ping 127.0.0.1", raw="/ping 127.0.0.1", is_wake=False)
            self.assertFalse(wake_filter.filter(evt_slash_unawakened, {"wake_prefix": ["!"]}))

            # Awakened "!ping 127.0.0.1" (message_str="ping 127.0.0.1") works cleanly
            evt_bang = FakeEvent("ping 127.0.0.1", raw="!ping 127.0.0.1", is_wake=True)
            self.assertTrue(wake_filter.filter(evt_bang, {"wake_prefix": ["!"]}))

            # Event claim guard guarantees zero duplicate replies even if both handlers run on same event
            outputs1 = [r async for r in plugin.ping_command(evt_bang, "127.0.0.1")]
            outputs2 = [r async for r in plugin.custom_wake_ping(evt_bang)]
            self.assertEqual(len(outputs1), 1)
            self.assertEqual(len(outputs2), 0)

            # Bare command with default empty args (no args passed) shows help cleanly
            evt_help = FakeEvent("cnping", raw="!cnping", is_wake=True)
            help_out = [r async for r in plugin.cnping_command(evt_help)]
            self.assertEqual(len(help_out), 1)
            self.assertIn("国内三区三网", help_out[0].text)

            await plugin.terminate()
        finally:
            TestMockAstrBotPluginIntegration.tearDownClass()


class TestV16CnMatrixTrustAndChatUX(unittest.IsolatedAsyncioTestCase):
    """P0+P1 regression suite: strict CnMatrix, privacy contract, URL-to-ICMP contract, and chat UX."""

    def test_cn_matrix_partial_slots_missing_vs_timeout_and_foreign_rejection(self):
        # Only 6 eligible slots exist (North CT, East CM, South CU missing)
        probes = [
            {"location": {"country": "CN", "city": "Beijing", "asn": 4808, "network": "China Unicom"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Beijing", "asn": 9808, "network": "China Mobile"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Hangzhou", "asn": 4134, "network": "Chinanet"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Shanghai", "asn": 9929, "network": "China Unicom"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Dongguan", "asn": 4134, "network": "Chinanet"}, "tags": ["eyeball-network"]},
            {"location": {"country": "CN", "city": "Guangzhou", "asn": 56040, "network": "China Mobile"}, "tags": ["eyeball-network"]},
        ]

        # 1) Full 9 plan picks ONLY the 6 eligible slots (never pads duplicates!)
        plan_9, locs_9 = ping_service.build_cn_matrix_plan(probes, max_slots=9)
        self.assertEqual(plan_9.planned_slots, 6)
        self.assertEqual(len(locs_9), 6)
        self.assertFalse(plan_9.is_sampled)

        # 2) 3-node sampling when North CT is missing MUST still cover all 3 regions & all 3 carriers!
        plan_3, locs_3 = ping_service.build_cn_matrix_plan(probes, max_slots=3)
        self.assertEqual(len(locs_3), 3)
        self.assertTrue(plan_3.is_sampled)
        pending_slots = [s for s in plan_3.slots.values() if s.status == "pending"]
        self.assertEqual({s.region for s in pending_slots}, {"north", "east", "south"})
        self.assertEqual({s.carrier for s in pending_slots}, {"ct", "cu", "cm"})

        # 3) Populate 9-slot matrix with 1 timeout, 1 foreign probe (HK, must be rejected), and 5 OK probes
        nodes = [
            ping_service.MultiPingNodeResult(location="中国·北京", country="CN", city="Beijing", network="China Unicom", asn="AS4808", ok=True, status="ok", avg_ms=32.0, loss_pct=0.0),
            ping_service.MultiPingNodeResult(location="中国·北京", country="CN", city="Beijing", network="China Mobile", asn="AS9808", ok=False, status="timeout", avg_ms=None, loss_pct=100.0),
            ping_service.MultiPingNodeResult(location="中国·杭州", country="CN", city="Hangzhou", network="Chinanet", asn="AS4134", ok=True, status="ok", avg_ms=28.0, loss_pct=0.0),
            ping_service.MultiPingNodeResult(location="中国·上海", country="CN", city="Shanghai", network="China Unicom", asn="AS9929", ok=True, status="ok", avg_ms=26.0, loss_pct=0.0),
            ping_service.MultiPingNodeResult(location="中国·东莞", country="CN", city="Dongguan", network="Chinanet", asn="AS4134", ok=True, status="ok", avg_ms=38.0, loss_pct=0.0),
            ping_service.MultiPingNodeResult(location="中国·广州", country="CN", city="Guangzhou", network="China Mobile", asn="AS56040", ok=True, status="ok", avg_ms=42.0, loss_pct=0.0),
            ping_service.MultiPingNodeResult(location="中国香港", country="HK", city="Hong Kong", network="China Telecom", asn="AS4134", ok=True, status="ok", avg_ms=15.0, loss_pct=0.0),
        ]
        populated = ping_service.populate_cn_matrix(plan_9, nodes)
        self.assertEqual(populated.covered_slots, 6)
        self.assertEqual(populated.reachable_slots, 5)
        self.assertEqual(len(populated.unmatched_nodes), 1)
        self.assertEqual(populated.unmatched_nodes[0].country, "HK")

        mp_res = ping_service.MultiPingResult(
            ok=True,
            status="partial",
            target="example.com",
            provider="globalping",
            group_by_carrier=True,
            cn_matrix=populated,
            nodes=nodes[:6],
        )
        plain = ping_service.format_multiping_result(mp_res, use_markdown=False)
        self.assertIn("覆盖 6/9 槽位 | 可达 5/6", plain)
        self.assertIn("华北：缺测（暂无在线探针）", plain)
        self.assertIn("华北·北京：超时（100% 丢包）", plain)
        self.assertNotIn("香港", plain)

    async def test_cnping_rejects_foreign_locations_and_never_relaxes_to_world(self):
        svc = ping_service.PingService(AsyncMock())
        req_foreign, err = ping_service.parse_ping_args("-l US example.com", default_mode="cnping")
        self.assertIsNone(err)
        assert req_foreign is not None
        res_foreign = await svc.execute_multiping(req_foreign)
        self.assertFalse(res_foreign.ok)
        self.assertIn("不支持非国内地区", res_foreign.error_message)
        self.assertIn("/mping", res_foreign.error_message)

    def test_remote_mtr_separates_completed_and_reached_counts(self):
        mmtr = ping_service.MultiMtrResult(
            ok=True,
            status="partial",
            target="1.1.1.1",
            nodes=[
                ping_service.MultiMtrNodeResult(
                    location="中国·北京", country="CN", city="Beijing",
                    network="China Unicom", asn="AS4808",
                    ok=True, status="partial", reached_target=False,
                    hops=[
                        ping_service.MtrHop(hop=1, ip="202.97.1.1", sent=3, received=3, loss_pct=0.0, avg_ms=5.0),
                        ping_service.MtrHop(hop=2, ip="", sent=3, received=0, loss_pct=100.0),
                    ],
                )
            ],
        )
        txt = ping_service.format_multimtr_result(mmtr, use_markdown=False)
        self.assertIn("追踪完成 1/1 | 到达目标 0/1", txt)
        self.assertIn("共 2 跳（未达目标）", txt)
        self.assertNotIn("2 跳（2 跳）", txt)

    async def test_natural_chat_inputs_url_to_icmp_and_strict_flag_validation(self):
        # 1) /ping https://example.com:8443/path?a=1 MUST stay ICMP against example.com
        req_url, err_url = ping_service.parse_ping_args("https://example.com:8443/path?a=1")
        self.assertIsNone(err_url)
        assert req_url is not None
        self.assertEqual(req_url.mode, "ping")
        self.assertEqual(req_url.host, "example.com")
        self.assertIsNone(req_url.port)

        # 2) Chinese punctuation & full-width colon cleanup
        req_cjk1, err_cjk1 = ping_service.parse_ping_args("baidu.com，")
        self.assertIsNone(err_cjk1)
        assert req_cjk1 is not None
        self.assertEqual(req_cjk1.host, "baidu.com")

        req_cjk2, err_cjk2 = ping_service.parse_ping_args("github.com：443", default_mode="tcping")
        self.assertIsNone(err_cjk2)
        assert req_cjk2 is not None
        self.assertEqual(req_cjk2.host, "github.com")
        self.assertEqual(req_cjk2.port, 443)

        # 3) Natural DNS record type & automatic PTR on literal IP (skipping 'system' server)
        req_dns_t, err_dns_t = ping_service.parse_ping_args("baidu.com AAAA", default_mode="dns")
        self.assertIsNone(err_dns_t)
        assert req_dns_t is not None
        self.assertEqual(req_dns_t.host, "baidu.com")
        self.assertEqual(req_dns_t.dns_record_type, "AAAA")

        req_dns_ip, err_dns_ip = ping_service.parse_ping_args("1.1.1.1", default_mode="dns")
        self.assertIsNone(err_dns_ip)
        assert req_dns_ip is not None
        svc = ping_service.PingService(AsyncMock())
        captured_specs = []

        async def _fake_dns_query(host, *, dns_specs, record_type, **kwargs):
            captured_specs.append((host, record_type, [s.label for s in dns_specs]))
            return [
                ping_service.DnsServerQueryResult(
                    server_label="Cloudflare (1.1.1.1)", ok=True, attempts=1, successes=1,
                    records=[ping_service.DnsRecord(rtype="PTR", value="one.one.one.one", ttl=300)],
                    min_ms=5.0, avg_ms=5.0, max_ms=5.0,
                )
            ]

        with patch.object(svc._dns, "query_multi_servers", side_effect=_fake_dns_query):
            res_ptr = await svc.execute_dns_lookup(req_dns_ip, show_ip_location=False)
        self.assertTrue(res_ptr.ok)
        self.assertEqual(captured_specs[0][0], "1.1.1.1.in-addr.arpa")
        self.assertEqual(captured_specs[0][1], "PTR")
        self.assertNotIn("系统默认 DNS", captured_specs[0][2])

        # 4) Natural CJK location shorthand without -l
        req_cn_ct, err_cn_ct = ping_service.parse_ping_args("电信 cloudflare.com", default_mode="cnping")
        self.assertIsNone(err_cn_ct)
        assert req_cn_ct is not None
        self.assertEqual(req_cn_ct.host, "cloudflare.com")
        self.assertEqual(req_cn_ct.locations, ["CN+eyeball-network+AS4134"])

        # 5) Stable positional port boundary independent of max_count (11 is ALWAYS port 11)
        req_p11, err_p11 = ping_service.parse_ping_args(
            "example.com 11", default_mode="multiping", max_count=20
        )
        self.assertIsNone(err_p11)
        assert req_p11 is not None
        self.assertEqual(req_p11.port, 11)

        # 6) Flags that would be silently ignored are rejected clearly
        _, err_mp_dns = ping_service.parse_ping_args("-d ali example.com", default_mode="multiping")
        self.assertIn("不支持 -d", err_mp_dns or "")
        _, err_http_cnt = ping_service.parse_ping_args("-c 3 https://example.com", default_mode="http")
        self.assertIn("不支持 -c", err_http_cnt or "")
        _, err_mmtr_ch = ping_service.parse_ping_args("--provider check-host 1.1.1.1", default_mode="multimtr")
        self.assertIn("Globalping", err_mmtr_ch or "")

    async def test_http_query_redaction_tcp_mixed_failure_and_doh_redirect_block(self):
        # 1) HTTP query parameters are hidden in display output
        http_res = ping_service.MultiHttpResult(
            ok=True,
            status="ok",
            target="example.com",
            url="https://example.com/api?token=supersecret123",
            provider="globalping",
            nodes=[
                ping_service.MultiHttpNodeResult(
                    location="日本·东京", country="JP", city="Tokyo",
                    network="Linode", asn="AS63949",
                    ok=True, status="ok", status_code=200, total_ms=50.0,
                )
            ],
        )
        rendered = ping_service.format_multihttp_result(http_res, use_markdown=False)
        self.assertNotIn("supersecret123", rendered)
        self.assertIn("<已隐藏查询参数>", rendered)

        # 2) TCPing mixed refused + timeout reports both counts instead of "全部超时"
        side_effects = [ConnectionRefusedError(), TimeoutError()]
        with patch("asyncio.open_connection", side_effect=side_effects):
            tcp_out = await ping_service.run_tcp_probe("1.1.1.1", port=443, count=2, timeout_seconds=1, interval_seconds=0)
        self.assertEqual(tcp_out["status"], "refused")
        self.assertIn("1 次被拒绝", tcp_out["error_message"])
        self.assertIn("1 次超时", tcp_out["error_message"])

        # 3) DoH redirect is rejected for security
        class _RedirectResp:
            status = 302

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class _RedirectSess:
            def post(self, *args, **kwargs):
                self.allow_redirects = kwargs.get("allow_redirects")
                return _RedirectResp()

        rsess = _RedirectSess()

        async def _get_rsess():
            return rsess

        resolver = ping_service.DnsResolver(_get_rsess)
        with self.assertRaises(RuntimeError) as ctx:
            await resolver._exchange_doh("https://dns.example/dns-query", b"\x00\x01", timeout_seconds=2, proxy="")
        self.assertIs(rsess.allow_redirects, False)
        self.assertIn("重定向", str(ctx.exception))

    async def test_plugin_concise_help_shortcuts_group_slow_notice_and_friendly_errors(self):
        TestMockAstrBotPluginIntegration.setUpClass()
        try:
            main_mod = TestMockAstrBotPluginIntegration.main_mod
            FakeEvent = TestMockAstrBotPluginIntegration.FakeEvent
            FakeContext = TestMockAstrBotPluginIntegration.FakeContext

            plugin = main_mod.PingPlugin(
                FakeContext(),
                config={
                    "trigger_commands": ["/ping"],
                    "shortcuts": {
                        "cnping_commands": ["/cnping"],
                        "mtr_commands": [],
                    },
                    "output_markdown": False,
                    "advanced": {"command_cooldown_seconds": 0},
                },
            )
            # Grouped shortcuts schema works: mtr disabled, cnping active
            self.assertEqual(plugin._get_configured_triggers("mtr"), [])
            self.assertEqual(plugin._get_configured_triggers("cnping"), ["/cnping"])

            # Bare /ping shows concise quick-start card; /ping --help shows full reference
            evt_bare = FakeEvent("ping", raw="/ping", is_wake=True)
            bare_out = [r async for r in plugin.ping_command(evt_bare)]
            self.assertEqual(len(bare_out), 1)
            self.assertIn("网络诊断快捷上手", bare_out[0].text)
            self.assertIn("--help", bare_out[0].text)

            evt_full_help = FakeEvent("ping --help", raw="/ping --help", is_wake=True)
            full_out = [r async for r in plugin.ping_command(evt_full_help, "--help")]
            self.assertIn("网络诊断（Ping / MTR", full_out[0].text)

            # Delayed slow-task notice triggers once for slow heavy probe
            import asyncio as _asyncio

            async def _slow_multiping(*args, **kwargs):
                await _asyncio.sleep(0.06)
                return ping_service.MultiPingResult(
                    ok=True,
                    status="ok",
                    target="example.com",
                    provider="globalping",
                    group_by_carrier=True,
                    nodes=[
                        ping_service.MultiPingNodeResult(
                            location="中国·北京",
                            country="CN",
                            city="Beijing",
                            network="China Telecom",
                            asn="AS4134",
                            ok=True,
                            status="ok",
                            avg_ms=20.0,
                            loss_pct=0.0,
                        )
                    ],
                )

            evt_slow = FakeEvent("cnping example.com", raw="/cnping example.com", is_wake=True)
            with (
                patch.object(main_mod, "_SLOW_NOTICE_DELAY_SECONDS", 0.02),
                patch.object(plugin._service, "execute_multiping", side_effect=_slow_multiping),
            ):
                slow_outs = [r async for r in plugin.cnping_command(evt_slow, "example.com")]
            self.assertEqual(len(slow_outs), 2)
            self.assertIn("正在探测 example.com", slow_outs[0].text)
            self.assertIn("国内三网多节点 Ping 结果", slow_outs[1].text)

            # Unexpected internal exception returns error ID instead of leaking raw exception details
            evt_err = FakeEvent("ping example.com", raw="/ping example.com", is_wake=True)
            with patch.object(plugin._service, "execute_ping", AsyncMock(side_effect=RuntimeError("SECRET_INTERNAL_DETAIL"))):
                err_outs = [r async for r in plugin.ping_command(evt_err, "example.com")]
            self.assertEqual(len(err_outs), 1)
            self.assertIn("内部错误（编号：", err_outs[0].text)
            self.assertNotIn("SECRET_INTERNAL_DETAIL", err_outs[0].text)

            await plugin.terminate()
        finally:
            TestMockAstrBotPluginIntegration.tearDownClass()

    def test_v16_audit_polish_edge_cases(self):
        import localization

        # 1. ASN extraction with leading text & CN-scoped short carrier name
        self.assertEqual(localization.parse_asn_number("China Telecom AS4134"), 4134)
        self.assertEqual(localization.classify_cn_carrier(0, "Guangdong Telecom", country="CN"), "ct")
        self.assertEqual(localization.classify_cn_carrier(0, "Hong Kong Telecom", country="CN"), "")
        self.assertEqual(localization.localize_carrier("", 7497, use_zh=False), "")

        # 2. populate_cn_matrix Pass 2 uses probe lat/lon for unlisted prefectural cities
        plan, _ = ping_service.build_cn_matrix_plan(
            [
                {
                    "location": {"country": "CN", "city": "Shanghai", "asn": 4812, "network": "China Telecom", "latitude": 31.23, "longitude": 121.47},
                    "tags": ["eyeball-network"],
                }
            ],
            max_slots=9,
        )
        node_wuxi = ping_service.MultiPingNodeResult(
            location="中国·Wuxi",
            country="CN",
            city="Wuxi",
            network="China Telecom",
            asn="AS4134",
            ok=True,
            status="ok",
            avg_ms=15.0,
            loss_pct=0.0,
            latitude=31.57,
            longitude=120.30,
        )
        matrix = ping_service.populate_cn_matrix(plan, [node_wuxi])
        self.assertEqual(matrix.slots[("east", "ct")].status, "ok")
        self.assertEqual(matrix.slots[("east", "ct")].probe_city, "Wuxi")

        # 3. HTTP URL redaction strips userinfo credentials AND query parameters
        http_res = ping_service.MultiHttpResult(
            ok=True,
            status="ok",
            target="example.com",
            url="https://admin:s3cr3t@example.com:8443/api?token=xyz",
            provider="globalping",
            nodes=[
                ping_service.MultiHttpNodeResult(
                    location="中国·北京",
                    country="CN",
                    city="Beijing",
                    ok=True,
                    status="ok",
                    status_code=200,
                    total_ms=80.0,
                )
            ],
        )
        txt = ping_service.format_multihttp_result(http_res, use_markdown=False)
        self.assertNotIn("admin:s3cr3t", txt)
        self.assertNotIn("token=xyz", txt)
        self.assertIn("https://example.com:8443/api?<已隐藏查询参数>", txt)

        # 4. Two CJK locations without target gives actionable error
        req, err = ping_service.parse_ping_args("电信 日本", default_mode="multiping")
        self.assertIsNone(req)
        self.assertIn("未提供目标域名或 IP", err or "")
        self.assertIn("-l 电信,日本", err or "")

        # 5. TCPing/mtcping with URL scheme (inferred default port) + explicit positional port must not conflict
        req_tcp443, err_tcp443 = ping_service.parse_ping_args("https://example.com 443", default_mode="tcping")
        self.assertIsNone(err_tcp443)
        self.assertIsNotNone(req_tcp443)
        self.assertEqual(req_tcp443.host, "example.com")
        self.assertEqual(req_tcp443.port, 443)

        req_tcp8443, err_tcp8443 = ping_service.parse_ping_args("https://example.com 8443", default_mode="tcping")
        self.assertIsNone(err_tcp8443)
        self.assertIsNotNone(req_tcp8443)
        self.assertEqual(req_tcp8443.port, 8443)

        req_mtcp, err_mtcp = ping_service.parse_ping_args("http://example.com 8080 -F", default_mode="mtcping")
        self.assertIsNone(err_mtcp)
        self.assertIsNotNone(req_mtcp)
        self.assertEqual(req_mtcp.port, 8080)
        self.assertTrue(req_mtcp.full_output)

        # 6. Consumer broadband ASN (AS17621) preferred over premium CUII (AS9929) in the same city
        sh_probes = [
            {
                "location": {"country": "CN", "city": "Shanghai", "asn": 9929, "network": "CHINA UNICOM Industrial Internet"},
                "tags": ["eyeball-network"],
            },
            {
                "location": {"country": "CN", "city": "Shanghai", "asn": 17621, "network": "China Unicom Shanghai network"},
                "tags": ["eyeball-network"],
            },
        ]
        _, sh_locs = ping_service.build_cn_matrix_plan(sh_probes, max_slots=9)
        self.assertEqual(sh_locs, ["Shanghai+AS17621+eyeball-network"])

        # 7. Factual 7-region geographic labels: Wuhan -> 华中·武汉, Xi'an -> 西北·西安, Changsha -> 华中·长沙
        geo_res = ping_service.MultiPingResult(
            ok=True,
            status="ok",
            target="example.com",
            provider="globalping",
            group_by_carrier=True,
            nodes=[
                ping_service.MultiPingNodeResult(
                    location="中国·武汉", country="CN", city="Wuhan",
                    network="China Mobile", asn="AS9808", ok=True, status="ok", avg_ms=54.5, loss_pct=0.0,
                ),
                ping_service.MultiPingNodeResult(
                    location="中国·西安", country="CN", city="Xi'an",
                    network="China Telecom", asn="AS4134", ok=True, status="ok", avg_ms=160.0, loss_pct=0.0,
                ),
                ping_service.MultiPingNodeResult(
                    location="中国·长沙", country="CN", city="Changsha",
                    network="China Unicom", asn="AS4837", ok=True, status="ok", avg_ms=210.0, loss_pct=0.0,
                ),
            ],
        )
        geo_md = ping_service.format_multiping_result(geo_res, use_markdown=True)
        self.assertIn("华中·武汉", geo_md)
        self.assertNotIn("华东·武汉", geo_md)
        self.assertIn("西北·西安", geo_md)
        self.assertNotIn("华北·西安", geo_md)
        self.assertIn("华中·长沙", geo_md)
        self.assertNotIn("华南·长沙", geo_md)

    async def test_probes_stale_cache_reused_when_refresh_fails(self):
        import time as _time

        cached_probes = [
            {
                "location": {"country": "CN", "city": "Beijing", "asn": 4808, "network": "China Unicom"},
                "tags": ["eyeball-network"],
            }
        ]
        sess = _FakeHttpSession([_FakeHttpResponse(503, {})])

        async def _get_sess():
            return sess

        svc = ping_service.PingService(_get_sess)._multiping
        svc._probes_cache = cached_probes
        svc._probes_cache_expires = _time.monotonic() - 10.0
        svc._probes_stale_expires = _time.monotonic() + 3600.0

        got = await svc._get_globalping_probes(timeout_seconds=8.0, proxy="")
        self.assertEqual(got, cached_probes)


if __name__ == "__main__":
    unittest.main()
