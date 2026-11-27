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
        plain = ping_service.format_ping_result(res, use_markdown=False, show_ip_location=True)
        self.assertIn("解析 IP：1.1.1.1 (IPv4)", plain)
        self.assertIn("IP 位置：美国 | Cloudflare (AS13335)", plain)
        self.assertNotIn("**", plain)

        plain_no_geo = ping_service.format_ping_result(res, use_markdown=False, show_ip_location=False)
        self.assertNotIn("IP 位置", plain_no_geo)

        md = ping_service.format_ping_result(res, use_markdown=True, show_ip_location=True)
        self.assertIn("**Ping 结果**：`example.com`", md)
        self.assertIn("- **IP 位置**：美国 · Cloudflare (`AS13335`)", md)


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


if __name__ == "__main__":
    unittest.main()
