"""AstrBot network diagnostics plugin: Ping, MTR, DNS-only multi-server, TCPing, and public API multi-node Ping."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass
import secrets
import time
from typing import Any
import weakref

import aiohttp
from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.star import Context, Star

try:
    from astrbot.core.star.filter.command import GreedyStr
except ImportError:  # pragma: no cover - fallback for legacy AstrBot versions
    GreedyStr = str  # type: ignore[misc, assignment]

from .command_router import (
    ALL_MODES,
    DEFAULT_MODE_TRIGGERS,
    DEFAULT_TRIGGERS,
    HANDLER_TO_MODE,
    MODE_CONFIG_KEYS,
    TriggerRouter,
)
from .ping_service import (
    DEFAULT_CN_LOCATIONS,
    DEFAULT_MULTI_DNS_PRESETS,
    DEFAULT_MULTIPING_LOCATIONS,
    MtrBackendMode,
    MultiPingProviderMode,
    PingBackendMode,
    PingMode,
    PingService,
    format_dns_result,
    format_help_message,
    format_mtr_result,
    format_multihttp_result,
    format_multimtr_result,
    format_multiping_result,
    format_ping_result,
    format_tcping_result,
    parse_dns_spec,
    parse_location_list,
    parse_ping_args,
    parse_trigger_list,
    resolve_dns_preset,
)

_DEFAULT_TRIGGERS = DEFAULT_TRIGGERS
_DEFAULT_MODE_TRIGGERS = DEFAULT_MODE_TRIGGERS
_MODE_CONFIG_KEYS = MODE_CONFIG_KEYS
_HANDLER_TO_MODE = HANDLER_TO_MODE

_MAX_CONCURRENT_LIGHT = 5
_MAX_CONCURRENT_HEAVY = 2
_COOLDOWN_CACHE_MAX = 512
_SLOW_NOTICE_DELAY_SECONDS = 1.5
_QUEUE_WAIT_TIMEOUT_SECONDS = 8.0
_ALL_MODES = ALL_MODES
_HEAVY_MODES = frozenset({"mtr", "multiping", "mtcping", "cnping", "multimtr", "cnmtr", "http"})
_ACTIVE_PLUGIN_REF: weakref.ReferenceType["PingPlugin"] | None = None

_BaseCustomFilter = getattr(filter, "CustomFilter", object)


def _get_active_plugin() -> "PingPlugin | None":
    return _ACTIVE_PLUGIN_REF() if _ACTIVE_PLUGIN_REF is not None else None


def _custom_filter_decorator(filter_cls):
    deco = getattr(filter, "custom_filter", None)
    if callable(deco):
        return deco(filter_cls)
    return lambda fn: fn


@dataclass(frozen=True)
class _RuntimeOptions:
    """Typed snapshot of plugin runtime settings for one command execution."""

    use_markdown: bool
    default_count: int
    max_count: int
    timeout_seconds: int
    block_local_ip: bool
    show_ip_location: bool
    show_ip_isp: bool
    multiping_show_carrier: bool
    multiping_show_asn: bool
    city_name_zh: bool
    ip_geo_provider: str
    default_dns_server: str
    default_dns_label: str
    allow_custom_dns_command: bool
    dns_timeout: int
    ping_backend: PingBackendMode
    extra_blocked_cidrs: list[str]
    allowed_targets: list[str]
    show_resolved_ip_list: bool
    show_per_packet_rtt: bool
    ip_geo_timeout: int
    geo_proxy: str
    # New feature options
    mtr_backend: MtrBackendMode
    mtr_default_hops: int
    mtr_max_hops: int
    mtr_default_count: int
    mtr_show_latency: bool
    mtr_show_loss: bool
    mtr_show_hop_isp: bool
    mtr_show_hop_asn: bool
    mtr_show_route_tag: bool
    hide_private_mtr_hops: bool
    command_cooldown_seconds: int
    default_tcp_port: int
    dns_only_default_servers: list[str]
    max_dns_servers: int
    multiping_provider: MultiPingProviderMode
    multiping_default_nodes: int
    multimtr_default_nodes: int
    multiping_max_nodes: int
    multiping_default_locations: list[str]
    cn_default_locations: list[str]
    multiping_timeout: int
    globalping_token: str


class _DynamicWakeFilter(_BaseCustomFilter):
    """Match user-configured custom triggers without duplicating registered CommandFilter hits."""

    def filter(self, event: AstrMessageEvent, cfg: Any) -> bool:
        plugin = _get_active_plugin()
        if plugin is None:
            return False
        # Hot-sync AstrBot CommandFilter descriptors whenever WebUI config changes
        plugin._sync_command_filters()
        if plugin._matches_registered_command(event, cfg):
            return False
        matched = plugin._match_custom_trigger_with_mode(event, cfg)
        if not matched:
            return False
        mode, trigger = matched
        if hasattr(event, "set_extra"):
            event.set_extra("_ping_custom_trigger", trigger)
            event.set_extra("_ping_custom_mode", mode)
        return True


class PingPlugin(Star):
    """AstrBot 网络诊断插件：本地 Ping、MTR 路由追踪、仅 DNS 多节点解析、TCPing 与公共 API 多节点 Ping。"""

    def __init__(self, context: Context, config: AstrBotConfig | dict | None = None):
        global _ACTIVE_PLUGIN_REF
        super().__init__(context)
        self.config: dict[str, Any] = config if config is not None else {}
        self._session: aiohttp.ClientSession | None = None
        self._service = PingService(self._get_session)
        self._router = TriggerRouter(self)
        self._light_semaphore = asyncio.Semaphore(_MAX_CONCURRENT_LIGHT)
        self._heavy_semaphore = asyncio.Semaphore(_MAX_CONCURRENT_HEAVY)
        self._user_cooldowns: OrderedDict[str, float] = OrderedDict()
        self._active_users: set[str] = set()
        _ACTIVE_PLUGIN_REF = weakref.ref(self)
        self._sync_command_filters()

    async def initialize(self) -> None:
        """Initialize shared aiohttp session and synchronize configured command triggers."""
        global _ACTIVE_PLUGIN_REF
        _ACTIVE_PLUGIN_REF = weakref.ref(self)
        await self._get_session()
        self._sync_command_filters(force=True)

    async def terminate(self) -> None:
        """Release HTTP resources cleanly when the plugin unloads or reloads."""
        global _ACTIVE_PLUGIN_REF
        if _get_active_plugin() is self:
            _ACTIVE_PLUGIN_REF = None
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    async def _get_session(self) -> aiohttp.ClientSession:
        """Lazily create and return a reusable aiohttp ClientSession."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(trust_env=True)
        return self._session

    # ------------------------------------------------------------------
    # Configuration helpers
    # ------------------------------------------------------------------
    def _get_configured_triggers(self, mode: PingMode = "ping") -> list[str]:
        return self._router.get_configured_triggers(mode)

    def _get_primary_trigger(self, mode: PingMode = "ping") -> str:
        return self._router.get_primary_trigger(mode)

    @staticmethod
    def _clamp_int(raw: Any, default: int, *, min_val: int, max_val: int) -> int:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            value = default
        return max(min_val, min(value, max_val))

    def _read_runtime_options(self) -> _RuntimeOptions:
        adv_raw = self.config.get("advanced")
        adv: dict[str, Any] = adv_raw if isinstance(adv_raw, dict) else {}

        max_count = self._clamp_int(self.config.get("max_count", 10), 10, min_val=1, max_val=20)
        default_count = self._clamp_int(
            self.config.get("default_count", 4), 4, min_val=1, max_val=max_count
        )
        timeout_seconds = self._clamp_int(
            self.config.get("timeout_seconds", 3), 3, min_val=1, max_val=10
        )
        dns_timeout = self._clamp_int(adv.get("dns_timeout", 4), 4, min_val=1, max_val=10)
        ip_geo_timeout = self._clamp_int(adv.get("ip_geo_timeout", 4), 4, min_val=1, max_val=10)

        ping_backend_raw = str(adv.get("ping_backend") or "auto").strip().lower()
        ping_backend: PingBackendMode = (
            ping_backend_raw if ping_backend_raw in {"auto", "builtin", "system"} else "auto"  # type: ignore[assignment]
        )

        mtr_backend_raw = str(adv.get("mtr_backend") or "auto").strip().lower()
        mtr_backend: MtrBackendMode = (
            mtr_backend_raw if mtr_backend_raw in {"auto", "builtin", "system"} else "auto"  # type: ignore[assignment]
        )
        mtr_max_hops = self._clamp_int(adv.get("mtr_max_hops", 30), 30, min_val=5, max_val=30)
        mtr_default_hops = self._clamp_int(
            adv.get("mtr_default_hops", 20), 20, min_val=1, max_val=mtr_max_hops
        )
        mtr_default_count = self._clamp_int(
            adv.get("mtr_default_count", 4), 4, min_val=1, max_val=min(max_count, 10)
        )
        default_tcp_port = self._clamp_int(
            adv.get("default_tcp_port", 80), 80, min_val=1, max_val=65535
        )

        dns_only_servers = parse_trigger_list(adv.get("dns_only_default_servers"))
        if not dns_only_servers:
            dns_only_servers = list(DEFAULT_MULTI_DNS_PRESETS)
        max_dns_servers = self._clamp_int(adv.get("max_dns_servers", 8), 8, min_val=1, max_val=12)

        mp_provider_raw = str(self.config.get("multiping_provider") or "auto").strip().lower()
        mp_provider: MultiPingProviderMode = (
            mp_provider_raw if mp_provider_raw in {"auto", "globalping", "check-host"} else "auto"  # type: ignore[assignment]
        )
        mp_max_nodes = self._clamp_int(adv.get("multiping_max_nodes", 12), 12, min_val=1, max_val=20)
        mp_default_nodes = self._clamp_int(
            self.config.get("multiping_default_nodes", 0), 0, min_val=0, max_val=mp_max_nodes
        )
        mmtr_default_nodes = self._clamp_int(
            adv.get("multimtr_default_nodes", 3), 3, min_val=0, max_val=min(6, mp_max_nodes)
        )
        mp_locs = parse_location_list(self.config.get("multiping_default_locations"))
        if "multiping_default_locations" not in self.config:
            mp_locs = list(DEFAULT_MULTIPING_LOCATIONS)
        cn_locs = parse_location_list(adv.get("cn_default_locations"))
        legacy_cn_defaults = (
            ["CN+AS4134", "CN+AS4837", "CN+AS9808"],
            [
                "Beijing+eyeball-network",
                "Shanghai+eyeball-network",
                "Nanjing+eyeball-network",
                "Guangzhou+eyeball-network",
                "Dongguan+eyeball-network",
            ],
        )
        if "cn_default_locations" not in adv or not cn_locs or cn_locs in legacy_cn_defaults:
            cn_locs = list(DEFAULT_CN_LOCATIONS)
        mp_timeout = self._clamp_int(adv.get("multiping_timeout", 20), 20, min_val=5, max_val=45)

        dns_preset = str(self.config.get("dns_preset") or "system").strip()
        custom_dns = str(self.config.get("custom_dns_server") or "").strip()
        default_dns_server = resolve_dns_preset(dns_preset, custom_dns)
        parsed_dns, _ = parse_dns_spec(default_dns_server)
        default_dns_label = parsed_dns.label if (parsed_dns and parsed_dns.is_custom) else ""

        return _RuntimeOptions(
            use_markdown=bool(self.config.get("output_markdown", True)),
            default_count=default_count,
            max_count=max_count,
            timeout_seconds=timeout_seconds,
            block_local_ip=bool(self.config.get("block_local_ip", True)),
            show_ip_location=bool(self.config.get("show_ip_location", True)),
            show_ip_isp=bool(self.config.get("show_ip_isp", True)),
            multiping_show_carrier=bool(self.config.get("multiping_show_carrier", True)),
            multiping_show_asn=bool(self.config.get("multiping_show_asn", False)),
            city_name_zh=bool(self.config.get("city_name_zh", True)),
            ip_geo_provider=str(self.config.get("ip_geo_provider") or "auto").strip(),
            default_dns_server=default_dns_server,
            default_dns_label=default_dns_label,
            allow_custom_dns_command=bool(adv.get("allow_custom_dns_command", True)),
            dns_timeout=dns_timeout,
            ping_backend=ping_backend,
            extra_blocked_cidrs=parse_trigger_list(adv.get("extra_blocked_cidrs")),
            allowed_targets=parse_trigger_list(adv.get("allowed_targets")),
            show_resolved_ip_list=bool(adv.get("show_resolved_ip_list", False)),
            show_per_packet_rtt=bool(adv.get("show_per_packet_rtt", False)),
            ip_geo_timeout=ip_geo_timeout,
            geo_proxy=str(adv.get("geo_proxy") or "").strip(),
            mtr_backend=mtr_backend,
            mtr_default_hops=mtr_default_hops,
            mtr_max_hops=mtr_max_hops,
            mtr_default_count=mtr_default_count,
            mtr_show_latency=bool(adv.get("mtr_show_latency", True)),
            mtr_show_loss=bool(adv.get("mtr_show_loss", False)),
            mtr_show_hop_isp=bool(adv.get("mtr_show_hop_isp", False)),
            mtr_show_hop_asn=bool(adv.get("mtr_show_hop_asn", False)),
            mtr_show_route_tag=bool(adv.get("mtr_show_route_tag", True)),
            hide_private_mtr_hops=bool(adv.get("hide_private_mtr_hops", True)),
            command_cooldown_seconds=self._clamp_int(
                adv.get("command_cooldown_seconds", 3), 3, min_val=0, max_val=30
            ),
            default_tcp_port=default_tcp_port,
            dns_only_default_servers=dns_only_servers,
            max_dns_servers=max_dns_servers,
            multiping_provider=mp_provider,
            multiping_default_nodes=mp_default_nodes,
            multimtr_default_nodes=mmtr_default_nodes,
            multiping_max_nodes=mp_max_nodes,
            multiping_default_locations=mp_locs,
            cn_default_locations=cn_locs,
            multiping_timeout=mp_timeout,
            globalping_token=str(adv.get("globalping_token") or "").strip(),
        )

    def _make_text_result(self, event: AstrMessageEvent, text: str, *, use_markdown: bool):
        res = event.plain_result(text)
        if hasattr(res, "use_markdown"):
            res.use_markdown(use_markdown)
        return res

    # ------------------------------------------------------------------
    # Dynamic command trigger synchronization & matching (delegated to TriggerRouter)
    # ------------------------------------------------------------------
    def _get_wake_prefixes(
        self,
        event: AstrMessageEvent | None = None,
        cfg: Any = None,
    ) -> list[str]:
        return self._router.get_wake_prefixes(event, cfg)

    def _get_bare_commands(
        self,
        prefixes: list[str] | None = None,
        *,
        mode: PingMode = "ping",
    ) -> list[str]:
        return self._router.get_bare_commands(prefixes, mode=mode)

    def _sync_command_filters(self, *, force: bool = False) -> None:
        self._router.sync_command_filters(force=force)

    def _is_registered_command_allowed(
        self,
        event: AstrMessageEvent,
        *,
        mode: PingMode = "ping",
    ) -> bool:
        return self._router.is_registered_command_allowed(event, mode=mode)

    def _matches_registered_command(self, event: AstrMessageEvent, cfg: Any = None) -> bool:
        return self._router.matches_registered_command(event, cfg)

    def _match_custom_trigger_with_mode(
        self,
        event: AstrMessageEvent,
        cfg: Any = None,
        *,
        only_mode: PingMode | None = None,
    ) -> tuple[PingMode, str] | None:
        return self._router.match_custom_trigger_with_mode(event, cfg, only_mode=only_mode)

    def _match_custom_trigger(
        self,
        event: AstrMessageEvent,
        cfg: Any = None,
    ) -> str | None:
        matched = self._router.match_custom_trigger_with_mode(event, cfg)
        return matched[1] if matched is not None else None

    def _extract_custom_trigger_args(self, event: AstrMessageEvent, matched_trigger: str) -> str:
        return self._router.extract_trigger_args(event, matched_trigger)

    @staticmethod
    def _claim_event(event: AstrMessageEvent) -> bool:
        """Prevent duplicate replies if both CommandFilter and CustomFilter fire on the same event."""
        if hasattr(event, "get_extra") and hasattr(event, "set_extra"):
            if event.get_extra("_ping_plugin_handled"):
                return False
            event.set_extra("_ping_plugin_handled", True)
        return True

    @staticmethod
    def _get_user_key(event: AstrMessageEvent) -> str:
        """Build a platform-namespaced sender key to avoid cross-platform ID collisions."""
        sender_id = ""
        try:
            sender_id = str(event.get_sender_id() or "").strip()
        except Exception:
            sender_id = ""
        umo = str(getattr(event, "unified_msg_origin", "") or "").strip()
        platform = umo.split(":", 1)[0].strip() if ":" in umo else ""
        if sender_id:
            return f"{platform}:{sender_id}" if platform else sender_id
        return umo

    def _check_user_cooldown(self, event: AstrMessageEvent, cooldown_seconds: int) -> float:
        """Check and update per-user cooldown; return remaining seconds (> 0 if throttled)."""
        if cooldown_seconds <= 0:
            return 0.0
        user_key = self._get_user_key(event)
        if not user_key:
            return 0.0

        now = time.monotonic()
        while self._user_cooldowns:
            oldest_key, oldest_exp = next(iter(self._user_cooldowns.items()))
            if oldest_exp <= now or len(self._user_cooldowns) > _COOLDOWN_CACHE_MAX:
                self._user_cooldowns.pop(oldest_key, None)
            else:
                break

        expires_at = self._user_cooldowns.get(user_key, 0.0)
        if expires_at > now:
            return round(expires_at - now, 1)

        self._user_cooldowns[user_key] = now + float(cooldown_seconds)
        self._user_cooldowns.move_to_end(user_key)
        return 0.0

    # ------------------------------------------------------------------
    # Core execution handler
    # ------------------------------------------------------------------
    async def _execute_request(self, req: Any, opts: _RuntimeOptions) -> str:
        """Execute a parsed PingRequest and return the formatted report text."""
        if req.mode == "tcping":
            tcp_res = await self._service.execute_tcping(
                req,
                default_tcp_port=opts.default_tcp_port,
                timeout_seconds=opts.timeout_seconds,
                block_local_ip=opts.block_local_ip,
                extra_blocked_cidrs=opts.extra_blocked_cidrs,
                allowed_targets=opts.allowed_targets,
                show_ip_location=opts.show_ip_location,
                ip_geo_provider=opts.ip_geo_provider,
                ip_geo_timeout=opts.ip_geo_timeout,
                geo_proxy=opts.geo_proxy,
                city_name_zh=opts.city_name_zh,
                default_dns_server=opts.default_dns_server,
                dns_timeout=opts.dns_timeout,
            )
            return format_tcping_result(
                tcp_res,
                use_markdown=opts.use_markdown,
                show_ip_location=opts.show_ip_location,
                show_ip_isp=opts.show_ip_isp,
                show_resolved_ip_list=opts.show_resolved_ip_list,
                show_per_packet_rtt=opts.show_per_packet_rtt,
            )

        if req.mode == "dns":
            dns_res = await self._service.execute_dns_lookup(
                req,
                block_local_ip=opts.block_local_ip,
                extra_blocked_cidrs=opts.extra_blocked_cidrs,
                allowed_targets=opts.allowed_targets,
                show_ip_location=opts.show_ip_location,
                ip_geo_provider=opts.ip_geo_provider,
                ip_geo_timeout=opts.ip_geo_timeout,
                geo_proxy=opts.geo_proxy,
                city_name_zh=opts.city_name_zh,
                default_dns_servers=opts.dns_only_default_servers,
                max_dns_servers=opts.max_dns_servers,
                dns_timeout=opts.dns_timeout,
            )
            return format_dns_result(
                dns_res,
                use_markdown=opts.use_markdown,
                show_ip_location=opts.show_ip_location,
                show_ip_isp=opts.show_ip_isp,
            )

        if req.mode == "mtr":
            mtr_res = await self._service.execute_mtr(
                req,
                timeout_seconds=min(opts.timeout_seconds, 2),
                default_max_hops=opts.mtr_default_hops,
                max_hops_limit=opts.mtr_max_hops,
                hide_private_mtr_hops=opts.hide_private_mtr_hops,
                block_local_ip=opts.block_local_ip,
                extra_blocked_cidrs=opts.extra_blocked_cidrs,
                allowed_targets=opts.allowed_targets,
                show_ip_location=opts.show_ip_location,
                ip_geo_provider=opts.ip_geo_provider,
                ip_geo_timeout=opts.ip_geo_timeout,
                geo_proxy=opts.geo_proxy,
                city_name_zh=opts.city_name_zh,
                mtr_backend=opts.mtr_backend,
                default_dns_server=opts.default_dns_server,
                dns_timeout=opts.dns_timeout,
            )
            return format_mtr_result(
                mtr_res,
                use_markdown=opts.use_markdown,
                show_ip_location=opts.show_ip_location,
                show_latency=opts.mtr_show_latency or req.full_output,
                show_loss=opts.mtr_show_loss or req.full_output,
                show_hop_isp=opts.mtr_show_hop_isp or req.full_output,
                show_hop_asn=opts.mtr_show_hop_asn or req.full_output,
                show_route_tag=opts.mtr_show_route_tag or req.full_output,
            )

        if req.mode in {"multiping", "mtcping", "cnping"}:
            is_cn_mode = req.mode == "cnping"
            mp_res = await self._service.execute_multiping(
                req,
                multiping_provider=opts.multiping_provider,
                default_nodes=0 if is_cn_mode else opts.multiping_default_nodes,
                max_nodes=opts.multiping_max_nodes,
                default_locations=(
                    opts.cn_default_locations
                    if is_cn_mode
                    else opts.multiping_default_locations
                ),
                default_tcp_port=opts.default_tcp_port,
                multiping_timeout=(
                    max(opts.multiping_timeout, 20)
                    if is_cn_mode
                    else opts.multiping_timeout
                ),
                block_local_ip=opts.block_local_ip,
                extra_blocked_cidrs=opts.extra_blocked_cidrs,
                allowed_targets=opts.allowed_targets,
                geo_proxy=opts.geo_proxy,
                globalping_token=opts.globalping_token,
            )
            return format_multiping_result(
                mp_res,
                use_markdown=opts.use_markdown,
                city_name_zh=opts.city_name_zh,
                show_carrier=True if (is_cn_mode or req.full_output) else opts.multiping_show_carrier,
                show_asn=opts.multiping_show_asn or req.full_output,
            )

        if req.mode in {"multimtr", "cnmtr"}:
            is_cn_mtr = req.mode == "cnmtr"
            mmtr_res = await self._service.execute_multimtr(
                req,
                default_nodes=3 if is_cn_mtr else opts.multimtr_default_nodes,
                max_nodes=min(6, opts.multiping_max_nodes),
                default_locations=(
                    opts.cn_default_locations
                    if is_cn_mtr
                    else opts.multiping_default_locations
                ),
                multiping_timeout=max(opts.multiping_timeout, 25),
                hide_private_mtr_hops=opts.hide_private_mtr_hops,
                block_local_ip=opts.block_local_ip,
                extra_blocked_cidrs=opts.extra_blocked_cidrs,
                allowed_targets=opts.allowed_targets,
                show_ip_location=opts.show_ip_location,
                ip_geo_provider=opts.ip_geo_provider,
                ip_geo_timeout=opts.ip_geo_timeout,
                geo_proxy=opts.geo_proxy,
                city_name_zh=opts.city_name_zh,
                globalping_token=opts.globalping_token,
            )
            return format_multimtr_result(
                mmtr_res,
                use_markdown=opts.use_markdown,
                city_name_zh=opts.city_name_zh,
                show_carrier=True if (is_cn_mtr or req.full_output) else opts.multiping_show_carrier,
                show_asn=opts.multiping_show_asn or req.full_output,
                show_ip_location=opts.show_ip_location,
                show_latency=opts.mtr_show_latency or req.full_output,
                show_loss=opts.mtr_show_loss or req.full_output,
                show_hop_isp=opts.mtr_show_hop_isp or req.full_output,
                show_hop_asn=opts.mtr_show_hop_asn or req.full_output,
                show_route_tag=opts.mtr_show_route_tag or req.full_output,
            )

        if req.mode == "http":
            http_res = await self._service.execute_http_probe(
                req,
                multiping_provider=opts.multiping_provider,
                default_nodes=opts.multiping_default_nodes,
                max_nodes=opts.multiping_max_nodes,
                default_locations=opts.multiping_default_locations,
                multiping_timeout=opts.multiping_timeout,
                block_local_ip=opts.block_local_ip,
                extra_blocked_cidrs=opts.extra_blocked_cidrs,
                allowed_targets=opts.allowed_targets,
                geo_proxy=opts.geo_proxy,
                globalping_token=opts.globalping_token,
            )
            return format_multihttp_result(
                http_res,
                use_markdown=opts.use_markdown,
                city_name_zh=opts.city_name_zh,
                show_carrier=opts.multiping_show_carrier or req.full_output,
                show_asn=opts.multiping_show_asn or req.full_output,
            )

        result = await self._service.execute_ping(
            req,
            timeout_seconds=opts.timeout_seconds,
            block_local_ip=opts.block_local_ip,
            extra_blocked_cidrs=opts.extra_blocked_cidrs,
            allowed_targets=opts.allowed_targets,
            show_ip_location=opts.show_ip_location,
            ip_geo_provider=opts.ip_geo_provider,
            ip_geo_timeout=opts.ip_geo_timeout,
            geo_proxy=opts.geo_proxy,
            city_name_zh=opts.city_name_zh,
            ping_backend=opts.ping_backend,
            default_dns_server=opts.default_dns_server,
            dns_timeout=opts.dns_timeout,
        )
        return format_ping_result(
            result,
            use_markdown=opts.use_markdown,
            show_ip_location=opts.show_ip_location,
            show_ip_isp=opts.show_ip_isp,
            show_resolved_ip_list=opts.show_resolved_ip_list,
            show_per_packet_rtt=opts.show_per_packet_rtt,
            tcping_cmd=self._get_primary_trigger("tcping"),
        )

    async def _handle_ping(
        self,
        event: AstrMessageEvent,
        raw_args: str,
        *,
        default_mode: PingMode = "ping",
    ):
        opts = self._read_runtime_options()
        primary_cmd = self._get_primary_trigger("ping")
        active_cmd = self._get_primary_trigger(default_mode) or primary_cmd

        req, err_msg = parse_ping_args(
            raw_args,
            default_count=opts.default_count,
            max_count=opts.max_count,
            allow_custom_dns=opts.allow_custom_dns_command,
            primary_cmd=active_cmd,
            default_mode=default_mode,
            max_hops_limit=opts.mtr_max_hops,
            max_nodes_limit=opts.multiping_max_nodes,
            mtr_default_count=opts.mtr_default_count,
        )
        if err_msg or req is None:
            yield self._make_text_result(
                event,
                err_msg or "参数解析失败，请发送 --help 查看用法。",
                use_markdown=opts.use_markdown,
            )
            return

        if req.help_requested:
            effective_default_nodes = (
                opts.multiping_default_nodes
                if opts.multiping_default_nodes > 0
                else (len(opts.multiping_default_locations) or 6)
            )
            help_text = format_help_message(
                primary_cmd,
                default_count=opts.default_count,
                max_count=opts.max_count,
                allow_custom_dns=opts.allow_custom_dns_command,
                default_dns_label=opts.default_dns_label,
                use_markdown=opts.use_markdown,
                mode=req.mode,
                detailed=req.help_detailed,
                mtr_cmd=self._get_primary_trigger("mtr"),
                dns_cmd=self._get_primary_trigger("dns"),
                tcping_cmd=self._get_primary_trigger("tcping"),
                multiping_cmd=self._get_primary_trigger("multiping"),
                mtcping_cmd=self._get_primary_trigger("mtcping"),
                cnping_cmd=self._get_primary_trigger("cnping"),
                multimtr_cmd=self._get_primary_trigger("multimtr"),
                cnmtr_cmd=self._get_primary_trigger("cnmtr"),
                http_cmd=self._get_primary_trigger("http"),
                default_tcp_port=opts.default_tcp_port,
                default_max_hops=opts.mtr_default_hops,
                default_nodes=effective_default_nodes,
            )
            yield self._make_text_result(event, help_text, use_markdown=opts.use_markdown)
            return

        user_key = self._get_user_key(event)
        is_heavy = req.mode in _HEAVY_MODES
        if is_heavy and user_key and user_key in self._active_users:
            yield self._make_text_result(
                event,
                "你有一项多节点/路由探测仍在进行中，请等待当前结果返回后再试。",
                use_markdown=opts.use_markdown,
            )
            return

        remaining_cd = self._check_user_cooldown(event, opts.command_cooldown_seconds)
        if remaining_cd > 0:
            yield self._make_text_result(
                event,
                f"请求过于频繁，请在 {remaining_cd:.1f} 秒后再试。",
                use_markdown=opts.use_markdown,
            )
            return

        if is_heavy and user_key:
            self._active_users.add(user_key)

        sem = self._heavy_semaphore if is_heavy else self._light_semaphore
        acquired = False
        task: asyncio.Task[str] | None = None
        try:
            try:
                await asyncio.wait_for(sem.acquire(), timeout=_QUEUE_WAIT_TIMEOUT_SECONDS)
                acquired = True
            except (asyncio.TimeoutError, TimeoutError):
                yield self._make_text_result(
                    event,
                    "当前正在执行的网络诊断任务较多，排队超时，请稍后再试。",
                    use_markdown=opts.use_markdown,
                )
                return

            task = asyncio.create_task(self._execute_request(req, opts))
            if is_heavy and _SLOW_NOTICE_DELAY_SECONDS > 0:
                done, _ = await asyncio.wait({task}, timeout=_SLOW_NOTICE_DELAY_SECONDS)
                if not done:
                    target_disp = f"{req.host}:{req.port}" if req.port is not None else req.host
                    yield self._make_text_result(
                        event,
                        f"正在探测 {target_disp}，请稍候…",
                        use_markdown=False,
                    )
            formatted = await task
        except Exception as exc:
            err_id = secrets.token_hex(3)
            logger.error(
                "执行网络诊断 (%s) 时发生未预期异常 [%s]: %s",
                req.mode,
                err_id,
                exc,
                exc_info=True,
            )
            yield self._make_text_result(
                event,
                f"执行网络诊断时出现内部错误（编号：{err_id}），请稍后重试或联系管理员查看日志。",
                use_markdown=opts.use_markdown,
            )
            return
        finally:
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except BaseException:
                    pass
            if is_heavy and user_key:
                self._active_users.discard(user_key)
            if acquired:
                sem.release()

        yield self._make_text_result(event, formatted, use_markdown=opts.use_markdown)

    async def _dispatch_command(
        self,
        event: AstrMessageEvent,
        args: GreedyStr = "",
        *,
        mode: PingMode,
    ):
        self._sync_command_filters()
        if not self._is_registered_command_allowed(event, mode=mode):
            return
        if not self._claim_event(event):
            return
        async for res in self._handle_ping(event, str(args or ""), default_mode=mode):
            yield res

    @filter.command("ping")
    async def ping_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """网络诊断主指令，支持 ICMP Ping、mtr、dns、tcp 与 multi 多节点模式（默认 /ping）。"""
        async for res in self._dispatch_command(event, args, mode="ping"):
            yield res

    @filter.command("mtr")
    async def mtr_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """MTR 路由追踪快捷指令（默认 /mtr，可在配置页修改或清空禁用）。"""
        async for res in self._dispatch_command(event, args, mode="mtr"):
            yield res

    @filter.command("dns")
    async def dns_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """仅 DNS 模式快捷指令，支持多次与多 DNS 服务器并发解析（默认 /dns）。"""
        async for res in self._dispatch_command(event, args, mode="dns"):
            yield res

    @filter.command("tcping", alias={"tcpping"})
    async def tcping_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """TCPing 端口握手测速快捷指令（默认 /tcping、/tcpping）。"""
        async for res in self._dispatch_command(event, args, mode="tcping"):
            yield res

    @filter.command("mping")
    async def multiping_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """公共 API 全球多节点 Ping / TCPing 快捷指令（默认 /mping）。"""
        async for res in self._dispatch_command(event, args, mode="multiping"):
            yield res

    @filter.command("mtcping", alias={"mtcpping"})
    async def mtcping_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """公共 API 全球多节点 TCPing 任意端口握手测速快捷指令（默认 /mtcping、/mtcpping）。"""
        async for res in self._dispatch_command(event, args, mode="mtcping"):
            yield res

    @filter.command("cnping")
    async def cnping_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """国内三区（华北/华东/华南）× 电信/联通/移动分运营商 Ping 快捷指令（默认 /cnping）。"""
        async for res in self._dispatch_command(event, args, mode="cnping"):
            yield res

    @filter.command("mmtr")
    async def multimtr_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """Globalping 全球多节点远程 MTR 快捷指令（默认 /mmtr）。"""
        async for res in self._dispatch_command(event, args, mode="multimtr"):
            yield res

    @filter.command("cnmtr")
    async def cnmtr_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """国内三区三网（电信/联通/移动）远程 MTR 快捷指令（默认 /cnmtr）。"""
        async for res in self._dispatch_command(event, args, mode="cnmtr"):
            yield res

    @filter.command("http")
    async def http_command(self, event: AstrMessageEvent, args: GreedyStr = ""):
        """公共 API 全球多节点 HTTP/HTTPS 测速快捷指令（默认 /http）。"""
        async for res in self._dispatch_command(event, args, mode="http"):
            yield res

    @_custom_filter_decorator(_DynamicWakeFilter)
    async def custom_wake_ping(self, event: AstrMessageEvent):
        """响应用户在配置中自定义的 Ping / MTR / DNS / TCPing / 多节点 / HTTP 触发词。"""
        matched = (
            event.get_extra("_ping_custom_trigger")
            if hasattr(event, "get_extra")
            else None
        )
        mode_raw = (
            event.get_extra("_ping_custom_mode")
            if hasattr(event, "get_extra")
            else "ping"
        )
        mode: PingMode = mode_raw if mode_raw in _ALL_MODES else "ping"
        if not isinstance(matched, str) or not matched:
            return
        if not self._claim_event(event):
            return
        raw_args = self._extract_custom_trigger_args(event, matched)
        async for res in self._handle_ping(event, raw_args, default_mode=mode):
            yield res
