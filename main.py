"""AstrBot local ping plugin with IPv4/IPv6 selection, local IP protection, IP geolocation, and Markdown output toggle."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import aiohttp
import astrbot.api.message_components as Comp
from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.star import Context, Star

try:
    from astrbot.core.star.filter.command import GreedyStr
except ImportError:  # pragma: no cover - fallback for legacy AstrBot versions
    GreedyStr = str  # type: ignore[misc, assignment]

from .ping_service import (
    PingService,
    format_help_message,
    format_ping_result,
    parse_ping_args,
    parse_trigger_list,
)

_DEFAULT_TRIGGERS = ("/ping",)
_MSG_ID_SUFFIX_RE = re.compile(r"\s*\[MSG_ID:[^\]]+\]\s*$")
_MAX_CONCURRENT_PINGS = 5
_ACTIVE_PLUGIN: "PingPlugin | None" = None

_BaseCustomFilter = getattr(filter, "CustomFilter", object)


def _custom_filter_decorator(filter_cls):
    deco = getattr(filter, "custom_filter", None)
    if callable(deco):
        return deco(filter_cls)
    return lambda fn: fn


class _DynamicWakeFilter(_BaseCustomFilter):
    """Match user-configured custom triggers without duplicating registered CommandFilter hits."""

    def filter(self, event: AstrMessageEvent, cfg: Any) -> bool:
        plugin = _ACTIVE_PLUGIN
        if plugin is None:
            return False
        if plugin._matches_registered_command(event, cfg):
            return False
        matched = plugin._match_custom_trigger(event, cfg)
        if not matched:
            return False
        if hasattr(event, "set_extra"):
            event.set_extra("_ping_custom_trigger", matched)
        return True


class PingPlugin(Star):
    """AstrBot 本地 Ping 插件：支持 /ping（可自定义触发词）、IPv4/IPv6、次数控制、本地 IP 拦截、IP 位置查询与 Markdown 输出开关。"""

    def __init__(self, context: Context, config: AstrBotConfig | dict | None = None):
        global _ACTIVE_PLUGIN
        super().__init__(context)
        self.config: dict[str, Any] = config if config is not None else {}
        self._session: aiohttp.ClientSession | None = None
        self._service = PingService(self._get_session)
        self._semaphore = asyncio.Semaphore(_MAX_CONCURRENT_PINGS)
        _ACTIVE_PLUGIN = self
        self._sync_command_filters()

    async def initialize(self) -> None:
        """Initialize shared aiohttp session and synchronize configured command triggers."""
        global _ACTIVE_PLUGIN
        _ACTIVE_PLUGIN = self
        await self._get_session()
        self._sync_command_filters()

    async def terminate(self) -> None:
        """Release HTTP resources cleanly when the plugin unloads or reloads."""
        global _ACTIVE_PLUGIN
        if _ACTIVE_PLUGIN is self:
            _ACTIVE_PLUGIN = None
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
    def _get_configured_triggers(self) -> list[str]:
        """Return configured trigger commands; defaults to ['/ping'] when unset."""
        if "trigger_commands" in self.config:
            triggers = parse_trigger_list(self.config.get("trigger_commands"))
            if triggers:
                return triggers
        return list(_DEFAULT_TRIGGERS)

    def _get_primary_trigger(self) -> str:
        triggers = self._get_configured_triggers()
        return triggers[0] if triggers else "/ping"

    def _use_markdown(self) -> bool:
        return bool(self.config.get("output_markdown", False))

    def _get_int_config(self, key: str, default: int, *, min_val: int, max_val: int) -> int:
        raw = self.config.get(key, default)
        try:
            value = int(raw)
        except (TypeError, ValueError):
            value = default
        return max(min_val, min(value, max_val))

    def _get_advanced_config(self) -> dict[str, Any]:
        adv = self.config.get("advanced")
        return adv if isinstance(adv, dict) else {}

    def _make_text_result(self, event: AstrMessageEvent, text: str):
        """Build a plain text result and align AstrBot's use_markdown flag with plugin config."""
        res = event.plain_result(text)
        if hasattr(res, "use_markdown"):
            res.use_markdown(self._use_markdown())
        return res

    # ------------------------------------------------------------------
    # Dynamic trigger synchronization & matching
    # ------------------------------------------------------------------
    def _get_wake_prefixes(self, event: AstrMessageEvent | None = None, cfg: Any = None) -> list[str]:
        try:
            if isinstance(cfg, dict):
                eff_cfg = cfg
            elif event is not None:
                eff_cfg = self.context.get_config(umo=event.unified_msg_origin)
            else:
                eff_cfg = self.context.get_config()
            prefixes = eff_cfg.get("wake_prefix", ["/"]) if isinstance(eff_cfg, dict) else ["/"]
            if isinstance(prefixes, list) and prefixes:
                return [str(p) for p in prefixes if isinstance(p, str)]
        except Exception:
            pass
        return ["/"]

    @staticmethod
    def _has_explicit_symbol(trigger: str) -> bool:
        if not trigger:
            return False
        first = trigger[0]
        last = trigger[-1]
        return (not first.isalnum() and first != "_") or last in {":", "："}

    @classmethod
    def _strip_leading_wake_prefix(cls, trigger: str, prefixes: list[str]) -> str | None:
        """Convert '/ping' -> 'ping' if it starts with an active AstrBot wake_prefix."""
        candidates = sorted({p for p in prefixes if p}, key=len, reverse=True)
        stripped = trigger.strip()
        for prefix in candidates:
            if stripped.startswith(prefix):
                rest = stripped[len(prefix) :].strip()
                return rest or None
        if not cls._has_explicit_symbol(stripped):
            return stripped
        return None

    def _get_bare_commands(self, prefixes: list[str] | None = None) -> list[str]:
        """Extract bare command names (without leading AstrBot wake_prefix) from configured triggers."""
        active_prefixes = prefixes if prefixes is not None else self._get_wake_prefixes()
        bare_cmds: list[str] = []
        for item in self._get_configured_triggers():
            bare = self._strip_leading_wake_prefix(item, active_prefixes)
            if bare and not any(ch.isspace() for ch in bare) and bare not in bare_cmds:
                bare_cmds.append(bare)
        return bare_cmds

    def _sync_command_filters(self) -> None:
        """Synchronize configured command triggers onto AstrBot's CommandFilter descriptors."""
        try:
            from astrbot.core.star.filter.command import CommandFilter
            from astrbot.core.star.star_handler import star_handlers_registry
        except Exception:
            return

        bare_cmds = self._get_bare_commands()

        for handler in star_handlers_registry:
            if getattr(handler, "handler_module_path", None) != self.__module__:
                continue
            if getattr(handler, "handler_name", "") != "ping_command":
                continue
            for flt in getattr(handler, "event_filters", []) or []:
                if isinstance(flt, CommandFilter):
                    if not bare_cmds:
                        handler.enabled = False
                    else:
                        handler.enabled = True
                        flt.command_name = bare_cmds[0]
                        flt.alias = set(bare_cmds[1:])
                        flt._cmpl_cmd_names = None

    def _is_registered_command_allowed(self, event: AstrMessageEvent) -> bool:
        """Verify an invocation routed via CommandFilter is still enabled in trigger_commands."""
        if self._match_custom_trigger(event):
            return True
        msg_str = re.sub(r"\s+", " ", (event.get_message_str() or "").strip())
        if not msg_str:
            return False
        prefixes = self._get_wake_prefixes(event)
        for bare in self._get_bare_commands(prefixes):
            if self._match_trigger_prefix(msg_str, bare):
                return True
        return False

    def _matches_registered_command(self, event: AstrMessageEvent, cfg: Any = None) -> bool:
        """Return True if our CommandFilter handler already matches this event."""
        if not getattr(event, "is_at_or_wake_command", False):
            return False
        try:
            from astrbot.core.star.filter.command import CommandFilter
            from astrbot.core.star.star_handler import star_handlers_registry
        except Exception:
            return False

        msg_str = re.sub(r"\s+", " ", (event.get_message_str() or "").strip())
        if not msg_str:
            return False

        for handler in star_handlers_registry:
            if getattr(handler, "handler_module_path", None) != self.__module__:
                continue
            if not getattr(handler, "enabled", True):
                continue
            if getattr(handler, "handler_name", "") != "ping_command":
                continue
            for flt in getattr(handler, "event_filters", []) or []:
                if isinstance(flt, CommandFilter):
                    if not flt.custom_filter_ok(event, cfg):
                        continue
                    for full_cmd in flt.get_complete_command_names():
                        if msg_str == full_cmd or msg_str.startswith(f"{full_cmd} "):
                            return True
        return False

    @staticmethod
    def _match_trigger_prefix(text: str, trigger: str) -> bool:
        if not text or not trigger or len(text) < len(trigger):
            return False
        if text[: len(trigger)].lower() != trigger.lower():
            return False
        rest = text[len(trigger) :]
        if not rest:
            return True
        if trigger[-1] in {":", "："}:
            return True
        return rest[0].isspace()

    @staticmethod
    def _get_raw_plain_text(event: AstrMessageEvent) -> str:
        plain_parts: list[str] = []
        try:
            for seg in event.get_messages():
                if isinstance(seg, Comp.Plain) and getattr(seg, "text", None):
                    plain_parts.append(seg.text)
        except Exception:
            pass
        raw_msg = "".join(plain_parts) if plain_parts else (event.get_message_str() or "")
        return _MSG_ID_SUFFIX_RE.sub("", raw_msg).lstrip()

    def _match_custom_trigger(self, event: AstrMessageEvent, cfg: Any = None) -> str | None:
        """Check whether an incoming message matches any configured trigger command."""
        triggers = sorted(self._get_configured_triggers(), key=len, reverse=True)
        if not triggers:
            return None

        raw_plain = self._get_raw_plain_text(event)
        msg_str = (event.get_message_str() or "").strip()
        consumed_prefix = (
            event.get_extra("_consumed_wake_prefix", "")
            if hasattr(event, "get_extra")
            else ""
        ) or ""
        reconstructed = (
            f"{consumed_prefix}{msg_str}" if consumed_prefix and msg_str else msg_str
        )
        is_wake_cmd = bool(getattr(event, "is_at_or_wake_command", False))
        prefixes = self._get_wake_prefixes(event, cfg)

        for trig in triggers:
            if self._has_explicit_symbol(trig):
                if self._match_trigger_prefix(raw_plain, trig) or self._match_trigger_prefix(
                    reconstructed, trig
                ):
                    return trig
            elif is_wake_cmd:
                if self._match_trigger_prefix(msg_str, trig):
                    return trig
                for prefix in sorted(prefixes, key=len, reverse=True):
                    if prefix and raw_plain.startswith(prefix):
                        tail = raw_plain[len(prefix) :].lstrip()
                        if self._match_trigger_prefix(tail, trig):
                            return trig
                        break
        return None

    def _extract_custom_trigger_args(self, event: AstrMessageEvent, matched_trigger: str) -> str:
        """Strip the matched custom trigger prefix and return the remaining arguments."""
        raw_plain = self._get_raw_plain_text(event)
        if self._has_explicit_symbol(matched_trigger):
            if self._match_trigger_prefix(raw_plain, matched_trigger):
                return raw_plain[len(matched_trigger) :].strip()
            msg_str = (event.get_message_str() or "").strip()
            consumed_prefix = (
                event.get_extra("_consumed_wake_prefix", "")
                if hasattr(event, "get_extra")
                else ""
            ) or ""
            reconstructed = (
                f"{consumed_prefix}{msg_str}" if consumed_prefix and msg_str else msg_str
            )
            if self._match_trigger_prefix(reconstructed, matched_trigger):
                return reconstructed[len(matched_trigger) :].strip()
            return ""

        msg_str = (event.get_message_str() or "").strip()
        if self._match_trigger_prefix(msg_str, matched_trigger):
            return msg_str[len(matched_trigger) :].strip()
        for prefix in sorted(self._get_wake_prefixes(event), key=len, reverse=True):
            if prefix and raw_plain.startswith(prefix):
                tail = raw_plain[len(prefix) :].lstrip()
                if self._match_trigger_prefix(tail, matched_trigger):
                    return tail[len(matched_trigger) :].strip()
                break
        return ""

    # ------------------------------------------------------------------
    # Core execution handler
    # ------------------------------------------------------------------
    async def _handle_ping(self, event: AstrMessageEvent, raw_args: str):
        """Parse arguments, execute ping safely, and yield formatted response."""
        use_md = self._use_markdown()
        max_count = self._get_int_config("max_count", 10, min_val=1, max_val=20)
        default_count = self._get_int_config("default_count", 4, min_val=1, max_val=max_count)
        timeout_seconds = self._get_int_config("timeout_seconds", 3, min_val=1, max_val=10)
        block_local_ip = bool(self.config.get("block_local_ip", True))
        show_ip_location = bool(self.config.get("show_ip_location", True))
        ip_geo_provider = str(self.config.get("ip_geo_provider") or "auto").strip()

        adv = self._get_advanced_config()
        extra_blocked = parse_trigger_list(adv.get("extra_blocked_cidrs"))
        allowed_targets = parse_trigger_list(adv.get("allowed_targets"))
        show_resolved_list = bool(adv.get("show_resolved_ip_list", False))
        show_per_packet_rtt = bool(adv.get("show_per_packet_rtt", False))
        try:
            ip_geo_timeout = max(1, min(int(adv.get("ip_geo_timeout", 4)), 10))
        except (TypeError, ValueError):
            ip_geo_timeout = 4
        geo_proxy = str(adv.get("geo_proxy") or "").strip()
        ping_backend = str(adv.get("ping_backend") or "auto").strip().lower()
        if ping_backend not in {"auto", "builtin", "system"}:
            ping_backend = "auto"

        req, err_msg = parse_ping_args(
            raw_args,
            default_count=default_count,
            max_count=max_count,
        )
        if err_msg or req is None:
            yield self._make_text_result(event, err_msg or "参数解析失败，请发送 --help 查看用法。")
            return

        if req.help_requested:
            help_text = format_help_message(
                self._get_primary_trigger(),
                default_count=default_count,
                max_count=max_count,
                use_markdown=use_md,
            )
            yield self._make_text_result(event, help_text)
            return

        try:
            async with self._semaphore:
                result = await self._service.execute_ping(
                    req,
                    timeout_seconds=timeout_seconds,
                    block_local_ip=block_local_ip,
                    extra_blocked_cidrs=extra_blocked,
                    allowed_targets=allowed_targets,
                    show_ip_location=show_ip_location,
                    ip_geo_provider=ip_geo_provider,
                    ip_geo_timeout=ip_geo_timeout,
                    geo_proxy=geo_proxy,
                    ping_backend=ping_backend,  # type: ignore[arg-type]
                )
        except Exception as exc:
            logger.error("执行 Ping 时发生未预期异常: %s", exc)
            yield self._make_text_result(event, f"Ping 执行异常：{exc}")
            return

        formatted = format_ping_result(
            result,
            use_markdown=use_md,
            show_ip_location=show_ip_location,
            show_resolved_ip_list=show_resolved_list,
            show_per_packet_rtt=show_per_packet_rtt,
        )
        yield self._make_text_result(event, formatted)

    @filter.command("ping")
    async def ping_command(self, event: AstrMessageEvent, args: GreedyStr):
        """本地 Ping 测速指令，支持 -4/-6 与 -c 次数参数（默认 /ping，可在配置中修改）。"""
        # Re-sync filters in case trigger_commands was edited without a full plugin reload
        self._sync_command_filters()
        if not self._is_registered_command_allowed(event):
            return
        async for res in self._handle_ping(event, str(args or "")):
            yield res

    @_custom_filter_decorator(_DynamicWakeFilter)
    async def custom_wake_ping(self, event: AstrMessageEvent):
        """响应用户在配置中自定义的 Ping 触发词（如 /p、!ping、/测速 等）。"""
        matched = (
            event.get_extra("_ping_custom_trigger")
            if hasattr(event, "get_extra")
            else None
        )
        if not isinstance(matched, str) or not matched:
            return
        raw_args = self._extract_custom_trigger_args(event, matched)
        async for res in self._handle_ping(event, raw_args):
            yield res
