"""Clean, single-source command trigger router for AstrBot dynamic & standard commands."""

from __future__ import annotations

import re
from typing import Any

import astrbot.api.message_components as Comp
from astrbot.api.event import AstrMessageEvent

from .ping_service import PingMode, parse_trigger_list

_MSG_ID_SUFFIX_RE = re.compile(r"\s*\[MSG_ID:[^\]]+\]\s*$")

DEFAULT_TRIGGERS: tuple[str, ...] = ("/ping",)
DEFAULT_MODE_TRIGGERS: dict[PingMode, tuple[str, ...]] = {
    "ping": DEFAULT_TRIGGERS,
    "mtr": ("/mtr",),
    "dns": ("/dns",),
    "tcping": ("/tcping", "/tcpping"),
    "multiping": ("/mping",),
    "mtcping": ("/mtcping", "/mtcpping"),
    "cnping": ("/cnping",),
    "multimtr": ("/mmtr",),
    "cnmtr": ("/cnmtr",),
    "http": ("/http",),
}
MODE_CONFIG_KEYS: dict[PingMode, str] = {
    "ping": "trigger_commands",
    "mtr": "mtr_commands",
    "dns": "dns_commands",
    "tcping": "tcping_commands",
    "multiping": "multiping_commands",
    "mtcping": "mtcping_commands",
    "cnping": "cnping_commands",
    "multimtr": "mmtr_commands",
    "cnmtr": "cnmtr_commands",
    "http": "http_commands",
}
HANDLER_TO_MODE: dict[str, PingMode] = {
    "ping_command": "ping",
    "mtr_command": "mtr",
    "dns_command": "dns",
    "tcping_command": "tcping",
    "multiping_command": "multiping",
    "mtcping_command": "mtcping",
    "cnping_command": "cnping",
    "multimtr_command": "multimtr",
    "cnmtr_command": "cnmtr",
    "http_command": "http",
}
ALL_MODES: tuple[PingMode, ...] = tuple(DEFAULT_MODE_TRIGGERS.keys())


class TriggerRouter:
    """Resolve, synchronize, and match configured triggers cleanly without double-firing.

    Design rules:
    1. Triggers starting with `/` or any active AstrBot `wake_prefix` (or bare words without
       leading/trailing symbols) are standard wake commands: they respect AstrBot's
       `is_at_or_wake_command` and synchronize onto `@filter.command` descriptors.
    2. Only explicit non-`/` custom symbol triggers (e.g. `!p`, `#ping`, `ping:`, `测速：`)
       match directly without requiring `is_at_or_wake_command`.
    3. All AstrBot internal registry reflection is strictly guarded so framework updates
       can never crash message processing; config edits hot-sync automatically on next event.
    """

    def __init__(self, plugin: Any) -> None:
        self._plugin = plugin
        self._last_synced_cmds: dict[str, tuple[str, ...]] | None = None

    def get_configured_triggers(self, mode: PingMode = "ping") -> list[str]:
        cfg_key = MODE_CONFIG_KEYS[mode]
        config = getattr(self._plugin, "config", None) or {}
        defaults = list(DEFAULT_MODE_TRIGGERS[mode])
        shortcuts = config.get("shortcuts")
        has_shortcut = mode != "ping" and isinstance(shortcuts, dict) and cfg_key in shortcuts
        has_legacy = cfg_key in config

        if has_shortcut:
            sc_val = parse_trigger_list(shortcuts.get(cfg_key))
            # If AstrBot auto-filled schema defaults into `shortcuts` while the user had a custom
            # legacy top-level override (e.g. disabled `[]` or renamed), preserve the legacy value.
            if has_legacy and sc_val == defaults:
                legacy_val = parse_trigger_list(config.get(cfg_key))
                if legacy_val != defaults:
                    return legacy_val
            return sc_val
        if has_legacy:
            triggers = parse_trigger_list(config.get(cfg_key))
            if triggers or mode != "ping":
                return triggers
        return defaults

    def get_primary_trigger(self, mode: PingMode = "ping") -> str:
        triggers = self.get_configured_triggers(mode)
        if triggers:
            return triggers[0]
        return "/ping" if mode == "ping" else ""

    def get_wake_prefixes(
        self,
        event: AstrMessageEvent | None = None,
        cfg: Any = None,
    ) -> list[str]:
        try:
            eff_cfg = (
                cfg
                if isinstance(cfg, dict)
                else (
                    self._plugin.context.get_config(umo=event.unified_msg_origin)
                    if event is not None
                    else self._plugin.context.get_config()
                )
            )
            prefixes = eff_cfg.get("wake_prefix", ["/"]) if isinstance(eff_cfg, dict) else ["/"]
            if isinstance(prefixes, list) and prefixes:
                cleaned = [str(p) for p in prefixes if isinstance(p, str)]
                if cleaned:
                    return cleaned
        except Exception:
            pass
        return ["/"]

    @staticmethod
    def has_explicit_symbol(trigger: str) -> bool:
        if not trigger:
            return False
        first = trigger[0]
        last = trigger[-1]
        return (not first.isalnum() and first not in {"_"}) or last in {":", "："}

    @classmethod
    def is_direct_symbol_trigger(cls, trigger: str, prefixes: list[str]) -> bool:
        """Return True only for custom symbol triggers that intentionally bypass wake_prefix.

        Leading `/` or any active global wake_prefix is treated as AstrBot's standard command
        prefix (never hijacks group chats when global wake_prefix was changed to something else).
        """
        stripped = trigger.strip()
        if not stripped:
            return False
        if stripped.startswith("/"):
            return False
        for p in sorted({x for x in prefixes if x}, key=len, reverse=True):
            if stripped.startswith(p):
                return False
        if stripped[-1] in {":", "："}:
            return True
        first = stripped[0]
        return not first.isalnum() and first not in {"_"}

    @classmethod
    def strip_to_bare_command(cls, trigger: str, prefixes: list[str]) -> str | None:
        """Convert a standard wake-prefix trigger into its bare AstrBot command name."""
        stripped = trigger.strip()
        if not stripped or cls.is_direct_symbol_trigger(stripped, prefixes):
            return None
        candidates = sorted({p for p in prefixes if p} | {"/"}, key=len, reverse=True)
        for prefix in candidates:
            if stripped.startswith(prefix):
                rest = stripped[len(prefix) :].strip()
                return rest or None
        if not cls.has_explicit_symbol(stripped):
            return stripped
        return None

    def get_bare_commands(
        self,
        prefixes: list[str] | None = None,
        *,
        mode: PingMode = "ping",
    ) -> list[str]:
        active_prefixes = prefixes if prefixes is not None else self.get_wake_prefixes()
        bare_cmds: list[str] = []
        for item in self.get_configured_triggers(mode):
            bare = self.strip_to_bare_command(item, active_prefixes)
            if bare and not any(ch.isspace() for ch in bare) and bare not in bare_cmds:
                bare_cmds.append(bare)
        return bare_cmds

    def sync_command_filters(self, *, force: bool = False) -> None:
        """Synchronize configured bare commands onto AstrBot's CommandFilter descriptors safely."""
        prefixes = self.get_wake_prefixes()
        cmd_map = {
            handler_name: tuple(self.get_bare_commands(prefixes=prefixes, mode=mode))
            for handler_name, mode in HANDLER_TO_MODE.items()
        }
        if not force and cmd_map == self._last_synced_cmds:
            return

        try:
            from astrbot.core.star.filter.command import CommandFilter
            from astrbot.core.star.star_handler import star_handlers_registry

            module_path = getattr(self._plugin, "__module__", None)
            for handler in star_handlers_registry:
                if getattr(handler, "handler_module_path", None) != module_path:
                    continue
                handler_name = getattr(handler, "handler_name", "")
                if handler_name not in cmd_map:
                    continue
                bare_cmds = list(cmd_map[handler_name])
                for flt in getattr(handler, "event_filters", []) or []:
                    if isinstance(flt, CommandFilter):
                        if not bare_cmds:
                            handler.enabled = False
                        else:
                            handler.enabled = True
                            flt.command_name = bare_cmds[0]
                            flt.alias = set(bare_cmds[1:])
                            if hasattr(flt, "_cmpl_cmd_names"):
                                flt._cmpl_cmd_names = None
        except Exception:
            # Never break execution if AstrBot internals are absent or refactored.
            return
        self._last_synced_cmds = cmd_map

    @staticmethod
    def match_trigger_prefix(text: str, trigger: str) -> bool:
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
    def get_raw_plain_text(event: AstrMessageEvent) -> str:
        plain_parts: list[str] = []
        try:
            for seg in event.get_messages():
                if isinstance(seg, Comp.Plain) and getattr(seg, "text", None):
                    plain_parts.append(seg.text)
        except Exception:
            pass
        raw_msg = "".join(plain_parts) if plain_parts else (event.get_message_str() or "")
        return _MSG_ID_SUFFIX_RE.sub("", raw_msg).lstrip()

    def matches_registered_command(self, event: AstrMessageEvent, cfg: Any = None) -> bool:
        """Return True if an enabled @filter.command on this plugin will handle this event."""
        if not getattr(event, "is_at_or_wake_command", False):
            return False
        try:
            from astrbot.core.star.filter.command import CommandFilter
            from astrbot.core.star.star_handler import star_handlers_registry

            msg_str = re.sub(r"\s+", " ", (event.get_message_str() or "").strip())
            if not msg_str:
                return False
            msg_low = msg_str.lower()
            module_path = getattr(self._plugin, "__module__", None)

            for handler in star_handlers_registry:
                if getattr(handler, "handler_module_path", None) != module_path:
                    continue
                if not getattr(handler, "enabled", True):
                    continue
                if getattr(handler, "handler_name", "") not in HANDLER_TO_MODE:
                    continue
                for flt in getattr(handler, "event_filters", []) or []:
                    if isinstance(flt, CommandFilter):
                        custom_ok = getattr(flt, "custom_filter_ok", None)
                        if callable(custom_ok) and not custom_ok(event, cfg):
                            continue
                        get_names = getattr(flt, "get_complete_command_names", None)
                        if not callable(get_names):
                            continue
                        for full_cmd in get_names():
                            cmd_low = str(full_cmd).lower()
                            if msg_low == cmd_low or msg_low.startswith(f"{cmd_low} "):
                                return True
        except Exception:
            return False
        return False

    def is_registered_command_allowed(
        self,
        event: AstrMessageEvent,
        *,
        mode: PingMode = "ping",
    ) -> bool:
        """Verify that a registered @filter.command invocation matches currently active config."""
        matched = self.match_custom_trigger_with_mode(event, only_mode=mode)
        if matched is not None:
            return True
        msg_str = re.sub(r"\s+", " ", (event.get_message_str() or "").strip())
        if not msg_str:
            return False
        prefixes = self.get_wake_prefixes(event)
        return any(
            self.match_trigger_prefix(msg_str, bare)
            for bare in self.get_bare_commands(prefixes, mode=mode)
        )

    def match_custom_trigger_with_mode(
        self,
        event: AstrMessageEvent,
        cfg: Any = None,
        *,
        only_mode: PingMode | None = None,
    ) -> tuple[PingMode, str] | None:
        """Match configured triggers and return (mode, matched_trigger_text) or None."""
        modes: tuple[PingMode, ...] = (only_mode,) if only_mode is not None else ALL_MODES
        pairs: list[tuple[PingMode, str]] = []
        for mode in modes:
            for trig in self.get_configured_triggers(mode):
                pairs.append((mode, trig))
        if not pairs:
            return None
        raw_plain = self.get_raw_plain_text(event)
        msg_str = (event.get_message_str() or "").strip()
        consumed_prefix = (
            event.get_extra("_consumed_wake_prefix", "")
            if hasattr(event, "get_extra")
            else ""
        ) or ""
        reconstructed = f"{consumed_prefix}{msg_str}" if consumed_prefix and msg_str else msg_str
        is_wake_cmd = bool(getattr(event, "is_at_or_wake_command", False))
        prefixes = self.get_wake_prefixes(event, cfg)
        sorted_prefixes = sorted({p for p in prefixes if p}, key=len, reverse=True)

        # Sort by effective matching token length (bare name for wake commands, raw trigger for direct symbols)
        pairs.sort(
            key=lambda pair: len(
                pair[1]
                if self.is_direct_symbol_trigger(pair[1], prefixes)
                else (self.strip_to_bare_command(pair[1], prefixes) or pair[1])
            ),
            reverse=True,
        )

        for mode, trig in pairs:
            if self.is_direct_symbol_trigger(trig, prefixes):
                if self.match_trigger_prefix(raw_plain, trig) or self.match_trigger_prefix(
                    reconstructed, trig
                ):
                    return mode, trig
                continue

            if not is_wake_cmd:
                continue

            bare = self.strip_to_bare_command(trig, prefixes)
            if not bare:
                continue
            if self.match_trigger_prefix(msg_str, bare):
                return mode, bare
            # Handle platforms/cases where wake_prefix wasn't stripped from raw_plain or msg_str
            for candidate_text in (msg_str, raw_plain, reconstructed):
                for prefix in sorted_prefixes:
                    if candidate_text.startswith(prefix):
                        tail = candidate_text[len(prefix) :].lstrip()
                        if self.match_trigger_prefix(tail, bare):
                            return mode, f"{prefix}{bare}"
                        break
        return None

    def extract_trigger_args(
        self,
        event: AstrMessageEvent,
        matched_trigger: str,
        cfg: Any = None,
    ) -> str:
        """Extract command argument tail following the matched trigger string."""
        raw_plain = self.get_raw_plain_text(event)
        msg_str = (event.get_message_str() or "").strip()
        consumed_prefix = (
            event.get_extra("_consumed_wake_prefix", "")
            if hasattr(event, "get_extra")
            else ""
        ) or ""
        reconstructed = f"{consumed_prefix}{msg_str}" if consumed_prefix and msg_str else msg_str
        prefixes = self.get_wake_prefixes(event, cfg)

        if self.is_direct_symbol_trigger(matched_trigger, prefixes):
            for text in (raw_plain, reconstructed):
                if self.match_trigger_prefix(text, matched_trigger):
                    return text[len(matched_trigger) :].strip()
            return ""

        for text in (msg_str, raw_plain, reconstructed):
            if self.match_trigger_prefix(text, matched_trigger):
                return text[len(matched_trigger) :].strip()

        bare = self.strip_to_bare_command(matched_trigger, prefixes) or matched_trigger
        if self.match_trigger_prefix(msg_str, bare):
            return msg_str[len(bare) :].strip()
        for prefix in sorted({p for p in prefixes if p}, key=len, reverse=True):
            if raw_plain.startswith(prefix):
                tail = raw_plain[len(prefix) :].lstrip()
                if self.match_trigger_prefix(tail, bare):
                    return tail[len(bare) :].strip()
                break
        return ""
