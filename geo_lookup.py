"""Async IP geolocation lookup with multi-provider fallback, total timeout cap, and TTL cache."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
import time
from typing import Any

import aiohttp

from .security import is_public_routable_ip

_GEO_CACHE_TTL_SECONDS = 600.0
_GEO_CACHE_MAX_SIZE = 256


@dataclass
class IpGeoInfo:
    """Resolved IP geolocation and ISP metadata."""

    location: str = ""
    isp: str = ""
    asn: str = ""
    provider: str = ""

    def format_summary(self, *, use_markdown: bool = False) -> str:
        """Render a concise single-line geolocation description."""
        parts: list[str] = []
        if self.location:
            parts.append(self.location)
        net_parts: list[str] = []
        if self.isp:
            net_parts.append(self.isp)
        if self.asn and self.asn not in self.isp:
            net_parts.append(f"`{self.asn}`" if use_markdown else self.asn)
        if net_parts:
            parts.append(
                f"{net_parts[0]} ({net_parts[1]})" if len(net_parts) == 2 else net_parts[0]
            )
        sep = " · " if use_markdown else " | "
        return sep.join(parts) if parts else "未知"


def _join_unique_geo(*parts: Any) -> str:
    """Join country/region/city strings while removing empty or duplicate segments."""
    cleaned: list[str] = []
    for part in parts:
        val = str(part or "").strip()
        if val and val not in cleaned:
            cleaned.append(val)
    return " ".join(cleaned)


class GeoLookupService:
    """Multi-provider IP geolocation client with bounded LRU+TTL cache."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter
        self._cache: OrderedDict[str, tuple[float, IpGeoInfo]] = OrderedDict()

    async def lookup(
        self,
        ip_str: str,
        *,
        provider: str = "auto",
        timeout_seconds: int = 4,
        proxy: str = "",
    ) -> tuple[IpGeoInfo | None, bool]:
        """Query geolocation/ISP info with total time budget so fallback never stalls."""
        if not is_public_routable_ip(ip_str):
            return IpGeoInfo(location="本地/内网地址", provider="local"), False

        now = time.monotonic()
        cached = self._cache.get(ip_str)
        if cached is not None:
            expires_at, info = cached
            if expires_at > now:
                self._cache.move_to_end(ip_str)
                return info, False
            self._cache.pop(ip_str, None)

        provider_norm = (provider or "auto").strip().lower()
        chain = (
            (provider_norm,)
            if provider_norm in {"ip-api", "ipwho", "ipinfo"}
            else ("ip-api", "ipwho", "ipinfo")
        )

        session = await self._get_session()
        per_req = max(1, int(timeout_seconds))
        total_deadline = time.monotonic() + max(per_req * 1.5, float(per_req) + 2.0)
        proxy_arg = proxy.strip() or None

        for name in chain:
            remaining = total_deadline - time.monotonic()
            if remaining <= 0.3:
                break
            req_timeout = aiohttp.ClientTimeout(total=min(float(per_req), remaining))
            info = await self._query_single_provider(
                session,
                name,
                ip_str,
                timeout=req_timeout,
                proxy=proxy_arg,
            )
            if info is not None:
                self._store_cache(ip_str, info)
                return info, False

        return None, True

    def _store_cache(self, ip_str: str, info: IpGeoInfo) -> None:
        self._cache[ip_str] = (time.monotonic() + _GEO_CACHE_TTL_SECONDS, info)
        self._cache.move_to_end(ip_str)
        while len(self._cache) > _GEO_CACHE_MAX_SIZE:
            self._cache.popitem(last=False)

    async def _query_single_provider(
        self,
        session: aiohttp.ClientSession,
        provider: str,
        ip_str: str,
        *,
        timeout: aiohttp.ClientTimeout,
        proxy: str | None,
    ) -> IpGeoInfo | None:
        try:
            if provider == "ip-api":
                url = (
                    f"http://ip-api.com/json/{ip_str}"
                    "?lang=zh-CN&fields=status,country,regionName,city,isp,org,as"
                )
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or data.get("status") != "success":
                    return None
                location = _join_unique_geo(data.get("country"), data.get("regionName"), data.get("city"))
                isp = str(data.get("isp") or data.get("org") or "").strip()
                as_raw = str(data.get("as") or "").strip()
                asn = as_raw.split(" ", 1)[0] if as_raw.upper().startswith("AS") else ""
                if not location and not isp:
                    return None
                return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ip-api")

            if provider == "ipwho":
                url = f"https://ipwho.is/{ip_str}"
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or not data.get("success"):
                    return None
                location = _join_unique_geo(data.get("country"), data.get("region"), data.get("city"))
                conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
                isp = str(conn.get("isp") or conn.get("org") or "").strip()
                asn_val = conn.get("asn")
                asn = f"AS{asn_val}" if asn_val else ""
                if not location and not isp:
                    return None
                return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ipwho")

            if provider == "ipinfo":
                url = f"https://ipinfo.io/{ip_str}/json"
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or data.get("bogon") or data.get("error"):
                    return None
                location = _join_unique_geo(data.get("country"), data.get("region"), data.get("city"))
                org_raw = str(data.get("org") or "").strip()
                asn = ""
                isp = org_raw
                if org_raw.upper().startswith("AS"):
                    parts = org_raw.split(" ", 1)
                    asn = parts[0]
                    isp = parts[1].strip() if len(parts) > 1 else ""
                if not location and not isp and not asn:
                    return None
                return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ipinfo")
        except Exception:
            return None
        return None
