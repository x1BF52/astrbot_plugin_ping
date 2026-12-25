"""Async IP geolocation lookup with multi-provider fallback, batch lookup, total timeout cap, and TTL cache."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
import time
from typing import Any

import aiohttp

from .localization import localize_city, localize_country, localize_region
from .route_classifier import normalize_asn
from .security import is_public_routable_ip

_GEO_CACHE_TTL_SECONDS = 600.0
_GEO_FAIL_CACHE_TTL_SECONDS = 30.0
_GEO_CACHE_MAX_SIZE = 256


@dataclass
class IpGeoInfo:
    """Resolved IP geolocation and ISP metadata."""

    location: str = ""
    isp: str = ""
    asn: str = ""
    provider: str = ""

    def format_summary(
        self,
        *,
        use_markdown: bool = False,
        show_isp: bool = True,
        show_asn: bool | None = None,
    ) -> str:
        """Render a concise single-line geolocation description (ISP and ASN independently optional)."""
        include_asn = show_isp if show_asn is None else show_asn
        parts: list[str] = []
        if self.location:
            parts.append(self.location)
        net_parts: list[str] = []
        if show_isp and self.isp:
            net_parts.append(self.isp)
        if include_asn and self.asn:
            asn_text = normalize_asn(self.asn) or self.asn
            if asn_text and (not show_isp or asn_text not in self.isp):
                net_parts.append(f"`{asn_text}`" if use_markdown else asn_text)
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
        if not val:
            continue
        norm = val[:-1] if val.endswith("市") and len(val) > 2 else val
        replaced = False
        already_exists = False
        for i, existing in enumerate(cleaned):
            existing_norm = existing[:-1] if existing.endswith("市") and len(existing) > 2 else existing
            if existing == val or existing_norm == norm:
                # Prefer the more concise form (e.g. "北京" over "北京市")
                if len(val) < len(existing):
                    cleaned[i] = val
                replaced = True
                already_exists = True
                break
        if not already_exists and not replaced:
            cleaned.append(val)
    return " ".join(cleaned)


class GeoLookupService:
    """Multi-provider IP geolocation client with bounded LRU+TTL cache."""

    def __init__(
        self,
        session_getter: Callable[[], Awaitable[aiohttp.ClientSession]],
    ) -> None:
        self._get_session = session_getter
        self._cache: OrderedDict[str, tuple[float, IpGeoInfo | None]] = OrderedDict()
        self._inflight: dict[str, asyncio.Future[tuple[IpGeoInfo | None, bool]]] = {}

    async def lookup(
        self,
        ip_str: str,
        *,
        provider: str = "auto",
        timeout_seconds: int = 4,
        proxy: str = "",
        city_name_zh: bool = True,
    ) -> tuple[IpGeoInfo | None, bool]:
        """Query geolocation/ISP info with in-flight deduplication, negative cache, and time budget."""
        if not is_public_routable_ip(ip_str):
            return IpGeoInfo(location="本地/内网地址", provider="local"), False

        provider_norm = (provider or "auto").strip().lower()
        cache_key = self._cache_key(ip_str, provider=provider_norm, city_name_zh=city_name_zh)
        now = time.monotonic()
        cached = self._cache.get(cache_key)
        if cached is not None:
            expires_at, info = cached
            if expires_at > now:
                self._cache.move_to_end(cache_key)
                return info, info is None
            self._cache.pop(cache_key, None)

        existing_fut = self._inflight.get(cache_key)
        if existing_fut is not None and not existing_fut.done():
            return await asyncio.shield(existing_fut)

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[IpGeoInfo | None, bool]] = loop.create_future()
        self._inflight[cache_key] = fut

        chain = (
            (provider_norm,)
            if provider_norm in {"ip-api", "ipwho", "ipinfo"}
            else ("ip-api", "ipwho", "ipinfo")
        )

        try:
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
                    city_name_zh=city_name_zh,
                )
                if info is not None:
                    self._store_cache(cache_key, info)
                    result_pair: tuple[IpGeoInfo | None, bool] = (info, False)
                    if not fut.done():
                        fut.set_result(result_pair)
                    return result_pair

            self._store_cache(cache_key, None, ttl=_GEO_FAIL_CACHE_TTL_SECONDS)
            fail_pair: tuple[IpGeoInfo | None, bool] = (None, True)
            if not fut.done():
                fut.set_result(fail_pair)
            return fail_pair
        except BaseException:
            if not fut.done():
                # Resolve shared future cleanly instead of cancelling it so concurrent followers
                # never receive an unexpected CancelledError when the leader cancels its geo task.
                fut.set_result((None, True))
            raise
        finally:
            if self._inflight.get(cache_key) is fut:
                self._inflight.pop(cache_key, None)

    async def lookup_batch(
        self,
        ips: list[str],
        *,
        provider: str = "auto",
        timeout_seconds: int = 4,
        proxy: str = "",
        city_name_zh: bool = True,
    ) -> dict[str, IpGeoInfo]:
        """Query geolocation for multiple IPs within a strict total time budget."""
        results: dict[str, IpGeoInfo] = {}
        pending: list[str] = []
        now = time.monotonic()
        batch_deadline = now + max(6.0, float(max(1, int(timeout_seconds))) * 2.0)

        provider_norm = (provider or "auto").strip().lower()
        for ip_str in ips:
            if not ip_str or ip_str in results or ip_str in pending:
                continue
            if not is_public_routable_ip(ip_str):
                results[ip_str] = IpGeoInfo(location="本地/内网地址", provider="local")
                continue
            cache_key = self._cache_key(ip_str, provider=provider_norm, city_name_zh=city_name_zh)
            cached = self._cache.get(cache_key)
            if cached is not None:
                expires_at, info = cached
                if expires_at > now:
                    self._cache.move_to_end(cache_key)
                    if info is not None:
                        results[ip_str] = info
                    continue
                self._cache.pop(cache_key, None)
            pending.append(ip_str)

        if not pending:
            return results

        proxy_arg = proxy.strip() or None
        session = await self._get_session()
        ipapi_batch_tried = False

        # Fast path: ip-api.com batch endpoint handles up to 100 IPs in a single POST
        if provider_norm in {"auto", "ip-api"} and hasattr(session, "post"):
            ipapi_batch_tried = True
            rem_batch = max(1.5, min(float(max(2, timeout_seconds)), batch_deadline - time.monotonic()))
            batch_found = await self._query_ipapi_batch(
                session,
                pending[:100],
                timeout=aiohttp.ClientTimeout(total=rem_batch),
                proxy=proxy_arg,
                city_name_zh=city_name_zh,
            )
            for ip_str, info in batch_found.items():
                self._store_cache(
                    self._cache_key(ip_str, provider=provider_norm, city_name_zh=city_name_zh),
                    info,
                )
                results[ip_str] = info
            pending = [ip for ip in pending if ip not in results]

        if not pending or time.monotonic() >= batch_deadline - 0.5:
            return results

        # Fallback: bounded concurrent lookups capped by shared batch_deadline (never stalls MTR)
        sem = asyncio.Semaphore(5)

        async def _one(ip_item: str) -> tuple[str, IpGeoInfo | None]:
            if time.monotonic() >= batch_deadline - 0.3:
                return ip_item, None
            async with sem:
                rem = batch_deadline - time.monotonic()
                if rem <= 0.3:
                    return ip_item, None
                per_t = max(1, min(int(timeout_seconds), int(rem)))
                if ipapi_batch_tried and provider_norm == "auto":
                    for fb_prov in ("ipwho", "ipinfo"):
                        if time.monotonic() >= batch_deadline - 0.3:
                            break
                        info, _ = await self.lookup(
                            ip_item,
                            provider=fb_prov,
                            timeout_seconds=per_t,
                            proxy=proxy,
                            city_name_zh=city_name_zh,
                        )
                        if info is not None:
                            self._store_cache(
                                self._cache_key(ip_item, provider="auto", city_name_zh=city_name_zh),
                                info,
                            )
                            return ip_item, info
                    return ip_item, None
                info, _ = await self.lookup(
                    ip_item,
                    provider=provider_norm,
                    timeout_seconds=per_t,
                    proxy=proxy,
                    city_name_zh=city_name_zh,
                )
                return ip_item, info

        tasks = [asyncio.create_task(_one(ip)) for ip in pending]
        rem_total = max(0.5, batch_deadline - time.monotonic())
        done, still_pending = await asyncio.wait(tasks, timeout=rem_total)
        for t in still_pending:
            t.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)
        for t in done:
            try:
                ip_item, info = t.result()
                if info is not None:
                    results[ip_item] = info
            except Exception:
                pass
        return results

    @staticmethod
    def _cache_key(ip_str: str, *, provider: str = "auto", city_name_zh: bool = True) -> str:
        prov = (provider or "auto").strip().lower()
        return f"{prov}|{ip_str}|{'zh' if city_name_zh else 'en'}"

    def _store_cache(
        self,
        cache_key: str,
        info: IpGeoInfo | None,
        *,
        ttl: float = _GEO_CACHE_TTL_SECONDS,
    ) -> None:
        self._cache[cache_key] = (time.monotonic() + ttl, info)
        self._cache.move_to_end(cache_key)
        while len(self._cache) > _GEO_CACHE_MAX_SIZE:
            self._cache.popitem(last=False)

    async def _query_ipapi_batch(
        self,
        session: aiohttp.ClientSession,
        ips: list[str],
        *,
        timeout: aiohttp.ClientTimeout,
        proxy: str | None,
        city_name_zh: bool,
    ) -> dict[str, IpGeoInfo]:
        lang_param = "lang=zh-CN&" if city_name_zh else ""
        url = f"http://ip-api.com/batch?{lang_param}fields=status,query,country,regionName,city,isp,org,as"
        try:
            async with session.post(url, json=ips, timeout=timeout, proxy=proxy) as resp:
                if resp.status != 200:
                    return {}
                data = await resp.json(content_type=None)
        except Exception:
            return {}

        if not isinstance(data, list):
            return {}

        found: dict[str, IpGeoInfo] = {}
        for item in data:
            if not isinstance(item, dict) or item.get("status") != "success":
                continue
            ip_val = str(item.get("query") or "").strip()
            if not ip_val:
                continue
            info = self._parse_ipapi_entry(item, city_name_zh=city_name_zh)
            if info is not None:
                found[ip_val] = info
        return found

    @staticmethod
    def _parse_ipapi_entry(data: dict[str, Any], *, city_name_zh: bool) -> IpGeoInfo | None:
        country = str(data.get("country") or "").strip()
        region = str(data.get("regionName") or "").strip()
        city = str(data.get("city") or "").strip()
        if city_name_zh:
            country = localize_country(country, use_zh=True)
            region = localize_region(region, use_zh=True)
            city = localize_city(city, use_zh=True)
        location = _join_unique_geo(country, region, city)
        isp = str(data.get("isp") or data.get("org") or "").strip()
        as_raw = str(data.get("as") or "").strip()
        asn = as_raw.split(" ", 1)[0] if as_raw.upper().startswith("AS") else ""
        if not location and not isp:
            return None
        return IpGeoInfo(location=location, isp=isp, asn=asn, provider="ip-api")

    async def _query_single_provider(
        self,
        session: aiohttp.ClientSession,
        provider: str,
        ip_str: str,
        *,
        timeout: aiohttp.ClientTimeout,
        proxy: str | None,
        city_name_zh: bool = True,
    ) -> IpGeoInfo | None:
        try:
            if provider == "ip-api":
                lang_param = "lang=zh-CN&" if city_name_zh else ""
                url = (
                    f"http://ip-api.com/json/{ip_str}"
                    f"?{lang_param}fields=status,country,regionName,city,isp,org,as"
                )
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or data.get("status") != "success":
                    return None
                return self._parse_ipapi_entry(data, city_name_zh=city_name_zh)

            if provider == "ipwho":
                url = f"https://ipwho.is/{ip_str}"
                async with session.get(url, timeout=timeout, proxy=proxy) as resp:
                    if resp.status != 200:
                        return None
                    data = await resp.json(content_type=None)
                if not isinstance(data, dict) or not data.get("success"):
                    return None
                country = localize_country(str(data.get("country") or ""), use_zh=city_name_zh)
                region = localize_region(str(data.get("region") or ""), use_zh=city_name_zh)
                city = localize_city(str(data.get("city") or ""), use_zh=city_name_zh)
                location = _join_unique_geo(country, region, city)
                conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
                isp = str(conn.get("isp") or conn.get("org") or "").strip()
                asn = normalize_asn(conn.get("asn"))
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
                country = localize_country(str(data.get("country") or ""), use_zh=city_name_zh)
                region = localize_region(str(data.get("region") or ""), use_zh=city_name_zh)
                city = localize_city(str(data.get("city") or ""), use_zh=city_name_zh)
                location = _join_unique_geo(country, region, city)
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
