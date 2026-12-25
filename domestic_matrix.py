"""Fixed 3-region x 3-ISP (CnMatrix) selection, verification, and reporting models for domestic probes."""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from .localization import (
    CM_ASNS,
    CT_ASNS,
    CU_ASNS,
    classify_cn_carrier,
    parse_asn_number,
)

CN_REGIONS: tuple[str, ...] = ("north", "east", "south")
CN_REGION_LABELS: dict[str, str] = {
    "north": "华北",
    "east": "华东",
    "south": "华南",
}
CN_CARRIERS: tuple[str, ...] = ("ct", "cu", "cm")
CN_CARRIER_SHORT: dict[str, str] = {
    "ct": "电信",
    "cu": "联通",
    "cm": "移动",
}
CN_CARRIER_FULL: dict[str, str] = {
    "ct": "中国电信",
    "cu": "中国联通",
    "cm": "中国移动",
}

ALL_CN_CARRIER_ASNS: frozenset[int] = CT_ASNS | CU_ASNS | CM_ASNS
# Deprioritize premium/enterprise backbone ASNs (CN2 / CUII 9929 / CMIN2) behind ordinary
# consumer broadband ASNs when both are online in the same city so domestic latency isn't skewed.
_PREMIUM_BACKBONE_ASNS: frozenset[int] = frozenset({4809, 9929, 58807})
_CLOUD_IDC_ASNS: frozenset[int] = frozenset(
    {37963, 45102, 45090, 132203, 55990, 136907, 137718, 55967, 135377, 139180, 146817, 207529}
)

# Three representative domestic gateway regions (Beijing / Shanghai / Guangzhou first,
# followed by nearby regional cities when the flagship city lacks an online carrier probe).
REGION_CITY_PRIORITY: dict[str, tuple[str, int]] = {
    # North (华北 / 北方出口, Beijing first)
    "beijing": ("north", 0),
    "tianjin": ("north", 1),
    "shijiazhuang": ("north", 2),
    "langfang": ("north", 2),
    "baoding": ("north", 2),
    "tangshan": ("north", 2),
    "dalian": ("north", 3),
    "shenyang": ("north", 3),
    "jinan": ("north", 3),
    "qingdao": ("north", 3),
    "zhengzhou": ("north", 4),
    "puyang": ("north", 4),
    "taiyuan": ("north", 4),
    "xi'an": ("north", 4),
    "xian": ("north", 4),
    "harbin": ("north", 5),
    "changchun": ("north", 5),
    # East (华东出口, Shanghai first)
    "shanghai": ("east", 0),
    "suzhou": ("east", 1),
    "wuxi": ("east", 1),
    "hangzhou": ("east", 1),
    "nanjing": ("east", 1),
    "ningbo": ("east", 2),
    "changzhou": ("east", 2),
    "nantong": ("east", 2),
    "jiaxing": ("east", 2),
    "huzhou": ("east", 2),
    "hefei": ("east", 2),
    "wuhu": ("east", 2),
    "yangzhou": ("east", 2),
    "fuzhou": ("east", 3),
    "xiamen": ("east", 3),
    "nanchang": ("east", 3),
    "wuhan": ("east", 4),
    "shiyan": ("east", 4),
    # South (华南出口, Guangzhou first)
    "guangzhou": ("south", 0),
    "shenzhen": ("south", 1),
    "dongguan": ("south", 1),
    "foshan": ("south", 1),
    "zhuhai": ("south", 1),
    "huizhou": ("south", 2),
    "zhongshan": ("south", 2),
    "jiangmen": ("south", 2),
    "shantou": ("south", 2),
    "meikeng": ("south", 2),
    "guilin": ("south", 3),
    "nanning": ("south", 3),
    "liuzhou": ("south", 3),
    "changsha": ("south", 3),
    "haikou": ("south", 3),
    "chengdu": ("south", 4),
    "chongqing": ("south", 4),
    "kunming": ("south", 4),
    "guiyang": ("south", 4),
}

# Real 7-region Chinese geographic labels for human-facing display
# (prevents misleading bucket prefixes like "华东·武汉", "华北·西安", or "华南·长沙").
CITY_ACTUAL_REGION_ZH: dict[str, str] = {
    # 华北
    "beijing": "华北",
    "tianjin": "华北",
    "shijiazhuang": "华北",
    "langfang": "华北",
    "baoding": "华北",
    "tangshan": "华北",
    "taiyuan": "华北",
    "hohhot": "华北",
    # 东北
    "dalian": "东北",
    "shenyang": "东北",
    "harbin": "东北",
    "changchun": "东北",
    # 华东
    "shanghai": "华东",
    "suzhou": "华东",
    "wuxi": "华东",
    "hangzhou": "华东",
    "nanjing": "华东",
    "ningbo": "华东",
    "changzhou": "华东",
    "nantong": "华东",
    "jiaxing": "华东",
    "huzhou": "华东",
    "hefei": "华东",
    "wuhu": "华东",
    "yangzhou": "华东",
    "fuzhou": "华东",
    "xiamen": "华东",
    "nanchang": "华东",
    "jinan": "华东",
    "qingdao": "华东",
    # 华中
    "wuhan": "华中",
    "shiyan": "华中",
    "changsha": "华中",
    "zhengzhou": "华中",
    "puyang": "华中",
    # 华南
    "guangzhou": "华南",
    "shenzhen": "华南",
    "dongguan": "华南",
    "foshan": "华南",
    "zhuhai": "华南",
    "huizhou": "华南",
    "zhongshan": "华南",
    "jiangmen": "华南",
    "shantou": "华南",
    "meikeng": "华南",
    "guilin": "华南",
    "nanning": "华南",
    "liuzhou": "华南",
    "haikou": "华南",
    # 西南
    "chengdu": "西南",
    "chongqing": "西南",
    "kunming": "西南",
    "guiyang": "西南",
    # 西北
    "xi'an": "西北",
    "xian": "西北",
    "lanzhou": "西北",
    "urumqi": "西北",
}


def get_cn_city_region_label(city: str, *, fallback_bucket: str = "") -> str:
    """Return the factual Chinese geographic region label (华北/东北/华东/华中/华南/西南/西北) for display."""
    low = (city or "").strip().lower()
    if low in CITY_ACTUAL_REGION_ZH:
        return CITY_ACTUAL_REGION_ZH[low]
    if low.endswith(" city") and low[:-5] in CITY_ACTUAL_REGION_ZH:
        return CITY_ACTUAL_REGION_ZH[low[:-5]]
    return CN_REGION_LABELS.get(fallback_bucket, "")

_LATIN_SLOT_ORDER: tuple[tuple[str, str], ...] = (
    ("north", "ct"),
    ("east", "cu"),
    ("south", "cm"),
    ("east", "ct"),
    ("south", "cu"),
    ("north", "cm"),
    ("south", "ct"),
    ("north", "cu"),
    ("east", "cm"),
)


@dataclass
class CnSlot:
    """One fixed (region, carrier) cell in the 3x3 domestic matrix."""

    region: str
    carrier: str
    requested_magic: str = ""
    expected_city: str = ""
    expected_asn: int = 0
    network_type: str = ""
    probe_city: str = ""
    probe_asn: str = ""
    network: str = ""
    resolved_ip: str = ""
    # ok | partial_loss | timeout | failed | missing | not_sampled | pending
    status: str = "missing"
    avg_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    loss_pct: float = 100.0
    error_message: str = ""

    @property
    def ok(self) -> bool:
        return self.status in {"ok", "partial_loss"} and self.avg_ms is not None

    @property
    def measured(self) -> bool:
        return self.status in {"ok", "partial_loss", "timeout", "failed"}


@dataclass
class CnMatrixReport:
    """Structured 3-region x 3-ISP matrix with independent coverage and reachability counts."""

    slots: dict[tuple[str, str], CnSlot] = field(default_factory=dict)
    target_slots: int = 9
    planned_slots: int = 0
    covered_slots: int = 0
    reachable_slots: int = 0
    is_sampled: bool = False
    unmatched_nodes: list[Any] = field(default_factory=list)
    note: str = ""


def _parse_coord(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int | float):
        return float(val)
    if isinstance(val, str):
        try:
            return float(val.strip())
        except ValueError:
            return None
    return None


def classify_cn_region(
    city: str,
    lat: float | None = None,
    lon: float | None = None,
) -> tuple[str, int]:
    """Classify a Chinese city into ('north'|'east'|'south', priority), or ('', 9) if unknown without coords."""
    low = (city or "").strip().lower()
    if low in REGION_CITY_PRIORITY:
        return REGION_CITY_PRIORITY[low]
    if lat is not None:
        if lat >= 34.5:
            return "north", 6
        if lat >= 27.0 and (lon is None or lon >= 113.0):
            return "east", 6
        return "south", 6
    return "", 9


def build_cn_matrix_plan(
    probes: list[dict[str, Any]],
    *,
    max_slots: int = 9,
) -> tuple[CnMatrixReport, list[str]]:
    """Build a strict 3x3 domestic matrix plan from live Globalping probes.

    Guarantees:
    - Each (region, carrier) slot picks at most 1 eligible probe (limit=1, never padded).
    - Tier 0: eyeball-network + verified CN carrier ASN.
    - Tier 1: eyeball-network + clear CN carrier network name (non-cloud ASN).
    - Tier 2: non-eyeball + strictly verified CN carrier ASN (cloud IDC excluded).
    - When max_slots < 9, uses coverage-maximizing greedy selection so missing slots never
      cause an entire region or carrier to be skipped if any alternative exists.
    """
    safe_target = max(1, min(int(max_slots), 9))
    slots: dict[tuple[str, str], CnSlot] = {
        (reg, car): CnSlot(region=reg, carrier=car, status="missing")
        for reg in CN_REGIONS
        for car in CN_CARRIERS
    }

    # (region, carrier) -> list of (tier, prio, is_premium, city, asn_num, is_eyeball)
    candidates: dict[tuple[str, str], list[tuple[int, int, int, str, int, bool]]] = {}
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        loc = probe.get("location")
        if not isinstance(loc, dict) or str(loc.get("country") or "").upper() != "CN":
            continue
        city = str(loc.get("city") or "").strip()
        asn_num = parse_asn_number(loc.get("asn"))
        if not city or asn_num <= 0 or asn_num in _CLOUD_IDC_ASNS:
            continue

        tags = probe.get("tags")
        is_eyeball = isinstance(tags, list) and "eyeball-network" in tags
        network = str(loc.get("network") or "")
        carrier = classify_cn_carrier(asn_num, network, country="CN")
        if not carrier:
            continue

        if is_eyeball and asn_num in ALL_CN_CARRIER_ASNS:
            tier = 0
        elif is_eyeball:
            tier = 1
        elif asn_num in ALL_CN_CARRIER_ASNS:
            tier = 2
        else:
            continue

        lat = _parse_coord(loc.get("latitude"))
        lon = _parse_coord(loc.get("longitude"))
        region, prio = classify_cn_region(city, lat, lon)
        if not region:
            continue
        is_premium = 1 if asn_num in _PREMIUM_BACKBONE_ASNS else 0
        candidates.setdefault((region, carrier), []).append(
            (tier, prio, is_premium, city, asn_num, is_eyeball)
        )

    for c_list in candidates.values():
        c_list.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))

    # Choose up to safe_target available slots using exact combinatorial optimization
    # (<= C(9,4)=126 subsets), guaranteeing maximum region & carrier coverage even when some slots are offline.
    latin_rank = {slot_key: idx for idx, slot_key in enumerate(_LATIN_SLOT_ORDER)}
    available_keys = [k for k in _LATIN_SLOT_ORDER if k in candidates]
    pick_count = min(safe_target, len(available_keys))

    def _subset_score(subset: tuple[tuple[str, str], ...]) -> tuple[int, int, int, int, int]:
        reg_counts = {r: 0 for r in CN_REGIONS}
        car_counts = {c: 0 for c in CN_CARRIERS}
        for reg, car in subset:
            reg_counts[reg] += 1
            car_counts[car] += 1
        distinct_regs = sum(1 for v in reg_counts.values() if v > 0)
        distinct_cars = sum(1 for v in car_counts.values() if v > 0)
        min_reg = min(reg_counts.values())
        min_car = min(car_counts.values())
        spread = (max(reg_counts.values()) - min_reg) + (max(car_counts.values()) - min_car)
        rank_sum = sum(latin_rank[k] for k in subset)
        return (distinct_regs + distinct_cars, min(distinct_regs, distinct_cars), min_reg + min_car, -spread, -rank_sum)

    best_subset: tuple[tuple[str, str], ...] = ()
    if pick_count > 0:
        best_subset = max(combinations(available_keys, pick_count), key=_subset_score)

    chosen_keys: list[tuple[str, str]] = []
    seen_city_asn: set[tuple[str, int]] = set()
    for picked_key in best_subset:
        slot_obj = slots[picked_key]
        for _tier, _prio, _is_prem, city, asn_num, is_eyeball in candidates[picked_key]:
            dedup_key = (city.lower(), asn_num)
            if dedup_key in seen_city_asn:
                continue
            seen_city_asn.add(dedup_key)
            suffix = "+eyeball-network" if is_eyeball else ""
            slot_obj.requested_magic = f"{city}+AS{asn_num}{suffix}"
            slot_obj.expected_city = city
            slot_obj.expected_asn = asn_num
            slot_obj.network_type = "eyeball" if is_eyeball else "carrier_asn"
            slot_obj.status = "pending"
            chosen_keys.append(picked_key)
            break

    # Mark unchosen slots clearly as not_sampled when max_slots < 9
    if safe_target < 9:
        for key, slot_obj in slots.items():
            if slot_obj.status == "missing" and key in candidates:
                slot_obj.status = "not_sampled"

    # Order outbound magic locations cleanly by carrier (ct -> cu -> cm) then region (north -> east -> south)
    carrier_rank = {c: i for i, c in enumerate(CN_CARRIERS)}
    region_rank = {r: i for i, r in enumerate(CN_REGIONS)}
    chosen_keys.sort(key=lambda k: (carrier_rank[k[1]], region_rank[k[0]]))
    magic_locs = [slots[k].requested_magic for k in chosen_keys]

    report = CnMatrixReport(
        slots=slots,
        target_slots=safe_target,
        planned_slots=len(magic_locs),
        covered_slots=0,
        reachable_slots=0,
        is_sampled=(safe_target < 9),
    )
    return report, magic_locs


def populate_cn_matrix(
    plan: CnMatrixReport,
    nodes: list[Any],
) -> CnMatrixReport:
    """Verify returned nodes against their actual CN region & carrier and populate fixed slots.

    Never allows cross-carrier filling, duplicate probe inflation, or foreign probes into slots.
    """
    unmatched: list[Any] = []
    used_nodes: set[int] = set()

    # Pass 1: Exact match against planned slots by (expected_city, expected_asn) + verified carrier
    for idx, node in enumerate(nodes):
        if str(getattr(node, "country", "") or "").upper() != "CN":
            unmatched.append(node)
            used_nodes.add(idx)
            continue
        actual_carrier = classify_cn_carrier(
            getattr(node, "asn", ""),
            getattr(node, "network", ""),
            country="CN",
        )
        if not actual_carrier:
            unmatched.append(node)
            used_nodes.add(idx)
            continue
        actual_city = str(getattr(node, "city", "") or "").strip()
        actual_asn_num = parse_asn_number(getattr(node, "asn", ""))
        for slot in plan.slots.values():
            if slot.status != "pending":
                continue
            if (
                slot.carrier == actual_carrier
                and slot.expected_city.lower() == actual_city.lower()
                and (slot.expected_asn == 0 or slot.expected_asn == actual_asn_num)
            ):
                _fill_slot(slot, node)
                used_nodes.add(idx)
                break

    # Pass 2: Match remaining verified CN nodes into open/missing slots of the SAME (region, carrier)
    for idx, node in enumerate(nodes):
        if idx in used_nodes:
            continue
        actual_carrier = classify_cn_carrier(
            getattr(node, "asn", ""),
            getattr(node, "network", ""),
            country="CN",
        )
        actual_city = str(getattr(node, "city", "") or "").strip()
        actual_lat = getattr(node, "latitude", None)
        actual_lon = getattr(node, "longitude", None)
        actual_region, _ = classify_cn_region(actual_city, lat=actual_lat, lon=actual_lon)
        if not actual_carrier or not actual_region:
            unmatched.append(node)
            continue
        target_slot = plan.slots.get((actual_region, actual_carrier))
        if target_slot is not None and target_slot.status in {"pending", "missing"}:
            _fill_slot(target_slot, node)
        else:
            unmatched.append(node)

    # Any planned slot that never received a verified probe back becomes 'missing'
    for slot in plan.slots.values():
        if slot.status == "pending":
            slot.status = "missing"
            slot.error_message = "探针未返回结果"

    plan.covered_slots = sum(1 for s in plan.slots.values() if s.measured)
    plan.reachable_slots = sum(1 for s in plan.slots.values() if s.ok)
    plan.unmatched_nodes = unmatched
    return plan


def _fill_slot(slot: CnSlot, node: Any) -> None:
    slot.probe_city = str(getattr(node, "city", "") or "").strip()
    slot.probe_asn = str(getattr(node, "asn", "") or "").strip()
    slot.network = str(getattr(node, "network", "") or "").strip()
    slot.resolved_ip = str(getattr(node, "resolved_ip", "") or "").strip()
    slot.avg_ms = getattr(node, "avg_ms", None)
    slot.min_ms = getattr(node, "min_ms", None)
    slot.max_ms = getattr(node, "max_ms", None)
    slot.loss_pct = float(getattr(node, "loss_pct", 100.0))
    slot.error_message = str(getattr(node, "error_message", "") or "").strip()
    raw_status = str(getattr(node, "status", "failed") or "failed")
    if getattr(node, "ok", False) and slot.avg_ms is not None:
        slot.status = "partial_loss" if slot.loss_pct > 0 else "ok"
    elif raw_status == "timeout":
        slot.status = "timeout"
    else:
        slot.status = "failed"
