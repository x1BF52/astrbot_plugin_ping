"""Chinese backbone & international carrier route recognition by IP prefix and ASN."""

from __future__ import annotations

import ipaddress
import re

from .security import strip_ip_zone

# IPv4 prefix rules take precedence because some Geo/WHOIS APIs report parent ASNs
# (e.g. AS4134 for 59.43.x.x CN2 nodes or AS4837 for 218.105.x.x 9929 nodes).
_PREFIX_ROUTES: tuple[tuple[ipaddress.IPv4Network, str], ...] = (
    (ipaddress.ip_network("59.43.0.0/16"), "电信 CN2"),
    (ipaddress.ip_network("202.97.0.0/16"), "电信 163"),
    (ipaddress.ip_network("218.105.0.0/16"), "联通 9929"),
    (ipaddress.ip_network("210.51.0.0/16"), "联通 9929"),
    (ipaddress.ip_network("219.158.0.0/16"), "联通 169"),
    (ipaddress.ip_network("223.120.0.0/16"), "移动 CMI"),
    (ipaddress.ip_network("221.183.0.0/16"), "移动 CMI"),
)

_ASN_ROUTES: dict[str, str] = {
    "AS4809": "电信 CN2",
    "AS4134": "电信 163",
    "AS23764": "电信 CTGNet",
    "AS9929": "联通 9929",
    "AS10099": "联通 CUG",
    "AS4837": "联通 169",
    "AS58807": "移动 CMIN2",
    "AS58453": "移动 CMI",
    "AS9808": "移动 CMNET",
    "AS4538": "教育网 CERNET",
    "AS7497": "科技网 CSTNET",
    "AS4847": "电信城域网",
    "AS4811": "电信北京",
    "AS4812": "电信上海",
    "AS23650": "电信江苏",
    "AS58466": "电信广东",
    "AS134768": "电信陕西",
    "AS136188": "电信浙江",
    "AS4808": "联通北京",
    "AS17621": "联通上海",
    "AS17622": "联通广州",
    "AS17623": "联通深圳",
    "AS17816": "联通广东",
    "AS24445": "移动河南",
    "AS56040": "移动广东",
    "AS56041": "移动浙江",
    "AS56042": "移动安徽",
    "AS56044": "移动福建",
    "AS56045": "移动四川",
    "AS56046": "移动江苏",
    "AS56047": "移动湖南",
    "AS56048": "移动北京",
    "AS24400": "移动上海",
    "AS13335": "Cloudflare",
    "AS16509": "AWS",
    "AS15169": "Google",
    "AS8075": "Microsoft",
    "AS37963": "阿里云",
    "AS45102": "阿里云国际",
    "AS45090": "腾讯云",
    "AS132203": "腾讯云国际",
    "AS174": "Cogent",
    "AS3356": "Lumen",
    "AS1299": "Arelion",
    "AS2914": "NTT",
    "AS6939": "Hurricane Electric",
    "AS6453": "Tata",
    "AS3257": "GTT",
    "AS24940": "Hetzner",
    "AS16276": "OVH",
}

_ASN_NUM_RE = re.compile(r"AS[\s\-]*([0-9]+)", re.IGNORECASE)


def normalize_asn(raw_asn: str | int | None) -> str:
    """Normalize an ASN value like '4809', 4809, 'AS 4809', or 'AS4809 Cloudflare' to 'AS4809'."""
    if raw_asn is None or isinstance(raw_asn, bool):
        return ""
    if isinstance(raw_asn, int):
        return f"AS{raw_asn}" if raw_asn > 0 else ""
    text = str(raw_asn).strip()
    if not text:
        return ""
    if text.isascii() and text.isdigit():
        val = int(text)
        return f"AS{val}" if val > 0 else ""
    m = _ASN_NUM_RE.search(text)
    if not m:
        return ""
    val = int(m.group(1))
    return f"AS{val}" if val > 0 else ""


def classify_hop_route(ip_str: str, asn: str = "", isp: str = "") -> str:
    """Identify backbone/carrier route feature for a single hop via IP prefix + ASN."""
    asn_norm = normalize_asn(asn)

    # 1. Exact IPv4 prefix rules first (except AS58807 CMIN2 which overrides 223.120/221.183 CMI)
    if ip_str:
        try:
            ip_obj = ipaddress.ip_address(strip_ip_zone(ip_str))
            if isinstance(ip_obj, ipaddress.IPv4Address):
                for net, label in _PREFIX_ROUTES:
                    if ip_obj in net:
                        if label == "移动 CMI" and asn_norm == "AS58807":
                            return "移动 CMIN2"
                        return label
        except ValueError:
            pass

    # 2. ASN lookup
    if asn_norm and asn_norm in _ASN_ROUTES:
        return _ASN_ROUTES[asn_norm]

    # 3. Fallback ISP keyword hints when ASN is missing
    isp_low = (isp or "").lower()
    if "cn2" in isp_low or "next generation carrier" in isp_low:
        return "电信 CN2"
    if "cmin2" in isp_low:
        return "移动 CMIN2"
    if "chinanet" in isp_low or "china163" in isp_low:
        return "电信 163"
    if "cuii" in isp_low or "9929" in isp_low:
        return "联通 9929"
    if "china169" in isp_low:
        return "联通 169"
    if "cmi" in isp_low and "mobile" in isp_low:
        return "移动 CMI"
    return ""


def summarize_route_path(route_tags: list[str]) -> str:
    """Summarize the overall path characteristics from ordered per-hop route tags."""
    tags = [t for t in route_tags if t]
    if not tags:
        return ""

    tag_set = set(tags)
    summaries: list[str] = []

    if "电信 CN2" in tag_set:
        if "电信 163" in tag_set:
            summaries.append("电信 CN2（含 163 节点）")
        else:
            summaries.append("电信 CN2（未见 163）")
    elif "电信 CTGNet" in tag_set:
        summaries.append("电信 CTGNet")
    elif "电信 163" in tag_set:
        summaries.append("电信 163 骨干")

    if "联通 9929" in tag_set:
        summaries.append("联通 9929 精品")
    elif "联通 CUG" in tag_set:
        summaries.append("联通 CUG" + (" + 169" if "联通 169" in tag_set else ""))
    elif "联通 169" in tag_set:
        summaries.append("联通 169 骨干")

    if "移动 CMIN2" in tag_set:
        summaries.append("移动 CMIN2 精品")
    elif "移动 CMI" in tag_set:
        summaries.append("移动 CMI 国际")
    elif "移动 CMNET" in tag_set:
        summaries.append("移动 CMNET")

    if "教育网 CERNET" in tag_set:
        summaries.append("教育网 CERNET")

    if summaries:
        return " / ".join(summaries)

    # If no Chinese backbone matched, show top external/cloud tags (up to 3 unique)
    ordered_unique: list[str] = []
    for t in tags:
        if t not in ordered_unique:
            ordered_unique.append(t)
        if len(ordered_unique) >= 3:
            break
    return " → ".join(ordered_unique)
