"""Chinese localization tables for countries, regions, cities, and network carriers."""

from __future__ import annotations

import re

# ISO-2 country codes and common English country names -> Chinese
COUNTRY_ZH: dict[str, str] = {
    "CN": "中国",
    "HK": "中国香港",
    "TW": "中国台湾",
    "MO": "中国澳门",
    "JP": "日本",
    "SG": "新加坡",
    "KR": "韩国",
    "US": "美国",
    "DE": "德国",
    "GB": "英国",
    "UK": "英国",
    "FR": "法国",
    "NL": "荷兰",
    "RU": "俄罗斯",
    "AU": "澳大利亚",
    "CA": "加拿大",
    "IN": "印度",
    "BR": "巴西",
    "CH": "瑞士",
    "SE": "瑞典",
    "FI": "芬兰",
    "PL": "波兰",
    "IT": "意大利",
    "ES": "西班牙",
    "TR": "土耳其",
    "VN": "越南",
    "TH": "泰国",
    "MY": "马来西亚",
    "ID": "印度尼西亚",
    "PH": "菲律宾",
    "ZA": "南非",
    "AE": "阿联酋",
    "NO": "挪威",
    "DK": "丹麦",
    "IE": "爱尔兰",
    "AT": "奥地利",
    "BE": "比利时",
    "CZ": "捷克",
    "HU": "匈牙利",
    "RO": "罗马尼亚",
    "BG": "保加利亚",
    "GR": "希腊",
    "PT": "葡萄牙",
    "LU": "卢森堡",
    "UA": "乌克兰",
    "NZ": "新西兰",
    "MX": "墨西哥",
    "AR": "阿根廷",
    "CL": "智利",
    "CO": "哥伦比亚",
    "PE": "秘鲁",
    "IL": "以色列",
    "SA": "沙特阿拉伯",
    "QA": "卡塔尔",
    "KZ": "哈萨克斯坦",
    "EG": "埃及",
    "NG": "尼日利亚",
    "KE": "肯尼亚",
    "IS": "冰岛",
    "EE": "爱沙尼亚",
    "LV": "拉脱维亚",
    "LT": "立陶宛",
    "RS": "塞尔维亚",
    "HR": "克罗地亚",
    "SI": "斯洛文尼亚",
    "SK": "斯洛伐克",
    "PK": "巴基斯坦",
    "BD": "孟加拉国",
    "KH": "柬埔寨",
    "MM": "缅甸",
    "LA": "老挝",
}

_COUNTRY_NAME_ZH: dict[str, str] = {
    "china": "中国",
    "people's republic of china": "中国",
    "hong kong": "中国香港",
    "taiwan": "中国台湾",
    "macao": "中国澳门",
    "macau": "中国澳门",
    "japan": "日本",
    "singapore": "新加坡",
    "south korea": "韩国",
    "korea": "韩国",
    "republic of korea": "韩国",
    "united states": "美国",
    "united states of america": "美国",
    "usa": "美国",
    "germany": "德国",
    "united kingdom": "英国",
    "france": "法国",
    "netherlands": "荷兰",
    "the netherlands": "荷兰",
    "russia": "俄罗斯",
    "russian federation": "俄罗斯",
    "australia": "澳大利亚",
    "canada": "加拿大",
    "india": "印度",
    "brazil": "巴西",
    "switzerland": "瑞士",
    "sweden": "瑞典",
    "finland": "芬兰",
    "poland": "波兰",
    "italy": "意大利",
    "spain": "西班牙",
    "turkey": "土耳其",
    "türkiye": "土耳其",
    "vietnam": "越南",
    "viet nam": "越南",
    "thailand": "泰国",
    "malaysia": "马来西亚",
    "indonesia": "印度尼西亚",
    "philippines": "菲律宾",
    "south africa": "南非",
    "united arab emirates": "阿联酋",
    "norway": "挪威",
    "denmark": "丹麦",
    "ireland": "爱尔兰",
    "austria": "奥地利",
    "belgium": "比利时",
    "czechia": "捷克",
    "czech republic": "捷克",
    "hungary": "匈牙利",
    "romania": "罗马尼亚",
    "bulgaria": "保加利亚",
    "greece": "希腊",
    "portugal": "葡萄牙",
    "luxembourg": "卢森堡",
    "ukraine": "乌克兰",
    "new zealand": "新西兰",
    "mexico": "墨西哥",
    "argentina": "阿根廷",
    "chile": "智利",
    "colombia": "哥伦比亚",
    "peru": "秘鲁",
    "israel": "以色列",
    "saudi arabia": "沙特阿拉伯",
    "qatar": "卡塔尔",
    "kazakhstan": "哈萨克斯坦",
    "egypt": "埃及",
    "nigeria": "尼日利亚",
    "kenya": "肯尼亚",
    "iceland": "冰岛",
}

REGION_ZH: dict[str, str] = {
    # China provinces & municipalities
    "beijing": "北京",
    "shanghai": "上海",
    "tianjin": "天津",
    "chongqing": "重庆",
    "guangdong": "广东",
    "zhejiang": "浙江",
    "jiangsu": "江苏",
    "sichuan": "四川",
    "hubei": "湖北",
    "hunan": "湖南",
    "henan": "河南",
    "hebei": "河北",
    "shandong": "山东",
    "fujian": "福建",
    "anhui": "安徽",
    "jiangxi": "江西",
    "shaanxi": "陕西",
    "shanxi": "山西",
    "liaoning": "辽宁",
    "jilin": "吉林",
    "heilongjiang": "黑龙江",
    "yunnan": "云南",
    "guizhou": "贵州",
    "guangxi": "广西",
    "hainan": "海南",
    "gansu": "甘肃",
    "qinghai": "青海",
    "ningxia": "宁夏",
    "xinjiang": "新疆",
    "tibet": "西藏",
    "xizang": "西藏",
    "inner mongolia": "内蒙古",
    "nei mongol": "内蒙古",
    "hong kong": "香港",
    "taiwan": "台湾",
    "macau": "澳门",
    "macao": "澳门",
    # Major global regions/states
    "california": "加利福尼亚",
    "texas": "得克萨斯",
    "new york": "纽约",
    "virginia": "弗吉尼亚",
    "washington": "华盛顿",
    "oregon": "俄勒冈",
    "illinois": "伊利诺伊",
    "florida": "佛罗里达",
    "georgia": "佐治亚",
    "massachusetts": "马萨诸塞",
    "new jersey": "新泽西",
    "arizona": "亚利桑那",
    "colorado": "科罗拉多",
    "nevada": "内华达",
    "ohio": "俄亥俄",
    "pennsylvania": "宾夕法尼亚",
    "michigan": "密歇根",
    "north carolina": "北卡罗来纳",
    "utah": "犹他",
    "iowa": "艾奥瓦",
    "tokyo": "东京",
    "osaka": "大阪",
    "england": "英格兰",
    "scotland": "苏格兰",
    "hesse": "黑森",
    "hessen": "黑森",
    "bavaria": "巴伐利亚",
    "bayern": "巴伐利亚",
    "north holland": "北荷兰",
    "ile-de-france": "法兰西岛",
    "île-de-france": "法兰西岛",
    "ontario": "安大略",
    "british columbia": "不列颠哥伦比亚",
    "quebec": "魁北克",
    "new south wales": "新南威尔士",
    "victoria": "维多利亚",
}

CITY_ZH: dict[str, str] = {
    # China Mainland
    "beijing": "北京",
    "shanghai": "上海",
    "guangzhou": "广州",
    "shenzhen": "深圳",
    "hangzhou": "杭州",
    "chengdu": "成都",
    "wuhan": "武汉",
    "nanjing": "南京",
    "xi'an": "西安",
    "xian": "西安",
    "chongqing": "重庆",
    "tianjin": "天津",
    "suzhou": "苏州",
    "qingdao": "青岛",
    "xiamen": "厦门",
    "fuzhou": "福州",
    "changsha": "长沙",
    "zhengzhou": "郑州",
    "jinan": "济南",
    "shenyang": "沈阳",
    "dalian": "大连",
    "harbin": "哈尔滨",
    "kunming": "昆明",
    "hefei": "合肥",
    "foshan": "佛山",
    "dongguan": "东莞",
    "ningbo": "宁波",
    "wuxi": "无锡",
    "guiyang": "贵阳",
    "nanning": "南宁",
    "nanchang": "南昌",
    "taiyuan": "太原",
    "shijiazhuang": "石家庄",
    "changchun": "长春",
    "lanzhou": "兰州",
    "urumqi": "乌鲁木齐",
    "ürümqi": "乌鲁木齐",
    "hohhot": "呼和浩特",
    "haikou": "海口",
    "zhuhai": "珠海",
    "zhongshan": "中山",
    "huizhou": "惠州",
    "wenzhou": "温州",
    "jiaxing": "嘉兴",
    "shaoxing": "绍兴",
    "jinhua": "金华",
    "quanzhou": "泉州",
    "yantai": "烟台",
    "weifang": "潍坊",
    "xuzhou": "徐州",
    "changzhou": "常州",
    "nantong": "南通",
    "yangzhou": "扬州",
    "zhenjiang": "镇江",
    "linyi": "临沂",
    "luoyang": "洛阳",
    "yichang": "宜昌",
    "xiangyang": "襄阳",
    "mianyang": "绵阳",
    "zunyi": "遵义",
    "guilin": "桂林",
    "sanya": "三亚",
    "lhasa": "拉萨",
    "xining": "西宁",
    "yinchuan": "银川",
    "baoding": "保定",
    "tangshan": "唐山",
    "langfang": "廊坊",
    "taizhou": "台州",
    "huzhou": "湖州",
    "lishui": "丽水",
    "wuhu": "芜湖",
    "shantou": "汕头",
    "zhanjiang": "湛江",
    "jiangmen": "江门",
    "taishan": "台山",
    "zhaoqing": "肇庆",
    "qingyuan": "清远",
    "putian": "莆田",
    "zhangzhou": "漳州",
    "ningde": "宁德",
    "weihai": "威海",
    "zibo": "淄博",
    "jining": "济宁",
    "huaian": "淮安",
    "huai'an": "淮安",
    "yancheng": "盐城",
    "lianyungang": "连云港",
    "suqian": "宿迁",
    "zhuzhou": "株洲",
    "xiangtan": "湘潭",
    "hengyang": "衡阳",
    "yueyang": "岳阳",
    "baotou": "包头",
    "anshan": "鞍山",
    "daqing": "大庆",
    "ganzhou": "赣州",
    "jiujiang": "九江",
    "liuzhou": "柳州",
    "beihai": "北海",
    "deyang": "德阳",
    "puyang": "濮阳",
    "shiyan": "十堰",
    "meikeng": "梅坑",
    "maoming": "茂名",
    "heyuan": "河源",
    "meizhou": "梅州",
    "chaozhou": "潮州",
    "jieyang": "揭阳",
    "shaoguan": "韶关",
    "yibin": "宜宾",
    "nanchong": "南充",
    "qujing": "曲靖",
    "dali": "大理",
    "baoji": "宝鸡",
    "xianyang": "咸阳",
    "kaifeng": "开封",
    "xinxiang": "新乡",
    "nanyang": "南阳",
    "handan": "邯郸",
    "qinhuangdao": "秦皇岛",
    "zhangjiakou": "张家口",
    # HK / TW / MO
    "hong kong": "香港",
    "kowloon": "九龙",
    "taipei": "台北",
    "new taipei": "新北",
    "new taipei city": "新北",
    "kaohsiung": "高雄",
    "taichung": "台中",
    "tainan": "台南",
    "taoyuan": "桃园",
    "hsinchu": "新竹",
    "keelung": "基隆",
    "chiayi": "嘉义",
    "macau": "澳门",
    "macao": "澳门",
    # Japan
    "tokyo": "东京",
    "osaka": "大阪",
    "nagoya": "名古屋",
    "fukuoka": "福冈",
    "sapporo": "札幌",
    "yokohama": "横滨",
    "kyoto": "京都",
    "kobe": "神户",
    "sendai": "仙台",
    "hiroshima": "广岛",
    "naha": "那霸",
    "okinawa": "冲绳",
    "chiba": "千叶",
    "saitama": "埼玉",
    "kawasaki": "川崎",
    "shinjuku": "新宿",
    "shibuya": "涩谷",
    # South Korea
    "seoul": "首尔",
    "busan": "釜山",
    "incheon": "仁川",
    "daegu": "大邱",
    "daejeon": "大田",
    "gwangju": "光州",
    "suwon": "水原",
    "seongnam": "城南",
    "chuncheon": "春川",
    # Southeast Asia
    "singapore": "新加坡",
    "bangkok": "曼谷",
    "hanoi": "河内",
    "ho chi minh city": "胡志明市",
    "kuala lumpur": "吉隆坡",
    "johor bahru": "新山",
    "penang": "槟城",
    "cyberjaya": "赛城",
    "jakarta": "雅加达",
    "surabaya": "泗水",
    "bandung": "万隆",
    "manila": "马尼拉",
    "makati": "马卡蒂",
    "cebu": "宿务",
    "phnom penh": "金边",
    "yangon": "仰光",
    "vientiane": "万象",
    # South & West & Central Asia
    "mumbai": "孟买",
    "new delhi": "新德里",
    "delhi": "德里",
    "bengaluru": "班加罗尔",
    "bangalore": "班加罗尔",
    "chennai": "金奈",
    "hyderabad": "海得拉巴",
    "kolkata": "加尔各答",
    "pune": "浦那",
    "noida": "诺伊达",
    "gurugram": "古尔冈",
    "dubai": "迪拜",
    "abu dhabi": "阿布扎比",
    "riyadh": "利雅得",
    "jeddah": "吉达",
    "doha": "多哈",
    "tel aviv": "特拉维夫",
    "jerusalem": "耶路撒冷",
    "istanbul": "伊斯坦布尔",
    "ankara": "安卡拉",
    "izmir": "伊兹密尔",
    "almaty": "阿拉木图",
    "astana": "阿斯塔纳",
    "tashkent": "塔什干",
    "karachi": "卡拉奇",
    "lahore": "拉合尔",
    "islamabad": "伊斯兰堡",
    "dhaka": "达卡",
    # North America
    "los angeles": "洛杉矶",
    "san jose": "圣何塞",
    "san francisco": "旧金山",
    "seattle": "西雅图",
    "new york": "纽约",
    "new york city": "纽约",
    "chicago": "芝加哥",
    "dallas": "达拉斯",
    "miami": "迈阿密",
    "atlanta": "亚特兰大",
    "ashburn": "阿什本",
    "washington": "华盛顿",
    "washington, d.c.": "华盛顿",
    "boston": "波士顿",
    "denver": "丹佛",
    "phoenix": "凤凰城",
    "las vegas": "拉斯维加斯",
    "houston": "休斯敦",
    "austin": "奥斯汀",
    "portland": "波特兰",
    "santa clara": "圣克拉拉",
    "fremont": "弗里蒙特",
    "palo alto": "帕洛阿尔托",
    "mountain view": "山景城",
    "sunnyvale": "桑尼维尔",
    "san diego": "圣迭戈",
    "philadelphia": "费城",
    "detroit": "底特律",
    "minneapolis": "明尼阿波利斯",
    "kansas city": "堪萨斯城",
    "salt lake city": "盐湖城",
    "newark": "纽瓦克",
    "secaucus": "锡考克斯",
    "piscataway": "皮斯卡特维",
    "buffalo": "布法罗",
    "charlotte": "夏洛特",
    "raleigh": "罗利",
    "tampa": "坦帕",
    "orlando": "奥兰多",
    "columbus": "哥伦布",
    "st. louis": "圣路易斯",
    "saint louis": "圣路易斯",
    "boardman": "博德曼",
    "council bluffs": "康瑟尔布拉夫斯",
    "the dalles": "达尔斯",
    "reston": "雷斯顿",
    "herndon": "赫恩登",
    "manassas": "马纳萨斯",
    "toronto": "多伦多",
    "vancouver": "温哥华",
    "montreal": "蒙特利尔",
    "montréal": "蒙特利尔",
    "ottawa": "渥太华",
    "calgary": "卡尔加里",
    "edmonton": "埃德蒙顿",
    "winnipeg": "温尼伯",
    "mexico city": "墨西哥城",
    "querétaro": "克雷塔罗",
    "queretaro": "克雷塔罗",
    # Europe
    "london": "伦敦",
    "manchester": "曼彻斯特",
    "edinburgh": "爱丁堡",
    "birmingham": "伯明翰",
    "slough": "斯劳",
    "frankfurt": "法兰克福",
    "frankfurt am main": "法兰克福",
    "berlin": "柏林",
    "munich": "慕尼黑",
    "münchen": "慕尼黑",
    "hamburg": "汉堡",
    "düsseldorf": "杜塞尔多夫",
    "dusseldorf": "杜塞尔多夫",
    "cologne": "科隆",
    "nuremberg": "纽伦堡",
    "nürnberg": "纽伦堡",
    "falkenstein": "法尔肯施泰因",
    "stuttgart": "斯图加特",
    "paris": "巴黎",
    "marseille": "马赛",
    "lyon": "里昂",
    "roubaix": "鲁贝",
    "strasbourg": "斯特拉斯堡",
    "gravelines": "格拉沃利讷",
    "amsterdam": "阿姆斯特丹",
    "rotterdam": "鹿特丹",
    "haarlem": "哈勒姆",
    "the hague": "海牙",
    "utrecht": "乌得勒支",
    "dronten": "德龙滕",
    "zurich": "苏黎世",
    "zürich": "苏黎世",
    "geneva": "日内瓦",
    "basel": "巴塞尔",
    "stockholm": "斯德哥尔摩",
    "gothenburg": "哥德堡",
    "malmo": "马尔默",
    "malmö": "马尔默",
    "helsinki": "赫尔辛基",
    "espoo": "埃斯波",
    "oslo": "奥斯陆",
    "copenhagen": "哥本哈根",
    "dublin": "都柏林",
    "madrid": "马德里",
    "barcelona": "巴塞罗那",
    "valencia": "瓦伦西亚",
    "milan": "米兰",
    "milano": "米兰",
    "rome": "罗马",
    "roma": "罗马",
    "turin": "都灵",
    "palermo": "巴勒莫",
    "vienna": "维也纳",
    "wien": "维也纳",
    "warsaw": "华沙",
    "krakow": "克拉科夫",
    "kraków": "克拉科夫",
    "gdansk": "格但斯克",
    "gdańsk": "格但斯克",
    "prague": "布拉格",
    "budapest": "布达佩斯",
    "bucharest": "布加勒斯特",
    "sofia": "索菲亚",
    "athens": "雅典",
    "lisbon": "里斯本",
    "brussels": "布鲁塞尔",
    "antwerp": "安特卫普",
    "luxembourg": "卢森堡",
    "moscow": "莫斯科",
    "saint petersburg": "圣彼得堡",
    "st. petersburg": "圣彼得堡",
    "novosibirsk": "新西伯利亚",
    "yekaterinburg": "叶卡捷琳堡",
    "kyiv": "基辅",
    "kiev": "基辅",
    "tallinn": "塔林",
    "riga": "里加",
    "vilnius": "维尔纽斯",
    "belgrade": "贝尔格莱德",
    "zagreb": "萨格勒布",
    "ljubljana": "卢布尔雅那",
    "bratislava": "布拉迪斯拉发",
    "reykjavik": "雷克雅未克",
    "chisinau": "基希讷乌",
    # Oceania
    "sydney": "悉尼",
    "melbourne": "墨尔本",
    "brisbane": "布里斯班",
    "perth": "珀斯",
    "adelaide": "阿德莱德",
    "canberra": "堪培拉",
    "auckland": "奥克兰",
    "wellington": "惠灵顿",
    "christchurch": "基督城",
    # South America & Africa
    "são paulo": "圣保罗",
    "sao paulo": "圣保罗",
    "rio de janeiro": "里约热内卢",
    "fortaleza": "福塔莱萨",
    "buenos aires": "布宜诺斯艾利斯",
    "santiago": "圣地亚哥",
    "bogotá": "波哥大",
    "bogota": "波哥大",
    "lima": "利马",
    "johannesburg": "约翰内斯堡",
    "cape town": "开普敦",
    "cairo": "开罗",
    "lagos": "拉各斯",
    "nairobi": "内罗毕",
    "casablanca": "卡萨布兰卡",
}

CT_ASNS: frozenset[int] = frozenset(
    {
        4134,
        4809,
        4811,
        4812,
        4816,
        4847,
        17638,
        23650,
        23724,
        38283,
        58466,
        134762,
        134764,
        134768,
        134770,
        134774,
        136188,
    }
)
CU_ASNS: frozenset[int] = frozenset(
    {
        4837,
        4808,
        9929,
        10099,
        17621,
        17622,
        17623,
        17816,
    }
)
CM_ASNS: frozenset[int] = frozenset(
    {
        9808,
        9394,
        58807,
        58453,
        24400,
        24445,
        56040,
        56041,
        56042,
        56044,
        56045,
        56046,
        56047,
        56048,
    }
)
CN_CARRIER_LABELS: dict[str, str] = {
    "ct": "中国电信",
    "cu": "中国联通",
    "cm": "中国移动",
}

_ASN_CARRIER_ZH: dict[int, str] = {
    **{asn: "中国电信" for asn in CT_ASNS},
    **{asn: "中国联通" for asn in CU_ASNS},
    **{asn: "中国移动" for asn in CM_ASNS},
    4538: "中国教育网",
    7497: "中国科技网",
    7641: "中国广电",
    37963: "阿里云",
    45102: "阿里云国际",
    45090: "腾讯云",
    132203: "腾讯云国际",
    55990: "华为云",
    136907: "华为云",
    137718: "火山引擎",
    55967: "百度云",
    135377: "优刻得",
    13335: "Cloudflare",
    16509: "AWS",
    15169: "Google",
    8075: "Microsoft",
    24940: "Hetzner",
    16276: "OVH",
    14061: "DigitalOcean",
    63949: "Linode",
}

_ASN_DIGITS_RE = re.compile(r"(?:AS[\s\-]*)?(\d+)", re.IGNORECASE)

_CARRIER_ZH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"china\s*telecom|chinanet|chinatelecom", re.IGNORECASE), "中国电信"),
    (re.compile(r"china\s*unicom|china169|cncgroup|cnc\s*group", re.IGNORECASE), "中国联通"),
    (re.compile(r"china\s*mobile|\bcmnet\b|\bcmcc\b|china\s*tietong|henan\s*mobile", re.IGNORECASE), "中国移动"),
    (re.compile(r"china\s*broadnet|\bcbn\b", re.IGNORECASE), "中国广电"),
    (re.compile(r"china\s*education|\bcernet\b", re.IGNORECASE), "中国教育网"),
    (re.compile(r"alibaba|aliyun|alicloud", re.IGNORECASE), "阿里云"),
    (re.compile(r"tencent", re.IGNORECASE), "腾讯云"),
    (re.compile(r"huawei\s*cloud|huawei", re.IGNORECASE), "华为云"),
    (re.compile(r"volcano\s*engine|volcengine", re.IGNORECASE), "火山引擎"),
    (re.compile(r"baidu", re.IGNORECASE), "百度云"),
    (re.compile(r"ucloud", re.IGNORECASE), "优刻得"),
    (re.compile(r"chunghwa\s*telecom|\bhinet\b", re.IGNORECASE), "中华电信"),
    (re.compile(r"\bhkt\b|hong\s*kong\s*telecomm", re.IGNORECASE), "香港电讯"),
    (re.compile(r"\bpccw\b", re.IGNORECASE), "电讯盈科"),
    (re.compile(r"softbank", re.IGNORECASE), "软银"),
    (re.compile(r"korea\s*telecom", re.IGNORECASE), "韩国电信"),
)


def parse_asn_number(raw_asn: int | str | None) -> int:
    """Extract positive integer ASN from values like 4134, 'AS4134', or 'China Telecom AS4134'."""
    if raw_asn is None or isinstance(raw_asn, bool):
        return 0
    if isinstance(raw_asn, int):
        return raw_asn if raw_asn > 0 else 0
    text = str(raw_asn).strip()
    if not text:
        return 0
    m = _ASN_DIGITS_RE.match(text)
    if not m:
        m = re.search(r"(?:^|\b)AS\s*[-:]?\s*(\d+)\b", text, re.IGNORECASE)
    if not m:
        return 0
    try:
        val = int(m.group(1))
    except ValueError:
        return 0
    return val if val > 0 else 0


_NON_MAINLAND_CARRIER_HINTS = (
    "hong kong",
    "hkt",
    "pccw",
    "macau",
    "ctm",
    "taiwan",
    "chunghwa",
    "korea",
    "ntt",
    "kddi",
    "softbank",
    "singtel",
    "starhub",
)


def classify_cn_carrier(
    asn: int | str | None,
    network: str = "",
    *,
    country: str = "",
) -> str:
    """Classify a probe/node into 'ct' (Telecom), 'cu' (Unicom), 'cm' (Mobile), or ''."""
    asn_num = parse_asn_number(asn)
    if asn_num in CT_ASNS:
        return "ct"
    if asn_num in CU_ASNS:
        return "cu"
    if asn_num in CM_ASNS:
        return "cm"
    low = (network or "").lower()
    if any(k in low for k in ("china telecom", "chinatelecom", "chinanet", "ctcc", "中国电信")):
        return "ct"
    if any(k in low for k in ("china unicom", "china169", "cncgroup", "cnc group", "cucc", "中国联通")):
        return "cu"
    if any(k in low for k in ("china mobile", "cmnet", "cmcc", "china tietong", "henan mobile", "中国移动")):
        return "cm"
    if (country or "").strip().upper() == "CN" and not any(h in low for h in _NON_MAINLAND_CARRIER_HINTS):
        if "telecom" in low or "电信" in low:
            return "ct"
        if "unicom" in low or "联通" in low:
            return "cu"
        if "mobile" in low or "移动" in low:
            return "cm"
    return ""


def localize_country(country: str, *, use_zh: bool = True) -> str:
    """Convert an ISO-2 code or English country name to Chinese when use_zh is True."""
    raw = (country or "").strip()
    if not raw:
        return ""
    if not use_zh:
        return raw
    upper = raw.upper()
    if upper in COUNTRY_ZH:
        return COUNTRY_ZH[upper]
    return _COUNTRY_NAME_ZH.get(raw.lower(), raw)


def localize_region(region: str, *, use_zh: bool = True) -> str:
    """Convert an English region/province/state name to Chinese when use_zh is True."""
    raw = (region or "").strip()
    if not raw or not use_zh:
        return raw
    low = raw.lower()
    if low in REGION_ZH:
        return REGION_ZH[low]
    # Strip trailing " Province" / " Municipality" / " City"
    stripped = re.sub(r"\s+(?:province|municipality|autonomous region|city|prefecture|state)$", "", low)
    if stripped in REGION_ZH:
        return REGION_ZH[stripped]
    return raw


def localize_city(city: str, *, use_zh: bool = True) -> str:
    """Convert an English city name to Chinese when use_zh is True."""
    raw = (city or "").strip()
    if not raw or not use_zh:
        return raw
    low = raw.lower()
    if low in CITY_ZH:
        return CITY_ZH[low]
    stripped = re.sub(r"\s+city$", "", low)
    if stripped in CITY_ZH:
        return CITY_ZH[stripped]
    return raw


def localize_carrier(
    network: str,
    asn: int | str | None = None,
    *,
    use_zh: bool = True,
) -> str:
    """Convert common carrier/ISP names to concise labels, keeping ASN authoritative for CN 3-ISPs."""
    raw = (network or "").strip()
    asn_num = parse_asn_number(asn)
    if not use_zh:
        if raw:
            return raw
        if asn_num in CT_ASNS:
            return "China Telecom"
        if asn_num in CU_ASNS:
            return "China Unicom"
        if asn_num in CM_ASNS:
            return "China Mobile"
        fallback_name = _ASN_CARRIER_ZH.get(asn_num, "")
        return fallback_name if fallback_name.isascii() else ""
    # For authoritative CN 3-ISP ASNs, ASN takes precedence so grouping and display never disagree
    if asn_num in CT_ASNS:
        return "中国电信"
    if asn_num in CU_ASNS:
        return "中国联通"
    if asn_num in CM_ASNS:
        return "中国移动"
    if raw:
        for pattern, zh_name in _CARRIER_ZH_PATTERNS:
            if pattern.search(raw):
                return zh_name
    if asn_num in _ASN_CARRIER_ZH:
        return _ASN_CARRIER_ZH[asn_num]
    return raw


def format_node_location(country: str, city: str, *, city_name_zh: bool = True) -> str:
    """Format a multi-node country + city label with optional Chinese city translation."""
    country_label = localize_country(country, use_zh=True)
    city_clean = (city or "").strip()
    city_label = localize_city(city_clean, use_zh=city_name_zh) if city_clean else ""

    if country_label and city_label:
        # Avoid redundant "中国香港·香港", "新加坡·新加坡", "中国澳门·澳门", "卢森堡·卢森堡"
        if city_label.lower() == country_label.lower() or country_label.endswith(city_label):
            return country_label
        return f"{country_label}·{city_label}"
    return country_label or city_label or "未知节点"
