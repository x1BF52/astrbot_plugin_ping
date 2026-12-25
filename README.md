# astrbot_plugin_ping

面向 [AstrBot](https://github.com/AstrBotDevs/AstrBot) 的全能网络诊断插件，集成本地 **ICMP Ping**、**TCPing 端口握手测速**、**MTR 路由追踪（含可选三网线路识别）**、**仅 DNS 模式（多 DNS / 多次解析对比）** 以及 **公共 API 国内三网 / 全球多节点 Ping、任意端口 TCPing、远程 MTR 与 HTTP 测速**。默认开启 Markdown 输出（适配 QQ 机器人等平台），支持 `/ping` 主指令及 `/mtr`、`/dns`、`/tcping`（`/tcpping`）、`/mping`、`/mtcping`（`/mtcpping`）、`/cnping`、`/mmtr`、`/cnmtr`、`/http` 快捷指令（均可在 AstrBot 插件配置页自定义或清空禁用）。

## 功能特性

- **内置纯 Python ICMP Ping（开箱即用，支持直接粘贴网址）**：
  - 基于 Python 标准库 `socket` 实现纯 Python ICMP / ICMPv6 探测（优先无特权 `SOCK_DGRAM` ICMP 套接字，自动回退 `SOCK_RAW` 与系统 `ping`）；直接发送 `/ping https://example.com:8443/path` 自动裁切主机名执行 ICMP Ping，结果结论前置并在全部超时时给出 TCPing 建议。
- **MTR 路由追踪（`/mtr` 或 `/ping mtr`）**：
  - 内置纯 Python 流水线并发 ICMP/ICMPv6 MTR 引擎，并支持自动回退系统 `mtr`、Windows `tracert` 与 Linux/macOS `traceroute`。
  - 默认每跳发送 **4** 个探测包；支持 `-4`/`-6`、`-H`/`--hops` 自定义最大跳数、`-c` 每跳发包数；默认开启每跳延迟与三网骨干线路特征识别（依据 IP 段与观测到的 ASN 标注 `CN2`、`163`、`9929`、`169`、`CMIN2`、`CMI`），丢包率/每跳 ISP/ASN 均可独立开关；内置 **本地与远程 MTR 内网跳点脱敏**（默认开启，群聊中自动将私有内网中间跳点显示为 `<内网跳点>`）。
- **仅 DNS 模式（`/dns` 或 `/ping dns`）**：
  - 支持同时向**多个 DNS 服务器**并发发起解析（支持 `-d ali,dnspod,cf,google`、`@ali @cf` 或 `-d all`），并支持通过 `-c <次数>` 对每个 DNS **连续解析多次**，输出每次平均/最小/最大解析延迟、成功率、TTL、CNAME 链，并自动检测多次解析是否变化及多节点一致性。
  - 支持自然输入记录类型（`/dns baidu.com AAAA` / `-t MX`）以及对公网 IP 自动反查 `PTR`（`/dns 1.1.1.1`），查询非 A/AAAA 记录时自动跳过不支持的 `system` 节点。
- **TCPing 端口握手测速（`/tcping`、`/tcpping` 或 `/ping tcp`）**：
  - 纯 Python 异步 TCP 三次握手测速，无需任何特殊权限，可穿透禁 ICMP Ping 的目标。
  - 支持 `example.com:443`、`example.com：443`、`[ipv6]:443`、`example.com 443`、`-p 443` 以及自动识别 `https://`（443）/ `http://`（80）默认端口，清晰区分连接成功、端口拒绝（Connection Refused）、混合失败与防火墙超时。
- **公共 API 国内三网 / 全球多节点 Ping、TCPing、远程 MTR 与 HTTP 测速（`/mping`、`/mtcping`、`/cnping`、`/mmtr`、`/cnmtr`、`/http`）**：
  - 内置 **Globalping API v1** 与 **Check-Host.net JSON API** 两个免费免密钥公共数据源，默认 `auto` 自动容错回退并共享总超时预算，亦支持选填 Globalping 免费个人 Token 提升频率上限；`/http` 在结果展示中自动隐藏 URL 查询参数避免泄露敏感令牌。
  - 全球默认包含国内节点（`CN`）及 `HK,JP,SG,US,DE`，支持 `-l 三网` / `-l CN,HK,JP,SG,US,DE` 以及自然中文地区简写（如 `/cnping 电信 cloudflare.com`、`/mping 日本 cloudflare.com`）。
  - **国内三区三网固定矩阵（`CnMatrix`）**：`/cnping` 默认使用 `cn9` 固定 9 槽位模型，缓存 Globalping 在线探针（15 分钟缓存 + 失败短退避），按 **华北 / 华东 / 华南 × 电信 / 联通 / 移动** 严格挑选合格节点（每格 `limit=1`，绝不用重复节点充数；缺失槽位明确显示「缺测」与「超时」严格区分；不足 9 节点抽样时使用组合优化最大化覆盖三区与三网；严禁降级到海外节点）。`/cnmtr` 默认抽样 3 节点并区分“追踪完成”与“到达目标”。
  - **多节点任意端口 TCPing**：`/mtcping`（别名 `/mtcpping`，或 `/mping -p <端口>`）通过 Globalping `protocol: TCP` 与 Check-Host `check-tcp` 发起**真实 TCP 三次握手**，支持任意端口（22、80、443、3306、25565 等）。
  - **慢任务轻反馈与简洁配置页**：耗时超过 1.5 秒的多节点/路由探测自动发送一次简短“正在探测，请稍候…”提示；快捷指令统一收拢至配置页 `shortcuts` 分组（向下兼容旧顶层配置键）；空参数 `/ping` 返回精简上手卡片，`/ping --help` 查看完整文档。
- **分级并发限流与单用户冷却（默认开启）**：
  - 本地轻量诊断与耗时远程任务分池并发限流（含排队超时保护与单用户重入保护），并按平台命名空间做单用户冷却（默认 3 秒，参数错误与 `--help` 不计冷却）。
- **后台默认 DNS + 单次指令自定义 DNS（零额外依赖）**：
  - 纯 Python RFC 1035（UDP DNS + TC 截断自动回退 TCP DNS）与 RFC 8484（DoH `application/dns-message`，禁用重定向并限制响应大小）解析器，内置阿里、腾讯 DNSPod、114、Cloudflare、Google、Quad9 及对应 DoH 预设。
- **本地/内网/保留 IP 安全拦截（默认开启）**：
  - 自动拦截回环地址（`127.0.0.0/8`、`::1`、`localhost`、`*.local`）、私有内网（`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`）、链路本地与云元数据网段（`169.254/16`、`fe80::/10`）、CGNAT（`100.64/10`）以及 IPv4-mapped / NAT64 / 6to4 / Teredo 等 IPv6 嵌入地址；关闭 `show_ip_location` 时严格不发起任何外部 IP 归属地请求。
- **可选 IP 地理位置回传 & Markdown 输出开关**：
  - 并发异步查询目标 IP 与 MTR 每跳 IP 归属地（`ip-api.com` / `ipwho.is` / `ipinfo.io` 自动容错 + TTL 缓存 + 批量查询）；本地 Ping / TCPing / DNS 默认开启运营商与 ASN 显示（`show_ip_isp`），MTR 与多节点探测默认仅显示地理位置，城市中文翻译（`city_name_zh`）默认开启，均可在插件配置页独立开关。
  - 可在 AstrBot 插件配置页一键切换纯文本 / Markdown 输出并同步设置 `use_markdown` 标记。

## 安装与更新

### 方式一：通过 AstrBot 管理面板从 GitHub 安装（推荐）

1. 打开 AstrBot 管理面板，进入 **插件 → 已安装**（或点击右下角 **安装插件 `+`**）。
2. 选择通过 GitHub 仓库链接安装，输入：
   ```text
   https://github.com/x1BF52/astrbot_plugin_ping
   ```
3. 安装完成后，点击插件卡片的 **配置** 按需调整触发指令、默认 DNS、多节点数据源、Markdown 开关与安全策略。
4. **更新提示**：更新后建议在插件「启用状态」下点击 **重载插件**（或重启 AstrBot）以确保新模块完全生效。

### 方式二：手动克隆到插件目录

```bash
cd AstrBot/data/plugins
git clone https://github.com/x1BF52/astrbot_plugin_ping.git
```

确保环境已安装 `requirements.txt` 中的 `aiohttp>=3.9.0`，然后在 AstrBot 管理面板重载插件或重启 AstrBot。

## 指令用法

所有功能既可通过 `/ping <子命令>` 触发，也可直接使用独立快捷指令（均可在后台自定义或清空禁用）：

### 1. 本地 ICMP Ping（`/ping`）

| 指令示例 | 说明 |
| --- | --- |
| `/ping example.com` | 使用默认次数（默认 4 次）与默认 DNS Ping 目标域名或 IP |
| `/ping -4 example.com` / `/ping -6 example.com` | 仅解析并 Ping IPv4 / IPv6 地址 |
| `/ping -c 5 example.com` 或 `/ping example.com 5` | 指定 Ping 次数为 5 次 |
| `/ping -d ali example.com` / `/ping @8.8.8.8 example.com` | 单次指定 DNS（支持 IP、DoH URL 或预设别名） |

### 2. MTR 路由追踪（`/mtr` 或 `/ping mtr`）

| 指令示例 | 说明 |
| --- | --- |
| `/mtr 1.1.1.1` 或 `/ping mtr example.com` | 默认追踪最多 20 跳、每跳 4 包 |
| `/mtr -H 15 -c 4 cloudflare.com` | 指定最大 15 跳、每跳发送 4 个探测包 |
| `/mtr -6 -d cf google.com` | 指定使用 Cloudflare DNS 解析并执行 IPv6 路由追踪 |

### 3. 仅 DNS 解析模式（`/dns` 或 `/ping dns`）

| 指令示例 | 说明 |
| --- | --- |
| `/dns baidu.com` 或 `/ping dns baidu.com` | 并发使用默认多组 DNS 解析并对比一致性 |
| `/dns -d ali,dnspod,cf,google github.com` | 同时向多个指定 DNS 并发解析（也支持 `@ali @cf`） |
| `/dns -d all -c 3 baidu.com` | 向内置全量公共 DNS 各连续解析 3 次，观察耗时抖动与结果变化 |
| `/dns -t mx -d ali qq.com` | 查询指定记录类型（支持 `A` / `AAAA` / `CNAME` / `MX` / `TXT` / `NS` / `PTR`） |

### 4. TCPing 端口测速（`/tcping`、`/tcpping` 或 `/ping tcp`）

| 指令示例 | 说明 |
| --- | --- |
| `/tcping github.com:443` 或 `/ping tcp github.com 443` | 对 443 端口执行 TCP 三次握手测速 |
| `/tcping -p 443 -c 5 -4 cloudflare.com` | 指定端口、次数与 IPv4 协议族 |
| `/ping -p 80 example.com` | 传入 `-p` 参数时自动进入 TCPing 模式 |
| `/tcping https://example.com` | 自动识别 HTTPS 默认端口 `443` |

### 5. 公共 API 国内三网 / 全球多节点 Ping、TCPing、远程 MTR 与 HTTP 测速

| 指令示例 | 说明 |
| --- | --- |
| `/mping cloudflare.com` 或 `/ping multi example.com` | 使用默认地区列表并发多节点 Ping（节点数默认自动跟随列表长度） |
| `/mtcping github.com:22` 或 `/mtcpping -l 三网 cloudflare.com 443` | 全球/国内多节点真实 TCP 握手测速（支持任意端口 1~65535，非仅 HTTP） |
| `/cnping cloudflare.com` 或 `/cnping github.com:443` | 国内电信/联通/移动三网多节点 Ping / TCPing |
| `/cnmtr 1.1.1.1` 或 `/cnmtr -p 443 cloudflare.com` | 国内电信/联通/移动三网远程 ICMP / TCP MTR |
| `/mmtr -l CN,HK,JP 1.1.1.1` | 全球多节点远程 MTR 路由追踪（`/mmtr` 默认节点数可在高级设置单独配置） |
| `/mping --provider check-host example.com` | 指定使用 Check-Host.net 接口（附带在线报告链接） |
| `/http -l CN,HK,JP,US https://www.cloudflare.com` | 全球多节点测试 HTTP/HTTPS 状态码与 DNS/TCP/TLS/TTFB 耗时 |

## 主要配置说明（AstrBot 插件配置页）

| 配置项 | 默认值 | 生效范围与说明 |
| --- | --- | --- |
| `output_markdown` | `true` | Markdown 格式输出开关（MTR 表格使用独立 ` ```text``` ` 等宽代码块） |
| `city_name_zh` | `true` | 多节点及 IP 归属地常见城市/运营商名称中文化 |
| `show_ip_isp` | `true` | 仅控制本地 **Ping / TCPing / DNS** 是否显示运营商与 ASN |
| `multiping_show_carrier` / `multiping_show_asn` | `true` / `false` | 独立控制多节点探测（`/mping`、`/mtcping`、`/mmtr`、`/http`）是否显示中文运营商名与 ASN；`/cnping` 与 `/cnmtr` 始终展示运营商并按三网分组 |
| `multiping_default_locations` | `CN+eyeball-network, HK, JP, SG, US, DE` | `/mping`、`/mtcping`、`/mmtr`、`/http` 共用的默认地区列表（国内默认优先非 IDC 普通网） |
| `multiping_default_nodes` | `0` | `/mping`、`/mtcping`、`/http` 默认节点数；`0` 表示自动等于默认地区列表长度 |
| `advanced.multimtr_default_nodes` | `3` | 仅控制 `/mmtr` 默认节点数（`0` 表示自动等于默认地区列表长度，上限 6） |
| `advanced.cn_default_locations` | `["cn9"]` | 控制 `/cnping`（默认 9 节点）与 `/cnmtr`（默认 3 节点）的国内三区三网策略（`cn9` 自动按华北/华东/华南 × 电信/联通/移动拉丁方格动态挑选在线节点，也可手动填城市列表） |
| `advanced.mtr_show_latency` / `mtr_show_loss` / `mtr_show_hop_isp` / `mtr_show_hop_asn` / `mtr_show_route_tag` | 全部 `false` | MTR（`/mtr`、`/mmtr`、`/cnmtr`）5 项独立显示开关；默认仅显示跳数、节点 IP 与地理位置 |
| `advanced.command_cooldown_seconds` | `3` | 单用户指令冷却时间（秒，`0` 为关闭，`--help` 不受限制） |

## 输出示例

**仅 DNS 多节点多次解析（纯文本）：**

```text
DNS 解析结果：example.com
查询概览：记录类型 A + AAAA | DNS 节点 4/4 | 每节点 3 次
一致性：各节点解析一致
阿里 DNS (223.5.5.5)：93.184.216.34 (TTL 300) — 成功 3/3, 均值 18.4 ms (16.2~21.0 ms)
腾讯 DNSPod (119.29.29.29)：93.184.216.34 (TTL 298) — 成功 3/3, 均值 22.1 ms (20.4~24.3 ms)
Cloudflare (1.1.1.1)：93.184.216.34 (TTL 300) — 成功 3/3, 均值 45.2 ms (43.1~48.0 ms)
Google (8.8.8.8)：93.184.216.34 (TTL 299) — 成功 3/3, 均值 52.7 ms (50.1~55.9 ms)
```

**MTR 路由追踪（纯文本，默认仅显示地理位置，延迟/丢包/机房名可在配置开启）：**

```text
MTR 路由追踪结果：1.1.1.1
目标 IP：1.1.1.1 (IPv4)
目标位置：澳大利亚
追踪信息：共 4 跳（已到达目标）| 每跳 4 包 | 引擎：内置纯 Python MTR
跳数  节点 IP      所在地
   1  <内网跳点>   内网
   2  202.97.33.1  中国 广东 广州
   3  *            -
   4  1.1.1.1      澳大利亚
```

**多节点公共 API Ping（默认仅显示地理位置，运营商与 ASN 可在配置页独立开启）：**

```text
多节点 Ping 结果：cloudflare.com
探测概览：接口 Globalping API | 可达节点 5/5
全局延迟：最快 2.1 ms / 均值 12.1 ms / 最慢 24.8 ms
解析 IP：104.16.132.229
中国·北京：平均 15.2 ms
中国香港：平均 2.1 ms
日本·东京：平均 5.4 ms
德国·法兰克福：平均 13.3 ms
美国·芝加哥：平均 24.8 ms
```

## 项目结构

```text
astrbot_plugin_ping/
├── main.py                # AstrBot Star 插件入口、并发限流冷却与配置读取
├── command_router.py      # 统一指令触发路由（遵循 wake_prefix、热同步与防重复回复）
├── ping_service.py        # 统一参数解析与 Ping / TCPing / MTR / DNS / 多节点业务编排
├── dns_resolver.py        # 纯 Python DNS（系统 / UDP / TCP / DoH）与多 DNS 多次解析引擎
├── icmp_probe.py          # 内置纯 Python ICMP/ICMPv6 引擎与系统 ping 回退
├── tcp_probe.py           # 纯 Python 异步 TCPing 三次握手测速引擎
├── mtr_probe.py           # 纯 Python 流水线 MTR 引擎与系统 mtr/tracert/traceroute 解析回退
├── multiping_service.py   # 公共 API 多节点 Ping / TCPing / 远程 MTR / HTTP 客户端（Globalping v1 + Check-Host.net）
├── domestic_matrix.py     # 国内三区 × 三网固定 9 槽位矩阵（CnMatrix）选点、复核与统计模型
├── security.py            # 目标归一化、端口提取与本地/内网/保留 IP 安全过滤
├── geo_lookup.py          # IP 归属地异步多源查询、批量查询与 TTL 缓存
├── localization.py        # 国家/地区/城市与常见运营商中文化映射
├── route_classifier.py    # 依据 IP 段与 ASN 的三网骨干线路特征识别（CN2/163/9929/CMIN2 等）
├── formatting.py          # 统一的纯文本 / Markdown 输出、东亚字符列对齐与各模式帮助排版
├── _conf_schema.json      # AstrBot 插件配置页 Schema
├── metadata.yaml          # 插件元数据
├── requirements.txt       # Python 依赖（aiohttp>=3.9.0）
└── tests/                 # 离线单元测试与模拟 AstrBot 集成测试
```

## Docker / 容器环境说明

1. **ICMP Ping** 与 **TCPing**、**仅 DNS 模式**、**多节点 API Ping** 在精简 Docker 容器中均可免装系统工具直接运行（其中 TCPing、DNS 与多节点 API 完全不需要任何网络特权）。
2. **MTR 路由追踪** 在内置引擎模式下需要 RAW ICMP 套接字权限（用于接收中间路由返回的 ICMP Time Exceeded）；如在无 `CAP_NET_RAW` 的容器中运行且未安装 `mtr` / `traceroute`，可在 Docker 启动参数中添加 `--cap-add=NET_RAW`。

## 本地测试（无需安装 AstrBot）

```bash
python -m unittest discover -s tests -v
```

## AI 声明 / AI Disclosure

本插件的代码实现、配置 Schema、单元测试及说明文档均由 AI 辅助生成与整理。  
使用前请注意：

1. 本插件执行本地 ICMP Ping、TCPing、MTR 路由追踪与自定义 DNS 查询，并支持调用公共多节点 Ping API；在公网群聊开放使用时建议保持「阻止本地/内网/保留 IP」与「隐藏 MTR 路径中的本地内网跳点 IP」开启，并合理限制最大发包数、跳数与节点数。
2. IP 归属地（`ip-api.com`、`ipwho.is`、`ipinfo.io`）、公共 DNS/DoH 预设及多节点 Ping 接口（`api.globalping.io`、`check-host.net`）均来自公开免费的第三方服务，其可用性、准确度与速率限制取决于对应服务商状态，不作 SLA 保证。
3. 开源代码请在自行审查后部署于可信环境，作者与贡献者不对外部服务变动、网络策略限制或不当使用产生的风险承担责任。

## License

[MIT](LICENSE)
