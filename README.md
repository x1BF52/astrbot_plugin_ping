# astrbot_plugin_ping

面向 [AstrBot](https://github.com/AstrBotDevs/AstrBot) 的全能网络诊断插件，集成本地 **ICMP Ping**、**TCPing 端口握手测速**、**MTR 路由追踪**、**仅 DNS 模式（多 DNS / 多次解析对比）** 以及 **公共 API 全球多节点 Ping** 五大能力。默认支持 `/ping` 主指令及 `/mtr`、`/dns`、`/tcping`（`/tcpping`）、`/mping` 快捷指令（均可在 WebUI 配置页自定义或清空禁用），内置本地/内网 IP 安全拦截、IP 归属地查询开关与 Markdown 输出开关。

## 功能特性

- **内置纯 Python ICMP Ping（开箱即用，无需安装 `ping` 命令）**：
  - 基于 Python 标准库 `socket` 实现纯 Python ICMP / ICMPv6 探测（优先无特权 `SOCK_DGRAM` ICMP 套接字，自动回退 `SOCK_RAW`），精简 Docker 容器免装 `iputils-ping` 开箱即用；同时保留系统 `ping` 自动回退。
- **MTR 路由追踪（`/mtr` 或 `/ping mtr`）**：
  - 内置纯 Python 流水线并发 ICMP/ICMPv6 MTR 引擎，并支持自动回退系统 `mtr`、Windows `tracert` 与 Linux/macOS `traceroute`。
  - 支持 `-4`/`-6`、`-H`/`--hops` 自定义最大跳数、`-c` 每跳发包数；内置 **MTR 内网跳点脱敏**（默认开启，群聊中自动将宿主机局域网中间跳点显示为 `<内网跳点>`，避免泄露内网拓扑）。
- **仅 DNS 模式（`/dns` 或 `/ping dns`）**：
  - 支持同时向**多个 DNS 服务器**并发发起解析（支持 `-d ali,dnspod,cf,google`、`@ali @cf` 或 `-d all`），并支持通过 `-c <次数>` 对每个 DNS **连续解析多次**，输出每次平均/最小/最大解析延迟、成功率、TTL、CNAME 链，并自动检测多次解析是否变化及多节点一致性（快速排查 GeoDNS / CDN / DNS 污染）。
  - 支持查询指定记录类型：`-t A` / `AAAA` / `CNAME` / `MX` / `TXT` / `NS` / `PTR`。
- **TCPing 端口握手测速（`/tcping`、`/tcpping` 或 `/ping tcp`）**：
  - 纯 Python 异步 TCP 三次握手测速，无需任何特殊权限，可穿透禁 ICMP Ping 的目标。
  - 支持 `example.com:443`、`[ipv6]:443`、`example.com 443`、`-p 443` 以及自动识别 `https://`（443）/ `http://`（80）默认端口，清晰区分连接成功、端口拒绝（Connection Refused）与防火墙超时。
- **公共 API 全球多节点 Ping（`/mping` 或 `/ping multi`）**：
  - 内置 **Globalping API v1** 与 **Check-Host.net JSON API** 两个免费免密钥公共数据源，默认 `auto` 自动容错回退（Globalping 限流或异常时自动切换 Check-Host），亦支持选填 Globalping 免费个人 Token 提升频率上限。
  - 支持 `-l HK,JP,SG,US,DE` 指定全球地区、`--nodes <数量>` 指定节点数、`-4`/`-6` 强制协议族、`--provider <auto|globalping|check-host>` 指定数据源，并按延迟排序展示各节点耗时、丢包率与多地解析 IP。
- **后台默认 DNS + 单次指令自定义 DNS（零额外依赖）**：
  - 纯 Python RFC 1035（UDP DNS + TC 截断自动回退 TCP DNS）与 RFC 8484（DoH `application/dns-message`）解析器，内置阿里、腾讯 DNSPod、114、Cloudflare、Google、Quad9 及对应 DoH 预设。
- **本地/内网/保留 IP 安全拦截（默认开启）**：
  - 自动拦截回环地址（`127.0.0.0/8`、`::1`、`localhost`、`*.local`）、私有内网（`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`）、链路本地与云元数据网段（`169.254/16`、`fe80::/10`）、CGNAT（`100.64/10`）及 IPv4 映射 IPv6 地址（`::ffff:127.0.0.1`），防 DNS 重绑定与单次 `-d` DNS SSRF。
- **可选 IP 地理位置回传 & Markdown 输出开关**：
  - 并发异步查询目标 IP 归属地与 ASN（`ip-api.com` / `ipwho.is` / `ipinfo.io` 自动容错 + TTL 缓存）。
  - 可在 WebUI 一键切换纯文本 / Markdown 输出并同步设置 `use_markdown` 标记。

## 安装与更新

### 方式一：通过 AstrBot WebUI 从 GitHub 安装（推荐）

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
| `/mtr 1.1.1.1` 或 `/ping mtr example.com` | 默认追踪最多 20 跳、每跳 3 包 |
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

### 5. 公共 API 全球多节点 Ping（`/mping` 或 `/ping multi`）

| 指令示例 | 说明 |
| --- | --- |
| `/mping cloudflare.com` 或 `/ping multi example.com` | 使用默认公共 API 从多地节点并发 Ping |
| `/mping -l HK,JP,SG,US,DE --nodes 6 github.com` | 指定节点地区与节点数量 |
| `/mping --provider check-host example.com` | 指定使用 Check-Host.net 接口（附带在线报告链接） |
| `/mping -6 -l US,DE,JP cloudflare.com` | 强制全球节点使用 IPv6 Ping（Globalping） |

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

**MTR 路由追踪（纯文本）：**

```text
MTR 路由追踪结果：1.1.1.1
目标 IP：1.1.1.1 (IPv4)
目标位置：澳大利亚 | Cloudflare, Inc. (AS13335)
追踪信息：共 4 跳（已到达目标）| 每跳 3 包 | 引擎：内置纯 Python MTR
跳数  节点 IP                  丢包    平均/最小/最大(ms)
 1    <内网跳点>                0.0%  0.8/0.6/1.0
 2    100.64.0.1                0.0%  4.2/3.9/4.5
 3    *                       100.0%  *
 4    1.1.1.1                   0.0%  12.4/11.9/13.1
```

**多节点公共 API Ping（纯文本）：**

```text
多节点 Ping 结果：cloudflare.com
探测概览：接口 Globalping API | 可达节点 4/4
全局延迟：最快 2.1 ms / 均值 11.4 ms / 最慢 24.8 ms
解析 IP：104.16.132.229
中国香港·Hong Kong (Cloudflare AS13335)：平均 2.1 ms
日本·Tokyo (Linode AS63949)：平均 5.4 ms
德国·Frankfurt (Hetzner AS24940)：平均 13.3 ms
美国·Chicago (DigitalOcean AS14061)：平均 24.8 ms
```

## 项目结构

```text
astrbot_plugin_ping/
├── main.py                # AstrBot Star 插件入口、多指令动态触发词同步与配置读取
├── ping_service.py        # 统一参数解析与 Ping / TCPing / MTR / DNS / 多节点业务编排
├── dns_resolver.py        # 纯 Python DNS（系统 / UDP / TCP / DoH）与多 DNS 多次解析引擎
├── icmp_probe.py          # 内置纯 Python ICMP/ICMPv6 引擎与系统 ping 回退
├── tcp_probe.py           # 纯 Python 异步 TCPing 三次握手测速引擎
├── mtr_probe.py           # 纯 Python 流水线 MTR 引擎与系统 mtr/tracert/traceroute 解析回退
├── multiping_service.py   # 公共 API 多节点 Ping 客户端（Globalping v1 + Check-Host.net）
├── security.py            # 目标归一化、端口提取与本地/内网/保留 IP 安全过滤
├── geo_lookup.py          # IP 归属地异步多源查询与 TTL 缓存
├── formatting.py          # 统一的纯文本 / Markdown 输出与各模式帮助排版
├── _conf_schema.json      # AstrBot WebUI 可视化配置 Schema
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
