# astrbot_plugin_ping

面向 [AstrBot](https://github.com/AstrBotDevs/AstrBot) 的本地 Ping 网络诊断插件。默认使用 `/ping` 指令触发（可在 WebUI 配置页自由修改或新增触发词），内置纯 Python ICMP 探测引擎与自定义 DNS（UDP / TCP / DoH）解析引擎，支持查看 DNS 解析 IP、丢包率、往返延迟、解析失败诊断，支持指定仅 IPv4 / IPv6、Ping 次数与单次独立 DNS，并内置本地/内网 IP 安全拦截、IP 归属地查询开关与 Markdown 输出开关。

## 功能特性

- **内置纯 Python ICMP Ping（开箱即用，无需安装 `ping` 命令）**：内置基于 Python 标准库 `socket` 的纯 Python ICMP / ICMPv6 探测引擎（优先无特权 `SOCK_DGRAM` ICMP 套接字，自动回退 `SOCK_RAW`），在精简 Docker 容器（未装 `iputils-ping`）中也可直接开箱即用；同时保留系统 `ping` 自动回退（Windows 自动优先原生 `ping.exe`，Linux/macOS 权限受限时自动回退系统 `ping`）。
- **后台默认 DNS + 单次指令指定 DNS（零额外依赖）**：
  - 内置纯 Python RFC 1035（UDP DNS + TC 截断自动回退 TCP DNS）与 RFC 8484（DoH `application/dns-message`）解析器。
  - **后台配置**：可在 WebUI 直接下拉选择系统默认、阿里 DNS（`223.5.5.5`）、腾讯 DNSPod（`119.29.29.29`）、114、Cloudflare（`1.1.1.1`）、Google（`8.8.8.8`）、Quad9（`9.9.9.9`）、阿里/腾讯/CF/Google DoH，或选择「自定义」填入自建内网 DNS（如 `192.168.1.2:5353`）与任意 DoH URL。
  - **单次指令覆盖**：支持 `-d <DNS>` / `--dns <DNS>` / `-dns <DNS>` / `@<DNS>`（类似 `dig`），支持直接写 IP、自定义端口、DoH URL 或快捷别名（`ali` / `dnspod` / `cf` / `google` / `alidoh` / `cfdoh` / `system` 等），亦可在高级设置中关闭用户单次自定义 DNS 权限。
- **完整诊断信息**：展示 DNS 解析后的目标 IP 与协议族（IPv4/IPv6）、自定义 DNS 来源、发包/收包/丢包统计与丢包率、最小/平均/最大往返延迟（RTT）与 TTL；支持解析失败（如 NXDOMAIN / SERVFAIL / 超时）、全超时、容器缺权限等清晰提示。
- **灵活参数控制**：
  - 强制协议族：`-4` / `--v4` / `v4`（仅 IPv4）、`-6` / `--v6` / `v6`（仅 IPv6）。
  - 指定次数：`-c <次数>` / `-n <次数>` / `--count <次数>`，也支持简写 `/ping example.com 5`（受配置的最大次数上限保护）。
  - 自动提取粘贴的 URL、带端口地址或方括号 IPv6（如 `https://example.com/path`、`example.com:443`、`[2606:4700:4700::1111]`）。
- **本地/内网/保留 IP 安全拦截（默认开启）**：
  - 自动拦截回环地址（`127.0.0.0/8`、`::1`、`localhost`、`*.local`）、私有内网（`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`）、链路本地与云元数据网段（`169.254/16`、`fe80::/10`）、CGNAT（`100.64/10`）、未指定地址、组播与保留网段，以及 IPv4 映射 IPv6 地址（如 `::ffff:127.0.0.1`）。
  - **防 DNS 重绑定 & 防 SSRF**：校验域名解析出的全部 IP 后直连字面 IP；同时阻止聊天用户通过 `-d` / `@` 单次指定内网 IP 或解析到内网网段的 DoH URL（管理员在后台配置的自建内网 DNS 不受限制）。
  - 支持在高级设置中自定义额外禁止的 CIDR 网段或内网白名单。
- **可选 IP 地理位置回传（开关控制）**：
  - 开启后与本地 Ping 并发执行异步 IP 归属地查询（遇到致命探测错误立即取消不拖慢响应），内置总超时上限与短时内存缓存。
  - 内置 `ip-api.com`（支持中文地名）、`ipwho.is`、`ipinfo.io` 三个免密钥免费查询源，默认自动容错回退。
- **可选 Markdown 输出（开关控制）**：
  - 关闭时输出整洁纯文本并设置 `use_markdown(False)`；开启时输出 Markdown 排版并设置 `use_markdown(True)`，适配 QQ/微信 与 Telegram/Discord/QQ 官方机器人/WebChat 等不同平台。
- **可自定义触发指令**：
  - 默认 `/ping`，可在插件配置页修改为 `/p`、`/测速`、`!ping` 等任意触发词或配置多个别名。

## 安装与更新

### 方式一：通过 AstrBot WebUI 从 GitHub 安装（推荐）

1. 打开 AstrBot 管理面板，进入 **插件 → 已安装**（或点击右下角 **安装插件 `+`**）。
2. 选择通过 GitHub 仓库链接安装，输入：
   ```text
   https://github.com/x1BF52/astrbot_plugin_ping
   ```
3. 安装完成后，点击插件卡片的 **配置** 按需调整触发指令、默认 DNS、Markdown 开关、IP 位置回传开关及安全策略。
4. **更新提示**：如果你是在「禁用状态」下更新再启用的插件，AstrBot 可能仍缓存旧版 Python 模块；更新后在「启用状态」点击插件卡片上的 **重载插件**（或重启 AstrBot）即可确保新版完全生效。

### 方式二：手动克隆到插件目录

```bash
cd AstrBot/data/plugins
git clone https://github.com/x1BF52/astrbot_plugin_ping.git
```

确保运行环境已安装 `requirements.txt` 中的 `aiohttp>=3.9.0`，然后在 AstrBot 管理面板重载插件或重启 AstrBot。

## 指令用法

假设当前触发指令为默认的 `/ping`（如果在配置中修改了触发词，请替换为对应指令）：

| 指令示例 | 说明 |
| --- | --- |
| `/ping example.com` | 使用默认次数（默认 4 次）与默认 DNS Ping 目标域名或 IP |
| `/ping -4 example.com` 或 `/ping v4 example.com` | 仅解析并 Ping IPv4 地址 |
| `/ping -6 example.com` 或 `/ping v6 example.com` | 仅解析并 Ping IPv6 地址 |
| `/ping -c 5 example.com` 或 `/ping example.com 5` | 指定 Ping 次数为 5 次（受配置上限限制） |
| `/ping -d 223.5.5.5 baidu.com` | 单次指定使用 `223.5.5.5` 解析域名（支持 `-d` / `-dns` / `--dns`） |
| `/ping @8.8.8.8 example.com` | 使用 `dig` 风格 `@DNS` 简写单次指定 DNS |
| `/ping -d ali -4 -c 3 baidu.com` | 使用内置 DNS 预设别名（`ali`/`dnspod`/`114`/`cf`/`google`/`quad9`/`alidoh`/`txdoh`/`cfdoh`/`googledoh`/`system`） |
| `/ping -d https://dns.alidns.com/dns-query baidu.com` | 单次指定 DoH（DNS over HTTPS）服务器解析 |
| `/ping -d system baidu.com` | 当后台配了自定义 DNS 时，单次临时切回系统默认 DNS |
| `/ping` 或 `/ping --help` | 查看指令使用帮助 |

## 输出示例

**纯文本模式（`output_markdown: false`，默认）：**

```text
Ping 结果：example.com
解析 IP：93.184.216.34 (IPv4)
使用 DNS：阿里 DNS (223.5.5.5)
IP 位置：美国 | Edgecast Inc. (AS15133)
发包统计：发送 4 / 接收 4 / 丢失 0（丢包率 0.0%）
往返延迟：最小 142.1 ms / 平均 145.6 ms / 最大 150.2 ms（TTL 52）
```

**Markdown 模式（`output_markdown: true`）：**

```markdown
**Ping 结果**：`example.com`
- **解析 IP**：`93.184.216.34` (IPv4)
- **使用 DNS**：`阿里 DNS (223.5.5.5)`
- **IP 位置**：美国 · Edgecast Inc. (`AS15133`)
- **发包统计**：发送 `4` / 接收 `4` / 丢失 `0`（丢包率 `0.0%`）
- **往返延迟**：最小 `142.1 ms` / 平均 `145.6 ms` / 最大 `150.2 ms`（TTL `52`）
```

## 配置项说明

可在 AstrBot WebUI 插件配置页直接修改以下配置：

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `trigger_commands` | `list` | `["/ping"]` | 触发指令列表，支持替换或追加多个（如 `["/p", "/测速", "!ping"]`） |
| `dns_preset` | `string` | `"system"` | 默认 DNS 服务器预设：`system` / `alidns` / `dnspod` / `114` / `cloudflare` / `google` / `quad9` / `alidoh` / `dnspod_doh` / `cfdoh` / `googledoh` / `custom` |
| `custom_dns_server` | `string` | `""` | 当 `dns_preset` 选 `custom` 时展示，可填 `IP`、`IP:端口`、`tcp://IP:端口` 或 `https://...` DoH 地址 |
| `output_markdown` | `bool` | `false` | 是否使用 Markdown 格式输出（同步设置 `use_markdown` 标记） |
| `show_ip_location` | `bool` | `true` | 是否查询并回传解析后 IP 的地理位置与运营商信息 |
| `ip_geo_provider` | `string` | `"auto"` | IP 归属地查询源：`auto`（自动容错）/ `ip-api` / `ipwho` / `ipinfo` |
| `block_local_ip` | `bool` | `true` | 是否阻止本地、内网、回环、云元数据与保留 IP 的 Ping 与单次 DNS 请求 |
| `default_count` | `int` | `4` | 未指定次数时的默认 Ping 次数（1 ~ 10） |
| `max_count` | `int` | `10` | 允许用户单次指定的最大 Ping 次数（1 ~ 20） |
| `timeout_seconds` | `int` | `3` | 单包超时时间（秒，1 ~ 10） |
| `advanced.ping_backend` | `string` | `"auto"` | Ping 探测引擎：`auto`（Linux/Docker 优先内置纯 Python ICMP，Windows 优先系统 `ping`）/ `builtin` / `system` |
| `advanced.allow_custom_dns_command` | `bool` | `true` | 是否允许用户在指令中使用 `-d` / `--dns` / `@DNS` 单次指定 DNS |
| `advanced.dns_timeout` | `int` | `4` | 自定义 DNS 查询超时时间（秒，1 ~ 10） |
| `advanced.extra_blocked_cidrs` | `list` | `[]` | 额外禁止 Ping 的 IP 或 CIDR 网段 |
| `advanced.allowed_targets` | `list` | `[]` | 允许绕过本地 IP 拦截的白名单域名、IP 或 CIDR |
| `advanced.show_resolved_ip_list` | `bool` | `false` | 域名解析出多个 IP 时是否附带展示其他备选 IP |
| `advanced.show_per_packet_rtt` | `bool` | `false` | 是否展示每个数据包的往返延迟明细 |
| `advanced.ip_geo_timeout` | `int` | `4` | IP 归属地单次 HTTP 请求超时时间（秒） |
| `advanced.geo_proxy` | `string` | `""` | 可选 HTTP 代理地址（用于外部 IP 归属地接口与 DoH 请求） |

## 项目结构

```text
astrbot_plugin_ping/
├── main.py             # AstrBot Star 插件入口、动态触发词同步与配置读取
├── ping_service.py     # PingService 业务编排、指令参数解析与数据模型
├── dns_resolver.py     # 纯 Python DNS（系统 / UDP / TCP / DoH）与预设解析
├── icmp_probe.py       # 内置纯 Python ICMP/ICMPv6 引擎与系统 ping 回退
├── security.py         # 目标归一化与本地/内网/保留 IP 安全过滤
├── geo_lookup.py       # IP 归属地异步多源查询与 TTL 缓存
├── formatting.py       # 统一的纯文本 / Markdown 输出与帮助排版
├── _conf_schema.json   # AstrBot WebUI 可视化配置 Schema
├── metadata.yaml       # 插件元数据
├── requirements.txt    # Python 依赖（aiohttp>=3.9.0）
└── tests/              # 离线单元测试与模拟 AstrBot 集成测试
```

## Docker / 容器环境说明

本插件已**内置纯 Python ICMP/ICMPv6 探测引擎**，在官方精简 Docker 镜像中**无需再手动安装 `iputils-ping`**：

1. 默认 `auto` 模式下，Linux / Docker 环境会优先使用内置无特权 ICMP 套接字（`SOCK_DGRAM` + `IPPROTO_ICMP`）或原始套接字（`SOCK_RAW`），并在套接字权限受限时自动回退到系统 `ping` 命令。
2. 仅当宿主机/容器同时禁用了 `CAP_NET_RAW` 能力与 `net.ipv4.ping_group_range` 且未安装 `ping` 时才会提示权限不足；此时可在 Docker 启动参数中任选其一授予权限：
   - `--cap-add=NET_RAW`
   - 或 `--sysctl net.ipv4.ping_group_range="0 2147483647"`

## 本地测试（无需安装 AstrBot）

```bash
python -m unittest discover -s tests -v
```

## AI 声明 / AI Disclosure

本插件的代码实现、配置 Schema、单元测试及说明文档均由 AI 辅助生成与整理。  
使用前请注意：

1. 本插件通过内置 ICMP 套接字或系统原生 `ping` 命令执行**本地网络探测**，并支持自定义 DNS（UDP/TCP/DoH）解析；在公网群聊开放使用时建议保持「阻止本地/内网/保留 IP」开关开启，并合理设置最大 Ping 次数及是否允许单次自定义 DNS，以防止机器人被用于内网探测、SSRF 或资源滥用。
2. IP 地理位置与运营商信息来源于公开免费的第三方接口（`ip-api.com`、`ipwho.is`、`ipinfo.io`），公共 DNS/DoH 预设来自对应第三方公共服务商，其准确度、可用性与速率限制取决于对应服务商状态，不作 SLA 稳定性保证；如不希望向外发起额外查询，可在配置页关闭「回传解析 IP 的地理位置与运营商」并将默认 DNS 保持为「系统默认 DNS」。
3. 开源代码请在自行审查后部署于可信环境，作者与贡献者不对外部服务变动、网络策略限制或不当使用产生的风险承担责任。

## License

[MIT](LICENSE)
