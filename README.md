# astrbot_plugin_ping

面向 [AstrBot](https://github.com/AstrBotDevs/AstrBot) 的本地 Ping 网络诊断插件。默认使用 `/ping` 指令触发（可在 WebUI 配置页自由修改或新增触发词），支持查看 DNS 解析 IP、丢包率、往返延迟、解析失败诊断，支持指定仅 IPv4 / IPv6 与 Ping 次数，并内置本地/内网 IP 安全拦截、IP 归属地查询开关与 Markdown 输出开关。

## 功能特性

- **内置纯 Python ICMP Ping（开箱即用，无需安装 `ping` 命令）**：内置基于 Python 标准库 `socket` 的纯 Python ICMP / ICMPv6 探测引擎（优先无特权 `SOCK_DGRAM` ICMP 套接字，自动回退 `SOCK_RAW`），在精简 Docker 容器（未装 `iputils-ping`）中也可直接开箱即用；同时保留系统 `ping` 自动回退（Windows 自动优先原生 `ping.exe`，Linux/macOS 权限受限时自动回退系统 `ping`）。
- **完整诊断信息**：展示 DNS 解析后的目标 IP 与协议族（IPv4/IPv6）、发包/收包/丢包统计与丢包率、最小/平均/最大往返延迟（RTT）与 TTL；支持解析失败、全超时、容器缺权限等清晰提示。
- **灵活参数控制**：
  - 强制协议族：`-4` / `--v4` / `v4`（仅 IPv4）、`-6` / `--v6` / `v6`（仅 IPv6）。
  - 指定次数：`-c <次数>` / `-n <次数>` / `--count <次数>`，也支持简写 `/ping example.com 5`（受配置的最大次数上限保护）。
  - 自动提取粘贴的 URL、带端口地址或方括号 IPv6（如 `https://example.com/path`、`example.com:443`、`[2606:4700:4700::1111]`）。
- **本地/内网/保留 IP 安全拦截（默认开启）**：
  - 自动拦截回环地址（`127.0.0.0/8`、`::1`、`localhost`、`*.local`）、私有内网（`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`）、链路本地与云元数据网段（`169.254/16`、`fe80::/10`）、CGNAT（`100.64/10`）、未指定地址、组播与保留网段，以及 IPv4 映射 IPv6 地址（如 `::ffff:127.0.0.1`）。
  - **先解析后校验再直连 IP**：校验域名解析出的全部 IP 后，直接向 `ping` 传入校验通过的字面 IP，有效防止 DNS 重绑定（TOCTOU）与多记录绕过，并避免命令注入。
  - 支持在高级设置中自定义额外禁止的 CIDR 网段或内网白名单。
- **可选 IP 地理位置回传（开关控制）**：
  - 开启后与本地 Ping 并发执行异步 IP 归属地查询（不额外拖慢响应），展示国家/省市、运营商（ISP）与 ASN，并内置短时内存缓存。
  - 内置 `ip-api.com`（支持中文地名）、`ipwho.is`、`ipinfo.io` 三个免密钥免费查询源，默认自动容错回退。
- **可选 Markdown 输出（开关控制）**：
  - 关闭时输出整洁纯文本并设置 `use_markdown(False)`；开启时输出 Markdown 排版并设置 `use_markdown(True)`，适配 QQ/微信 与 Telegram/Discord/QQ 官方机器人/WebChat 等不同平台。
- **可自定义触发指令**：
  - 默认 `/ping`，可在插件配置页修改为 `/p`、`/测速`、`!ping` 等任意触发词或配置多个别名。

## 安装方法

### 方式一：通过 AstrBot WebUI 从 GitHub 安装（推荐）

1. 打开 AstrBot 管理面板，进入 **插件 → 已安装**（或点击右下角 **安装插件 `+`**）。
2. 选择通过 GitHub 仓库链接安装，输入：
   ```text
   https://github.com/x1BF52/astrbot_plugin_ping
   ```
3. 安装完成后，点击插件卡片的 **配置** 按需调整触发指令、Markdown 开关、IP 位置回传开关及安全策略。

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
| `/ping example.com` | 使用默认次数（默认 4 次）Ping 目标域名或 IP |
| `/ping -4 example.com` 或 `/ping v4 example.com` | 仅解析并 Ping IPv4 地址 |
| `/ping -6 example.com` 或 `/ping v6 example.com` | 仅解析并 Ping IPv6 地址 |
| `/ping -c 5 example.com` 或 `/ping example.com 5` | 指定 Ping 次数为 5 次（受配置上限限制） |
| `/ping -4 -c 3 1.1.1.1` | 组合参数：仅 IPv4 且 Ping 3 次 |
| `/ping` 或 `/ping --help` | 查看指令使用帮助 |

## 输出示例

**纯文本模式（`output_markdown: false`，默认）：**

```text
Ping 结果：example.com
解析 IP：93.184.216.34 (IPv4)
IP 位置：美国 | Edgecast Inc. (AS15133)
发包统计：发送 4 / 接收 4 / 丢失 0（丢包率 0.0%）
往返延迟：最小 142.1 ms / 平均 145.6 ms / 最大 150.2 ms（TTL 52）
```

**Markdown 模式（`output_markdown: true`）：**

```markdown
**Ping 结果**：`example.com`
- **解析 IP**：`93.184.216.34` (IPv4)
- **IP 位置**：美国 · Edgecast Inc. (`AS15133`)
- **发包统计**：发送 `4` / 接收 `4` / 丢失 `0`（丢包率 `0.0%`）
- **往返延迟**：最小 `142.1 ms` / 平均 `145.6 ms` / 最大 `150.2 ms`（TTL `52`）
```

## 配置项说明

可在 AstrBot WebUI 插件配置页直接修改以下配置：

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `trigger_commands` | `list` | `["/ping"]` | 触发指令列表，支持替换或追加多个（如 `["/p", "/测速", "!ping"]`） |
| `output_markdown` | `bool` | `false` | 是否使用 Markdown 格式输出（同步设置 `use_markdown` 标记） |
| `show_ip_location` | `bool` | `true` | 是否查询并回传解析后 IP 的地理位置与运营商信息 |
| `ip_geo_provider` | `string` | `"auto"` | IP 归属地查询源：`auto`（自动容错）/ `ip-api` / `ipwho` / `ipinfo` |
| `block_local_ip` | `bool` | `true` | 是否阻止本地、内网、回环、云元数据与保留 IP 的 Ping 请求 |
| `default_count` | `int` | `4` | 未指定次数时的默认 Ping 次数（1 ~ 10） |
| `max_count` | `int` | `10` | 允许用户单次指定的最大 Ping 次数（1 ~ 20） |
| `timeout_seconds` | `int` | `3` | 单包超时时间（秒，1 ~ 10） |
| `advanced.ping_backend` | `string` | `"auto"` | Ping 探测引擎：`auto`（自动：Linux/Docker 优先内置纯 Python ICMP，Windows 优先系统 `ping`）/ `builtin`（仅内置纯 Python ICMP）/ `system`（仅系统 `ping`） |
| `advanced.extra_blocked_cidrs` | `list` | `[]` | 额外禁止 Ping 的 IP 或 CIDR 网段 |
| `advanced.allowed_targets` | `list` | `[]` | 允许绕过本地 IP 拦截的白名单域名、IP 或 CIDR |
| `advanced.show_resolved_ip_list` | `bool` | `false` | 域名解析出多个 IP 时是否附带展示其他备选 IP |
| `advanced.show_per_packet_rtt` | `bool` | `false` | 是否展示每个数据包的往返延迟明细 |
| `advanced.ip_geo_timeout` | `int` | `4` | IP 归属地单次 HTTP 请求超时时间（秒） |
| `advanced.geo_proxy` | `string` | `""` | 可选 HTTP 代理地址（仅用于外部 IP 归属地接口） |

## Docker / 容器环境说明

本插件已**内置纯 Python ICMP/ICMPv6 探测引擎**，在官方精简 Docker 镜像中**无需再手动安装 `iputils-ping`**：

1. 默认 `auto` 模式下，Linux / Docker 环境会优先使用内置无特权 ICMP 套接字（`SOCK_DGRAM` + `IPPROTO_ICMP`）或原始套接字（`SOCK_RAW`），并在套接字权限受限时自动回退到系统 `ping` 命令。
2. 仅当宿主机/容器同时禁用了 `NET_RAW` 能力与 `net.ipv4.ping_group_range` 且未安装 `ping` 时才会提示权限不足；此时可在 Docker 启动参数中任选其一授予权限：
   - `--cap-add=NET_RAW`
   - 或 `--sysctl net.ipv4.ping_group_range="0 2147483647"`

## 本地测试（无需安装 AstrBot）

```bash
python -m unittest discover -s tests -v
```

## AI 声明 / AI Disclosure

本插件的代码实现、配置 Schema、单元测试及说明文档均由 AI 辅助生成与整理。  
使用前请注意：

1. 本插件通过内置 ICMP 套接字或系统原生 `ping` 命令执行**本地网络探测**，在公网群聊开放使用时建议保持「阻止本地/内网/保留 IP」开关开启，并合理设置最大 Ping 次数，以防止机器人被用于内网探测或资源滥用。
2. IP 地理位置与运营商信息来源于公开免费的第三方接口（`ip-api.com`、`ipwho.is`、`ipinfo.io`），其准确度、可用性与速率限制取决于对应服务商状态，不作 SLA 稳定性保证；如不希望向外发起额外查询，可在配置页关闭「回传解析 IP 的地理位置与运营商」。
3. 开源代码请在自行审查后部署于可信环境，作者与贡献者不对外部服务变动、网络策略限制或不当使用产生的风险承担责任。

## License

[MIT](LICENSE)
