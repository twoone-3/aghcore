# 配置

[← 返回文档目录](../index.md)

## 模块管理页

如果使用 KernelSU、APatch 或支持 WebUI 的 Magisk，可通过模块列表中的“管理”进入页面，查看状态、查询统计、核心/控制/查询日志，编辑常用配置和规则更新源。

WebUI 的“DNS 上游”和“引导 DNS”使用多行文本框，每行填写一个服务器，保存时按行写入 `agh.json` 数组。

“请求历史”页可搜索历史 DNS 请求，按已拦截/已放行/已拒绝/失败状态和查询类型筛选并分页查看。点击记录可查看命中规则、规则来源、上游和耗时；被拦截的域名可一键放行，已放行的域名可一键屏蔽。规则写入 `/data/adb/aghcore/data/user-rules.txt` 并自动重载核心；能覆盖普通放行规则或重要拦截规则时，会自动附加 `$important`。

## 配置文件

配置位于 `/data/adb/aghcore/agh.json`，由项目内置的 `json` 库解析，格式为严格 JSON（不支持注释）。未知字段、类型错误、重复更新源名称和超范围数值会直接报错并定位到具体键；`aghctl config set` 校验后按 4 空格缩进和键名排序规范化写回。

```json
{
    "aghcore": {
        "block_mode": "zero_ip",
        "bootstrap": [
            "223.5.5.5",
            "119.29.29.29"
        ],
        "cache": 1024,
        "cache_optimistic": true,
        "query_log": true,
        "filter_interval": 86400,
        "filters": [
            {
                "enabled": true,
                "interval": 0,
                "name": "awavenue",
                "url": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt"
            }
        ],
        "rules": [],
        "timeout": 5000,
        "upstream_mode": "load_balance",
        "upstreams": [
            "https://doh.pub/dns-query",
            "https://dns.alidns.com/dns-query"
        ]
    },
    "module": {
        "enable_iptables": true,
        "ignore_dest_list": [],
        "ignore_src_list": [],
        "ignore_uid_list": [],
        "redir_port": 5591,
        "run_group": "65000",
        "run_user": "root",
        "startup_timeout": 120,
        "timezone": "Asia/Shanghai"
    },
    "schema_version": 1
}
```

### 命令行修改

```shell
aghctl config list                       # 列出可配置键
aghctl config get --json                 # 输出完整 JSON 配置
aghctl config get aghcore.cache          # 读取单个键
aghctl config set aghcore.cache 2048     # 修改数值
aghctl config set aghcore.rules '[]'     # 列表使用 JSON 数组
aghctl config set aghcore.filters \
  '[{"name":"awavenue","url":"https://example.com/rules.txt","enabled":true,"interval":3600}]'
aghctl config path                       # 输出配置路径
aghctl history --search example.com --status blocked --json
aghctl rule add allow example.com        # 写入用户规则并重载核心
aghctl rule add block example.com --important
```

列表字段接受 JSON 数组；也接受空格分隔字符串作为命令行简写（Web UI 使用这种方式），保存时写回 JSON 数组。`aghctl config set` 校验后原子重写整份 `agh.json`，会规范化缩进和键顺序。路径为固定内部常量，不在配置中暴露；`AGH_CONFIG` 仅用于调试时覆盖 `agh.json` 路径。

## `module`

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `enable_iptables` | `true` | 启用内置 iptables 重定向；设为 `false` 时只运行核心，需自行把系统/代理 DNS 指向 `127.0.0.1:5591` |
| `redir_port` | `5591` | DNS 重定向端口（`1..65535`），核心监听在 `127.0.0.1:<redir_port>` 和 `[::1]:<redir_port>` |
| `startup_timeout` | `120` | 应用 iptables 前等待 DNS 监听就绪的最长秒数（`1..3600`）；超时会跳过 iptables 以保证联网 |
| `run_user` / `run_group` | `root` / `65000` | 运行核心的用户与用户组；默认使用专用数字 GID `65000` 作为核心自身流量的 iptables owner 标记，避免借用系统 `net_raw` 组。自定义 GID 时需避开系统/应用已分配范围 |
| `ignore_dest_list` | `[]` | 绕过 iptables 的目的地址列表 |
| `ignore_src_list` | `[]` | 绕过 iptables 的源地址列表 |
| `ignore_uid_list` | `[]` | 绕过 DNS 重定向的 UID 或用户名列表（如 `"1052"`、`"dns_tether"`） |
| `timezone` | `Asia/Shanghai` | 传给核心与日志使用的时区 |

IPv6 DNS 自动处理：检测到 `ip6tables` NAT `REDIRECT` 可用时，IPv6 DNS 与 IPv4 一样转发到核心 `[::1]:<redir_port>`；不支持时自动阻断 IPv6 DNS，让解析器回退到 IPv4。IPv6 转发可用时热点 dnsmasq（UID `1052`）也会进入核心过滤；回退到阻断模式时自动放行 UID `1052` 的 IPv6 DNS，避免热点客户端无法解析。

## `aghcore`

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `upstreams` | `["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"]` | DNS 上游数组，不能为空。支持 UDP `IP[:端口]` / `udp://`、TCP `tcp://`、DoT `tls://主机[:端口]` / `dot://`（默认 853）、DoH `https://主机[:端口]/路径`（默认 443） |
| `upstream_mode` | `load_balance` | `load_balance`（默认）根据上游健康状态、延迟和当前活跃请求数自适应选择上游，失败上游会短暂冷却并自动恢复；`round_robin` 顺序轮询失败切换；`parallel` 并发竞速取最快有效响应 |
| `bootstrap` | `["223.5.5.5", "119.29.29.29"]` | 解析 DoT/DoH 上游域名使用的普通 IPv4 DNS 引导服务器，不能为空；省略端口时默认 `53` |
| `block_mode` | `zero_ip` | `zero_ip`：A 返回 `0.0.0.0`、AAAA 返回 `::`（TTL 10），其他类型 NODATA；`nxdomain`：返回 NXDOMAIN |
| `rules` | `[]` | 额外规则文件路径数组；用户规则 `/data/adb/aghcore/data/user-rules.txt` 始终加载。默认 `awavenue` 更新源首次安装会释放种子文件 `/data/adb/aghcore/data/filters/awavenue.txt`，之后由 `aghcore.filters` 管理和更新 |
| `cache` | `1024` | 缓存条数（`0..1000000`），`0` 关闭；缓存正向响应和带 SOA 的 NXDOMAIN/NODATA |
| `timeout` | `5000` | 单次上游尝试超时（毫秒，`100..60000`） |
| `cache_optimistic` | `true` | 缓存过期后 1 小时内可返回 TTL=0 的旧结果并后台刷新 |
| `query_log` | `true` | 是否写入 `/data/adb/aghcore/logs/query.log` 查询历史；关闭可减少磁盘写入，WebUI 请求历史将没有新记录 |
| `filter_interval` | `86400` | 更新源默认间隔（秒，`0..2592000`）；`0` 关闭所有自动更新 |

支持规则语法：`||domain^`（含 `||domain*^` / `||domain?^` 域名通配符）、`*substring*` / `*glob*`、`@@` 例外、hosts 行 `0.0.0.0 domain`、`$important`、`$badfilter`。DoH 使用 TLS 1.2/1.3 + HTTP/2（ALPN `h2`），不会回退 HTTP/1.1；TLS 证书校验使用 `SSL_CERT_DIR` 或 Android 系统 CA。

## `aghcore.filters` 规则更新源

每个源对应 `aghcore.filters` 数组中的一个对象：

| 键 | 必填 | 说明 |
| --- | --- | --- |
| `name` | 是 | 唯一名称，只允许字母、数字、`_`、`-`；下载保存到 `/data/adb/aghcore/data/filters/<name>.txt` |
| `url` | 是 | HTTPS 规则地址，最大下载 4 MiB，支持 HTTP 重定向 |
| `enabled` | 否 | 默认 `true`；`false` 时不更新，也不再加载其旧规则文件 |
| `interval` | 否 | 该源独立更新间隔（秒，`0..2592000`）；省略或 `0` 使用全局 `filter_interval` |

同一时间最多执行一个规则下载；失败按 `min(interval, 900)` 秒重试（最少 30 秒），不影响其他源和 DNS 查询。成功时先写 `<name>.txt.tmp` 再原子替换并重新加载规则。

## 目录结构

```text
/data/adb/aghcore/
├── bin/                    # 可执行文件
│   ├── aghctl
│   └── aghcore
├── agh.json                # 统一配置
├── data/
│   ├── filters/            # 规则列表文件（默认 awavenue.txt 种子及各 `aghcore.filters` 下载文件）
│   └── user-rules.txt      # 用户规则（初始为占位注释，Web UI / `aghctl rule add` 写入）
├── logs/
│   ├── core.log / core.log.1
│   ├── control.log
│   ├── query.log / query.log.1
│   └── debug-report.txt
├── run/
│   ├── aghd.lock
│   └── aghcore-stats.json
└── backups/                # 配置和升级备份
```

日志职责：

| 文件 | 职责 |
| --- | --- |
| `logs/core.log` | 核心进程 stdout/stderr：启动失败、上游/DoH/DoT 错误、规则加载错误；启动时轮转为 `core.log.1` |
| `logs/control.log` | `aghctl` 控制面事件：启动/停止、iptables、daemon、配置提示；超过 256 KiB 截断 |
| `logs/query.log` | DNS 请求历史，JSONL 每行一条记录（时间、客户端、域名、类型、状态、动作、命中规则及来源、上游、耗时）；超过 2 MiB 轮转为 `query.log.1`，`aghctl history` 同时搜索当前与轮转文件 |
| `logs/debug-report.txt` | 按需生成的完整诊断快照，每次覆盖 |
| `run/aghcore-stats.json` | 查询统计快照，供 `aghctl status --json` / Web UI 读取 |

模块 ID 为 `aghcore`，模块目录为 `/data/adb/modules/aghcore`；运行时数据目录为 `/data/adb/aghcore`，不修改旧版 `/data/adb/agh` 下的文件。卸载会删除 `/data/adb/aghcore`。
