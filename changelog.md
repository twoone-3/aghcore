## 更新内容

- 优化查询日志写入：按时间/大小批量刷盘，时间戳按秒缓存，避免每次查询同步写入
- 优化请求历史读取：从日志尾部倒序扫描，只解析当前页数据，并修复分页与总数统计
- 修复规则下载 chunked 响应解析的 O(N²) 拷贝问题，改用增量状态机判断结束
- 规则文件更新改为后台线程异步加载，不再阻塞 DNS 事件循环
- 改进 TLS/DoT/DoH 后台任务：支持取消与停止中断、bootstrap 解析按域名去重并带失败缓存、连接池失败只丢弃当前连接、定期清理空闲连接
- 支持 TLS completion 哈希索引，并为规则下载和连接增加取消检查
- 缓存键纳入 EDNS DO/ECS、RD/AD/CD 等语义字段，增加缓存键、ECS 和响应大小限制，TTL 上限 3600 秒
- UDP 上游复用共享 socket 并通过 ID 映射响应，随机 ID 改为批量读取 `/dev/urandom`
- 修复 TCP 客户端流水线请求丢失及悬空引用问题
- WebUI 轮询放宽到 30 秒，保存配置合并为单次原子 JSON patch，增加按命令超时、保存提示和局部历史行选中更新
- 修复 `writeConfigValue` 读取失败覆盖配置、`history --type OTHER`、规则更新 in-flight 卡死等问题
- IPv6 NAT 探测不再临时修改防火墙，关闭时完整清理 IPv4/IPv6 规则，处理 daemon inotify 溢出并补充 TCP 监听检测
- 保存配置按钮明确提示需重启核心生效

## What's Changed

- Batch query-log flushing by time/size and cache timestamp strings per second
- Read request history from the log tail, parse only the current page, and fix pagination and total counts
- Fix O(N²) chunked rule-download parsing with an incremental chunk scanner
- Load rule updates asynchronously in a background thread instead of blocking the DNS event loop
- Improve TLS/DoT/DoH jobs with cancellation/stop interruption, per-host bootstrap deduplication and failure caching, per-connection pool failure handling, and periodic idle-connection cleanup
- Add a TLS completion hash index and cancellation checks to rule downloads and connections
- Normalize cache keys with EDNS DO/ECS and RD/AD/CD flags, add cache-key/ECS/response size limits, and cap TTLs at 3600 seconds
- Reuse a shared UDP upstream socket with ID-based response dispatch, and batch `/dev/urandom` reads for random IDs
- Fix dropped DNS-over-TCP pipelined requests and dangling connection references
- Relax WebUI polling to 30 seconds, batch configuration saves into one atomic JSON patch, add per-command timeouts, save hints, and in-place history row selection
- Fix `writeConfigValue` overwriting configuration on read failure, `history --type OTHER`, stuck rule-update in-flight state, and related issues
- Stop `checkIpv6NatSupport` from modifying firewall rules, clean up all IPv4/IPv6 rules on stop, handle daemon inotify overflow, and check TCP listeners during startup
- Clarify in the WebUI that saved configuration requires a core restart
