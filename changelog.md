## 更新内容

- 新增 `aghcore.query_log` 配置项和 WebUI 开关，可关闭查询历史日志写入
- WebUI 配置字段和规则源列表在未编辑时自动刷新，修改更新源启用状态会正确标记未保存；配置损坏时显示错误并禁用保存
- 配置损坏时 `stop`、`logs`、`debug`、`history`、`config path/list/set`、`iptables disable` 等控制命令仍可执行，`status --json` 返回 `config_error`
- 修复非 root `run_user` 运行所需的运行目录、日志目录和规则目录权限
- 修复顺序/负载均衡/轮询/并行模式下上游返回 SERVFAIL 不故障转移的问题
- HTTPS 上游和过滤源 URL 配置校验完整检查主机、端口和路径
- 过滤下载兜底超时统一为 180 秒，规则文件写盘增加 `fdatasync`
- 单查询合并等待队列增加上限，超出返回 BUSY/SERVFAIL
- 缓存命中时按客户端请求重写响应 Question 大小写，兼容 0x20 随机化
- 修复 `writeAll()` 写入返回 0 的死循环、`tailFile()` fd 泄漏；`tailFile` 改为末尾按块读取
- `coreLog` 合并为单次 write；`writeFileAtomic` 使用 `fdatasync`，日志裁剪/debug/PID 等非关键写入跳过同步
- 新增设备端测试脚本安装到 `/data/adb/aghcore/tests/`，WebUI 日志页增加“运行冒烟测试”和“运行性能基准”按钮
- `customize.sh` 安装按键等待改为单次阻塞，减少重复进程创建
- 简化高复杂度改动：移除 ready 状态文件、epoll 增量注册、UDP 共享 socket、后台规则线程加载、glob 分桶索引和独立 fetch worker；保留 TLS 取消、上游解析去重、缓存键/边界、chunked 下载和稳定性修复

## What's Changed

- Add the `aghcore.query_log` config option and WebUI toggle to disable query-history logging
- Auto-refresh WebUI fields and filter sources while not editing; mark filter-source enabled changes dirty; show config errors and disable saving when `agh.json` is invalid
- Keep control commands (`stop`, `logs`, `debug`, `history`, `config path/list/set`, `iptables disable`) usable with an invalid config, and return `config_error` from `status --json`
- Fix permissions for non-root `run_user` runtime/log/filter directories
- Fail over on upstream SERVFAIL in sequential, load-balance, round-robin and parallel modes
- Fully validate HTTPS upstream and filter-source URLs (host, port and path)
- Align filter-download timeout to 180 seconds and `fdatasync` downloaded rule files
- Bound coalesced query waiters and return BUSY/SERVFAIL beyond the limit
- Rewrite cached response Question casing for the requesting client to support 0x20 DNS randomization
- Fix `writeAll()` infinite loop on zero-byte writes and `tailFile()` fd leak; read `tailFile` backwards in chunks
- Merge `coreLog` to one write syscall; use `fdatasync` in `writeFileAtomic` and skip sync for non-critical log trim/debug/PID writes
- Install device smoke/benchmark scripts to `/data/adb/aghcore/tests/` and add run buttons in the WebUI logs page
- Make `customize.sh` key waiting a single blocking wait instead of repeated process polling
- Simplify over-engineered changes: remove the ready-state file, epoll incremental registration, shared UDP socket, background rule-loader thread, glob bucket index and separate fetch worker; keep TLS cancellation, resolver deduplication, cache-key limits, chunked downloads and stability fixes
