## 更新内容

- 合并进行中的相同 DNS 查询，减少突发场景下的重复上游请求
- 支持取消超时或已完成的 TLS 上游任务，并增加任务截止时间和队列上限，避免上游抖动后 worker 队列堆积导致持续超时
- 增加 TLS worker 数量和连接池容量，复用空闲连接前检查存活状态，旧连接失败时清理对应上游连接池
- 修复后台缓存刷新失败时未释放 attempt 的问题
- 新增 `load_balance` 自适应上游负载均衡模式并设为默认，根据延迟、活跃请求数和失败冷却状态选择上游
- 配置、命令行参数和 WebUI 均支持 `load_balance`

## What's Changed

- Coalesce identical in-flight DNS queries to reduce duplicate upstream requests during bursts
- Cancel stale or timed-out TLS upstream jobs and enforce job deadlines and a queue limit to prevent worker backlog after upstream slowdowns
- Increase TLS worker and connection pool capacity, check idle socket health before reuse, and clear the upstream pool after a stale connection failure
- Fix attempt cleanup when a background cache refresh fails
- Add adaptive `load_balance` upstream mode and make it the default, selecting upstreams by latency, active requests and failure cooldowns
- Support `load_balance` in configuration, CLI options and the Web UI
