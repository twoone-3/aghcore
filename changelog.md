## 更新内容

- 修复保留源端口范围误伤普通客户端 DNS 请求的问题，仅丢弃真正由自身回环产生的上游查询
- 防循环判断现在会同时检查回环来源、保留源端口以及上游请求 ID 或配置域名匹配

## What's Changed

- Fix the reserved source-port loop guard dropping legitimate client DNS queries; only genuinely looped self-generated upstream queries are discarded
- The loop check now verifies loopback source, reserved source port, and either an active upstream request ID or a configured upstream/filter hostname match
