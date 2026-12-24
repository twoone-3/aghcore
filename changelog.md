## 更新内容

- 新增核心 watchdog：异常退出时自动移除 iptables DNS 重定向并重启核心，带重启退避和手动停止标记
- 新增 PID 文件快速状态检查，WebUI 与 daemon 不再频繁扫描整个 `/proc`
- 核心收到致命信号时向 `core.log` 写入 `fatal signal` 记录
- 默认引导 DNS 去掉 `:53`，省略端口时使用 53
- 默认上游顺序改为腾讯 DoH 在前、阿里 DoH 在后
- WebUI 规则更新源改为可横向滚动表格，使用编辑/删除图标按钮并支持编辑弹窗
- WebUI 请求历史筛选区改为紧凑工具栏，优化手机宽度布局

## What's Changed

- Add a core watchdog that removes iptables DNS redirects and restarts the core after an unexpected exit, with restart backoff and a manual-stop marker
- Add a PID-file fast path for status checks so the WebUI and daemon no longer scan all of `/proc` frequently
- Log `fatal signal` to `core.log` when the core receives a fatal signal
- Omit the default `:53` port from bootstrap DNS servers; port 53 is used when omitted
- Put Tencent DoH first and Alibaba DoH second in the default upstream order
- Replace the WebUI filter-source cards with a horizontally scrollable table with edit/delete icon buttons and an edit dialog
- Use a compact toolbar for WebUI request-history filters with improved mobile layout
