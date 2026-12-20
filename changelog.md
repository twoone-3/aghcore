## 更新内容

- 使用专用数字 GID（`65000`）替代共享的 `net_raw` 组，用于识别 aghcore 自身的 iptables 流量
- 移除源端口范围 `RETURN` 绕过规则，避免应用通过绑定保留端口绕过 DNS 重定向
- 重新启用重定向时重建已有 iptables 链，清理过期的 owner/绕过规则
- 模块升级时自动将旧的 `run_group: "net_raw"` 配置迁移为专用 GID

## What's Changed

- Replace the shared `net_raw` group bypass with a dedicated numeric GID (`65000`) for identifying aghcore's own iptables traffic
- Remove the source-port range `RETURN` bypass rules to prevent apps from bypassing DNS redirection by binding reserved ports
- Rebuild existing iptables chains when re-enabling redirection so stale owner/bypass rules are cleared
- Migrate existing `run_group: "net_raw"` configuration to the dedicated GID during module upgrade
