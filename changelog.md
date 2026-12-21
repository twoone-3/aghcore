## 更新内容

- 彻底移除遗留的保留源端口绑定和服务端按源端口丢包逻辑，上游 socket 改用系统正常临时端口
- 自身流量绕过仅依赖专用 GID `65000` 的 iptables owner 规则，避免误伤普通客户端 DNS 请求
- 清理未使用的代码字段和头文件

## What's Changed

- Completely remove the legacy reserved source-port binding and server-side source-port dropping; upstream sockets now use normal OS ephemeral ports
- Self-traffic bypass now relies solely on the dedicated GID `65000` iptables owner rule, avoiding false drops of normal client DNS queries
- Remove unused struct fields and includes
