## v1.0.2

- Replace the shared `net_raw` group bypass with a dedicated numeric GID (`65000`) for identifying aghcore's own iptables traffic
- Remove the source-port range `RETURN` bypass rules to prevent apps from bypassing DNS redirection by binding reserved ports
- Rebuild existing iptables chains when re-enabling redirection so stale owner/bypass rules are cleared
- Migrate existing `run_group: "net_raw"` configuration to the dedicated GID during module upgrade
