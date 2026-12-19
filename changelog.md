# Changelog

## v1.0.0

- Structured JSONL query history with matched rule, rule source, upstream and duration fields (rotated at 2 MiB)
- `aghctl history` search by text/status/type with offset/limit pagination
- Web UI "Request History" tab with an AdGuard Home-style clickable table, record details and one-click block/allow actions
- `aghctl rule add` writes deduplicated user rules to `data/user-rules.txt` and reloads the running core via `SIGHUP`
- Web UI DNS upstream and bootstrap server editors use multi-line textareas with one server per line
- Release versioning now uses semantic versions (`v1.0.0`) with `versionCode` starting at `100`

## 20261219

- Standalone ARMv8 AGH Core module (`aghcore`) with its own runtime directory and unified strict `agh.json` configuration
- IPv4/IPv6 loopback UDP/TCP listeners and automatic IPv6 DNS handling: redirect IPv6 DNS to the core when IPv6 NAT is available, otherwise block IPv6 DNS
- Tethering DNS handling: filter hotspot IPv6 queries through the core when IPv6 redirect works, and automatically allow the tethering dnsmasq (UID 1052) in IPv6 block mode
- Remove manual `block_ipv6_dns` and `bypass_tether_dns` settings
