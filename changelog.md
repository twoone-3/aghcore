# Changelog

## 20261219

- Standalone ARMv8 AGH Core module (`aghcore`) with its own runtime directory and unified strict `agh.json` configuration
- IPv4/IPv6 loopback UDP/TCP listeners and automatic IPv6 DNS handling: redirect IPv6 DNS to the core when IPv6 NAT is available, otherwise block IPv6 DNS
- Tethering DNS handling: filter hotspot IPv6 queries through the core when IPv6 redirect works, and automatically allow the tethering dnsmasq (UID 1052) in IPv6 block mode
- Remove manual `block_ipv6_dns` and `bypass_tether_dns` settings
