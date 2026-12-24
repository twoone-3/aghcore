# AGH Core

English | [简体中文](README.md)

![armv8 support](https://img.shields.io/badge/armv8-support-ef476f?logo=linux&logoColor=white&color=ef476f)
![License](https://img.shields.io/badge/License-MIT-9b5de5?logo=opensourceinitiative&logoColor=white)

AGH Core is a lightweight DNS filtering and forwarding module for rooted Android devices, supporting Magisk, KernelSU and APatch.

The module ID is `aghcore` and its module directory is `/data/adb/modules/aghcore`. Runtime data lives under `/data/adb/aghcore`; the legacy `/data/adb/agh` directory is left untouched.

## Features

- Local UDP/TCP DNS core listening on `127.0.0.1:5591` and `[::1]:5591` by default (port configurable)
- Plain UDP/TCP upstreams, DoT (TLS 1.2/1.3) and DoH (HTTP/2, ALPN `h2`, no HTTP/1.1 fallback)
- Default adaptive `load_balance` upstream mode, plus `round_robin` failover and `parallel` racing modes
- Rules: `||domain^`, `||domain*^` / `||domain?^` domain globs, `*glob*`, `@@` exceptions, hosts lines, `$important`, `$badfilter`
- Multiple rule update sources (`aghcore.filters`) with independent schedules, retries and enable flags
- Positive cache, SOA-based negative cache and optimistic cache
- Unified `agh.json` configuration parsed by the bundled JSON library, with validation and canonical writes via `aghctl config`
- Module web UI with status, statistics, request-history search, one-click block/allow rules, logs, configuration and filter-source management
- Request history records matched rules and sources, supports filtering by domain/client, status and type; block/allow rules go to a separate user rules file and reload the core immediately
- Automatic iptables/ip6tables DNS redirection: forwards IPv6 DNS when IPv6 NAT is available, otherwise blocks it while keeping hotspot DNS working
- Optional UID/username and address bypass lists

## Install

1. Download the ZIP from [Releases](https://github.com/twoone-3/aghcore/releases/latest) (`AGHCore_armv8.zip`; ARMv8 devices only)
2. Turn off Private DNS in Android settings
3. Install the module in Magisk / KernelSU / APatch and reboot
4. Use the module web UI for status, statistics, logs and configuration

> This module uses its own `aghcore` module ID and does not replace the legacy standard module. Their data directories are independent; uninstalling this module only removes `/data/adb/aghcore`.

## Documentation

- [Documentation index](docs/index.md)
- [Configuration](docs/en/configuration.md)
- [Development and packaging](docs/en/develop.md)

## Credits

- [AWAvenue Ads Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)
