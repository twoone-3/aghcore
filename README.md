# AGH Core

[English](README_en.md) | 简体中文

![armv8 support](https://img.shields.io/badge/armv8-support-ef476f?logo=linux&logoColor=white&color=ef476f)
![License](https://img.shields.io/badge/License-MIT-9b5de5?logo=opensourceinitiative&logoColor=white)

AGH Core 是一个面向 Android root 环境的轻量 DNS 过滤转发核心模块，支持 Magisk、KernelSU 和 APatch。

模块 ID 为 `aghcore`，模块目录为 `/data/adb/modules/aghcore`；运行时数据放在 `/data/adb/aghcore`，不会改动旧标准版的 `/data/adb/agh`。

## 特性

- 本地 UDP/TCP DNS 核心，监听 `127.0.0.1:5591` 和 `[::1]:5591`（端口可配置）
- 支持 UDP/TCP 上游、DoT（TLS 1.2/1.3）和 DoH（HTTP/2，ALPN `h2`，无 HTTP/1.1 回退）
- 默认 `load_balance` 按健康和延迟自适应负载均衡，另支持 `round_robin` 顺序轮询失败切换和 `parallel` 并行竞速
- 支持 `||domain^`、`||domain*^` / `||domain?^` 域名通配符、`*glob*`、`@@` 例外、hosts 行、`$important`、`$badfilter`
- 支持多个规则更新源（`aghcore.filters`），各自独立定时、重试和启用
- 正向缓存、带 SOA 的负缓存和乐观缓存
- `agh.json` 统一配置，由项目内置 JSON 库解析，`aghctl config` 支持校验和规范化写回
- 模块管理页提供状态、查询统计、请求历史搜索、一键添加屏蔽/放行规则、查询/控制/核心日志、配置编辑和规则源管理
- 请求历史记录命中规则与来源，支持按域名/客户端、状态和类型筛选；屏蔽/放行规则写入独立用户规则文件并立即重载
- 通过 iptables/ip6tables 自动重定向系统 DNS；支持 IPv6 NAT 时自动转发 IPv6 DNS，否则自动阻断并让热点 DNS 保持可用
- 支持按 UID/用户名及地址列表绕过

## 安装

1. 从 [Release](https://github.com/twoone-3/aghcore/releases/latest) 下载 ZIP（`AGHCore_armv8.zip`，仅支持 ARMv8 设备）
2. 关闭系统设置中的“私人 DNS”
3. 在 Magisk / KernelSU / APatch 中安装模块并重启设备
4. 可在模块管理页查看状态、统计和日志，或编辑配置

> 本模块使用独立 ID `aghcore`，不会替换旧的标准版模块；两者的数据目录相互独立。卸载本模块只删除 `/data/adb/aghcore`。

## 文档

- [文档目录](docs/index.md)
- [配置说明](docs/zh/configuration.md)
- [开发与打包](docs/zh/develop.md)

## 鸣谢

- [AWAvenue Ads Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)
