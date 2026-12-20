# AGENTS.md

本文件面向在仓库中工作的自动化/编码代理，说明项目结构、构建方式、关键约定和容易踩坑的地方。

## 项目概述

AGH Core 是面向 Android root 环境（Magisk / KernelSU / APatch）的轻量 DNS 过滤转发模块，仅支持 ARMv8。

- 模块 ID：`aghcore`
- 模块目录：`/data/adb/modules/aghcore`
- 运行时数据目录：`/data/adb/aghcore`
- 原生目标：`aghctl`（控制面）、`aghcore`（DNS 核心）
- WebUI：`module/webroot/` 静态页面，通过 `ksu.exec` / `ap.exec` 调用 `/data/adb/aghcore/bin/aghctl`

## 目录结构

```text
native/src/          C++23 源码
native/third_party/  mbedtls、nghttp2、json（非必要不要修改）
module/              模块脚本、默认 agh.json、WebUI、默认规则种子
module/data/filters/ 打包的默认规则种子（awavenue.txt）
docs/zh, docs/en     中英文文档
update/version.json  模块管理器更新源
.github/workflows/   标签触发的构建与 Release 工作流
xmake.lua            原生构建定义
pack.sh              构建并打包 build/AGHCore_armv8.zip
AGENTS.md            本文件
```

## 构建与检查

需要 xmake 和 Android NDK（`ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` / `NDK_HOME` 或 Android SDK 下的 NDK）。

```shell
./pack.sh                          # 构建 ARMv8 并打包
SKIP_NATIVE_BUILD=1 ./pack.sh      # 只重新打包现有二进制
```

输出：

- `build/native/armv8/aghctl`
- `build/native/armv8/aghcore`
- `build/AGHCore_armv8.zip`

本地直接调用 xmake 时：

```shell
xmake f -p android -a arm64-v8a -m release --ndk_sdkver=24 -o build/xmake/armv8 -y
xmake build -y
```

WebUI / 脚本检查：

```shell
node --check module/webroot/assets/index.js
node --check module/webroot/assets/locales/zh.js
node --check module/webroot/assets/locales/en.js
bash -n module/customize.sh
```

仓库没有自动化单元测试；修改后至少完成原生构建、JS 语法检查和 shell 语法检查。设备运行验证需在 Android 真机上进行。

## 核心架构

### 配置与路径

- 配置：`/data/adb/aghcore/agh.json`，严格 JSON，由内置 `json` 库解析。
- 固定路径常量：`native/src/constants.h`；不要把这些路径改成配置项。`AGH_CONFIG` 只用于调试覆盖 `agh.json` 路径。
- `native/src/options.cpp` 的 `optionsFromConfig` 负责把配置转换为运行参数和规则文件列表。

### 规则系统

规则只保存在文本文件中，不使用数据库。当前加载来源：

1. `aghcore.rules` 中列出的额外规则文件
2. 已启用的 `aghcore.filters` 对应文件 `/data/adb/aghcore/data/filters/<name>.txt`
3. 固定用户规则 `/data/adb/aghcore/data/user-rules.txt`（始终加载）

默认只使用一个内置规则来源：打包在 `module/data/filters/awavenue.txt` 的种子文件，安装时释放到 `/data/adb/aghcore/data/filters/awavenue.txt`，由默认 `awavenue` 更新源管理和更新。不要再增加无条件加载的 `builtin.txt`，否则会与 `awavenue` 规则重复。

规则语法（`native/src/rules.cpp`）：

- `||domain^`
- `*glob*` / `?`
- `@@` 例外
- hosts 行（`0.0.0.0` / `127.0.0.1` / `::` / `::1`）
- `$important`、`$badfilter`
- 不支持正则和未知修饰符，加载时跳过

匹配优先级（四层）：`allow_important > block_important > allow_normal > block_normal`。规则全部加载到内存；核心每 30 秒检查文件变化，也支持 `SIGHUP` 立即重载。`$badfilter` 跨所有规则文件生效。

### 查询历史与一键规则

- 查询历史写入 `logs/query.log`（JSONL），超过 2 MiB 轮转到 `query.log.1`。
- 每条记录包含：时间、客户端、域名、类型、状态、动作、命中规则与来源、上游、耗时等。
- `aghctl history` 读取当前与轮转日志，支持文本/状态/类型筛选和分页。
- `aghctl rule add <block|allow> <domain> [--important]` 写入 `data/user-rules.txt`（去重、原子写入），然后向运行中的核心发送 `SIGHUP`。
- 一键处理需要按当前规则优先级自动选择 `$important`；`@@...$important` 无法被普通拦截规则覆盖。
- WebUI 的“请求历史”页是类似 AdGuard Home 的可点击表格，点击行显示详情和屏蔽/放行按钮。

### 上游与 WebUI

- 上游支持 UDP/TCP、DoT（mbedTLS）、DoH（HTTP/2，ALPN `h2`，nghttp2）；**HTTP/3 尚未实现**。
- 上游和引导 DNS 在 WebUI 中使用多行文本框，每行一个服务器，保存到 `agh.json` 的 JSON 数组。
- WebUI 文案需要同时维护 `assets/locales/zh.js` 和 `assets/locales/en.js`；文档改动同步更新 `docs/zh/` 与 `docs/en/`。

## 版本与发布约定

- 版本号统一使用语义化版本：`vMAJOR.MINOR.PATCH`（如 `v1.0.0`）。
- `versionCode` 为递增整数，从 `100` 开始，不使用日期版本。
- 发布前同步更新：
  - `module/module.prop` 的 `version` 与 `versionCode`
  - `update/version.json` 的 `version` 与 `versionCode`
  - `native/src/constants.h` 的 `AGHCTL_VERSION` / `AGHCORE_VERSION`
  - `changelog.md`
- `.github/workflows/pack.yml` 只接受 `v*` 标签，并校验 `^v[0-9]+\.[0-9]+\.[0-9]+$`。不要再加入日期标签兼容分支。
- `changelog.md` 直接作为 GitHub Release 正文，**只保留当前版本的一段 `## ` 内容**；发版时替换而不是追加旧版本。工作流会校验只能有一个 `## ` 段。
- 推送 `v*` 标签触发工作流构建并创建 Release。

## 修改注意事项

- 不要修改 `native/third_party/`，除非明确需要升级依赖。
- 保持 C++ 代码与现有风格一致（2 空格缩进、Google-ish 命名、无异常/RTTI 依赖）。
- 修改规则来源、安装脚本或默认配置时，注意升级场景：不能覆盖已下载的规则文件，要清理旧的 `builtin.txt`。
- 固定路径和用户规则文件名不要随意改动；WebUI、`aghctl` 和文档都依赖这些常量。
- 新增功能时尽量同时补齐：`aghctl` 帮助、配置校验/文档、WebUI 中英文文案、README/docs、changelog（仅当前版本）。
- 当前历史记录是文件方案；在没有明确的大规模索引/聚合需求前，不要引入数据库。
