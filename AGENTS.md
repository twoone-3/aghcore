# AGENTS.md

本文件面向在仓库中工作的自动化/编码代理，说明项目结构、构建方式、关键约定和容易踩坑的地方。

## 项目概述

AGH Core 是面向 Android root 环境（Magisk / KernelSU / APatch）的轻量 DNS 过滤转发模块。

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

## 核心架构

### 配置与路径

- 配置：`/data/adb/aghcore/agh.json`，严格 JSON，由内置 `json` 库解析。
- 固定路径常量：`native/src/constants.h`；不要把这些路径改成配置项。`AGH_CONFIG` 只用于调试覆盖 `agh.json` 路径。
- `native/src/options.cpp` 的 `optionsFromConfig` 负责把配置转换为运行参数和规则文件列表。

## 版本与发布约定

- 版本号统一使用语义化版本：`vMAJOR.MINOR.PATCH`（如 `v1.0.0`）。
- `versionCode` 为递增整数，从 `100` 开始，不使用日期版本。
- 发布前同步更新：
  - `module/module.prop` 的 `version` 与 `versionCode`
  - `update/version.json` 的 `version` 与 `versionCode`
  - `native/src/constants.h` 的 `AGHCTL_VERSION` / `AGHCORE_VERSION`
  - `changelog.md`
- `.github/workflows/pack.yml` 只接受 `v*` 标签，并校验 `^v[0-9]+\.[0-9]+\.[0-9]+$`。不要再加入日期标签兼容分支。
- `changelog.md` 发版时替换而不是追加旧版本；发布说明使用中英双语，先中文 `## 更新内容` 后英文 `## What's Changed`。
- 推送 `v*` 标签触发工作流构建并创建 Release。

## 提交与推送

- 改完代码后先向用户汇报修改内容和验证结果，**等用户确认后再执行 `git commit`**。
- **不要执行 `git push`**，推送由用户自己完成。

## 修改注意事项

- 保持 C++ 代码与现有风格一致（2 空格缩进、Google-ish 命名、无异常/RTTI 依赖）。
- 新增功能时尽量同时补齐：`aghctl` 帮助、配置校验/文档、WebUI 中英文文案、README/docs、changelog（仅当前版本，中英双语先中后英）。
