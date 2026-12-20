# 开发与打包

[← 返回文档目录](../index.md)

## 仓库结构

```text
.
├── module/
│   ├── agh.json         # 默认配置模板
│   ├── data/filters/    # 默认规则种子文件
│   ├── webroot/         # 模块管理页
│   ├── customize.sh     # 安装脚本
│   ├── service.sh       # 开机启动 aghctl daemon
│   ├── action.sh        # root 管理器 action 按钮
│   ├── uninstall.sh     # 卸载脚本
│   ├── module.prop      # 模块元数据（id=aghcore）
│   └── META-INF/
├── native/
│   ├── src/             # aghctl 与 aghcore C++23 源码
│   └── third_party/     # mbedtls、nghttp2、json
├── docs/
├── update/              # 更新源 JSON
├── pack.sh
├── xmake.lua
└── changelog.md
```

## 构建与打包

需要 xmake 与 Android NDK（`ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` / `NDK_HOME` 或 Android SDK 内 NDK）：

```shell
./pack.sh
```

只打包已有二进制：

```shell
SKIP_NATIVE_BUILD=1 ./pack.sh
```

输出：`build/AGHCore_armv8.zip`，仅支持 ARMv8。

`xmake.lua` 只构建 `aghctl` 和 `aghcore` 两个目标，不再有 `AGH_CORE_AGHCORE` 宏或 `aghctl_aghcore` 变体。C++ 目标使用 `-std=c++23 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections -static-libstdc++ -s`；mbedtls / nghttp2 使用 C11。

## 运行时目录

- `/data/adb/aghcore`：运行数据（`agh.json`、`bin`、`data`、`logs`、`run`、`backups`）
- `/data/adb/modules/aghcore`：模块目录（模块 ID `aghcore`）
- 更新源：`update/version.json`

## 版本发布

- 版本号统一使用 `vMAJOR.MINOR.PATCH`（例如 `v1.0.0`），推送 `v*` 标签会触发 `.github/workflows/pack.yml` 构建并创建 Release。
- `module/module.prop` 的 `version` 必须与标签一致；`versionCode` 为递增整数，从 `100` 开始。
- 发布前同步更新 `module/module.prop`、`update/version.json` 与 `changelog.md`。
- `changelog.md` 只保存当前版本的发布说明（工作流直接用它作为 Release note），采用中英双语，先中文 `## 更新内容` 后英文 `## What's Changed`；发版时替换为本次版本内容，不要累积旧版本说明。
