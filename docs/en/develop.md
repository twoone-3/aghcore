# Development and Packaging

[← Back to documentation index](../index.md)

## Repository Layout

```text
.
├── module/
│   ├── agh.json         # default config template
│   ├── data/filters/    # default rule seed file
│   ├── webroot/         # module web UI
│   ├── customize.sh     # installer
│   ├── service.sh       # boot entry point: aghctl daemon
│   ├── action.sh        # root manager action button
│   ├── uninstall.sh     # uninstaller
│   ├── module.prop      # module metadata (id=aghcore)
│   └── META-INF/
├── native/
│   ├── src/             # aghctl and aghcore C++23 sources
│   └── third_party/     # mbedtls, nghttp2, json
├── docs/
├── update/              # update feed JSONs
├── pack.sh
├── xmake.lua
└── changelog.md
```

## Build and Package

Requires xmake and the Android NDK (`ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` / `NDK_HOME` or NDK under Android SDK):

```shell
./pack.sh
```

Repack existing binaries only:

```shell
SKIP_NATIVE_BUILD=1 ./pack.sh
```

Outputs: `build/AGHCore_armv8.zip`; ARMv8 only.

`xmake.lua` builds only the `aghctl` and `aghcore` targets; there is no `AGH_CORE_AGHCORE` macro or `aghctl_aghcore` variant. C++ targets use `-std=c++23 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections -static-libstdc++ -s`; mbedtls / nghttp2 use C11.

## Runtime Directories

- `/data/adb/aghcore`: runtime data (`agh.json`, `bin`, `data`, `logs`, `run`, `backups`)
- `/data/adb/modules/aghcore`: module directory (module ID `aghcore`)
- Update feed: `update/version.json`

## Releasing

- Versions use `vMAJOR.MINOR.PATCH` (for example `v1.0.0`). Pushing a `v*` tag triggers `.github/workflows/pack.yml` to build and create a GitHub Release.
- `module/module.prop` `version` must match the tag; `versionCode` is an incrementing integer starting at `100`.
- Update `module/module.prop`, `update/version.json` and `changelog.md` before a release.
- Keep `changelog.md` to the current release notes only: the workflow uses it directly as the GitHub Release body. Replace it for each release instead of accumulating old sections. Use bilingual sections with Chinese first (`## 更新内容`) and English second (`## What's Changed`).
