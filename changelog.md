# Changelog

## 20261218

- Split from AdGuardHomeForRoot as the standalone AGH Core module
- aghcore-only control flow with no legacy binary, YAML, password UI or variant build
- Keeps unified `agh.json` configuration parsed by the bundled JSON library, multiple `aghcore.filters` sources and the separated runtime directories
- Uses its own module ID `aghcore` with module directory `/data/adb/modules/aghcore` and runtime data under `/data/adb/aghcore`
- Targets ARMv8 only; removed legacy architectures and Portuguese locales
