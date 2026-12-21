# aghcore

`aghctl` is the control binary and `aghcore` is the lightweight DNS filtering/forwarding core for the AGH Core module.

## Build

Requires [xmake](https://xmake.io) and the Android NDK (ARMv8). From the repository root:

```shell
./pack.sh
```

`./pack.sh` discovers the NDK, builds both binaries for ARMv8, and creates `build/AGHCore_armv8.zip`. Use `SKIP_NATIVE_BUILD=1 ./pack.sh` to repack existing binaries.

Outputs: `build/native/armv8/aghctl` and `build/native/armv8/aghcore`.

The binaries are linked with `-static-libstdc++` and only need system `libc.so`, `libm.so`, `libdl.so` and `liblog.so`. The shipped binaries are stripped with `-s`; standard exceptions/RTTI and unwind tables are kept.

## Commands

```text
aghctl start
aghctl stop
aghctl toggle
aghctl status [--json] [--brief]
aghctl iptables enable|disable
aghctl logs [core|control|query] [n]
aghctl debug
aghctl daemon
aghctl config get [key|--json]
aghctl config set <dotted.key> <value>
aghctl config list|path
aghctl history [--json] [--search TEXT] [--status STATUS] [--type TYPE] [--offset N] [--limit N]
aghctl rule add <block|allow> <domain> [--important]
aghctl version
```

`aghctl history` searches the JSONL query history in `logs/query.log` and `logs/query.log.1`; each record carries the matched rule and its source, the upstream and the elapsed time. `aghctl rule add` appends a rule to the standalone user rules file `data/user-rules.txt` (always loaded by `aghcore`), deduplicates it, and sends `SIGHUP` to a running core so it reloads immediately. `--important` produces `||domain^$important` or `@@||domain^$important` for overriding lower-priority rules.

`config set` uses dotted keys (`module.redir_port`, `aghcore.upstreams`, `aghcore.filters`, ...), validates the JSON schema, and atomically rewrites `agh.json` in canonical form (sorted keys, 4-space indentation). `AGH_CONFIG` overrides the `agh.json` path; all other paths are fixed constants under `/data/adb/aghcore`.

The module ID is `aghcore` and its module directory is `/data/adb/modules/aghcore`; runtime data is isolated under `/data/adb/aghcore`.

## aghcore

`aghcore` listens on IPv4 and IPv6 UDP+TCP loopback (`127.0.0.1:5591` and `[::1]:5591` by default). It supports `||domain^`, `*substring*` / `*glob*`, `@@` exceptions, hosts lines, `$important` and `$badfilter`; upstreams support UDP/TCP (`IP[:PORT]` / `udp://` / `tcp://`), DoT (`tls://` / `dot://`) and DoH (`https://HOST[:PORT][/PATH]`) with TLS verification and connection reuse. Plain UDP/TCP hostnames are resolved through configured IPv4 bootstrap servers. `upstream_mode=load_balance` (default) adaptively selects healthy low-latency upstreams using latency, active requests and failure cooldowns; `round_robin` fails over in order; `parallel` races all upstreams for the first valid response. DoH uses HTTP/2 only (ALPN `h2`) via vendored nghttp2 and never falls back to HTTP/1.1.

Rule update sources are configured as objects in the `aghcore.filters` array in `agh.json` (multiple sources, optional per-source `interval`/`enabled`). Downloads go through the TLS worker pool, are serialized one at a time, written atomically to `/data/adb/aghcore/data/filters/<name>.txt`, and reloaded. Failed sources retry independently without dropping other rules.

Runtime layout under `/data/adb/aghcore`:

```text
bin/        aghctl and aghcore
agh.json    unified config
data/       filters/ (rule lists and downloaded filter sources)
data/       user-rules.txt (rules added from the Web UI / aghctl rule add)
logs/       core.log(.1), control.log, query.log(.1) (JSONL history), debug-report.txt
run/        aghd.lock and aghcore-stats.json
backups/    config and upgrade backups
```

## Layout

```text
native/
├── src/
│   ├── main.cpp             command dispatch
│   ├── aghctl.cpp/.h      process supervision, status, config writes
│   ├── config.cpp/.h      agh.json parser, validator and canonical writer
│   ├── constants.h        fixed directory roots, defaults, bounds and shared limits
│   ├── core_internal.h    private aghcore declarations
│   ├── dns_wire.cpp         DNS message parsing and response building
│   ├── rules.cpp            rule parsing and matching
│   ├── cache.cpp            TTL cache
│   ├── options.cpp          aghcore command-line options
│   ├── server.cpp           UDP/TCP server, upstream manager, main
│   ├── upstream_tls.h/.cpp DoT/DoH client (Mbed TLS, bootstrap, pooling)
│   ├── core_util.h        shared inline helpers
│   ├── runtime.cpp/.h     file/process/log helpers
│   ├── iptables.cpp         IPv4/IPv6 rule builder
│   ├── debug.cpp            diagnostic report builder
│   └── daemon.cpp           boot start + inotify disable-flag watcher
└── third_party/
    ├── mbedtls/             minimal Mbed TLS 3.6.2 subset for DoT/DoH
    ├── nghttp2/             nghttp2 1.71.0 C library for HTTP/2 DoH
    └── json/                bundled C++17 JSON parser/serializer
```

Build definition: `../xmake.lua`.
