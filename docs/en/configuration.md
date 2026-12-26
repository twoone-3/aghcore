# Configuration

[← Back to documentation index](../index.md)

## Module Web UI

With KernelSU, APatch or a WebUI-capable Magisk build, open the module's "Manage" page to view status, query statistics, core/control/query logs, edit common settings and manage rule update sources.

The Web UI uses multi-line textareas for "DNS Upstreams" and "Bootstrap DNS": enter one server per line, and saving stores them as arrays in `agh.json`.

The "History" tab searches past DNS requests, filters by blocked/allowed/refused/failed status and query type, and paginates the results. Selecting a record shows the matched rule, rule source, upstream and duration; blocked domains can be allowed and allowed domains can be blocked with one tap. Rules are written to `/data/adb/aghcore/data/user-rules.txt` and the core is reloaded automatically; `$important` is appended when needed to override normal allow rules or important block rules.

## Configuration File

Configuration lives at `/data/adb/aghcore/agh.json` and is parsed by the bundled `json` library. It is strict JSON (comments are not supported). Unknown keys, wrong types, duplicate filter names and out-of-range values fail immediately with the exact key path; `aghctl config set` validates and rewrites the file atomically with 4-space indentation and sorted keys.

```json
{
    "aghcore": {
        "block_mode": "zero_ip",
        "bootstrap": [
            "223.5.5.5",
            "119.29.29.29"
        ],
        "cache": 1024,
        "cache_optimistic": true,
        "query_log": true,
        "filter_interval": 86400,
        "filters": [
            {
                "enabled": true,
                "interval": 0,
                "name": "awavenue",
                "url": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt"
            }
        ],
        "rules": [],
        "timeout": 5000,
        "upstream_mode": "load_balance",
        "upstreams": [
            "https://doh.pub/dns-query",
            "https://dns.alidns.com/dns-query"
        ]
    },
    "module": {
        "enable_iptables": true,
        "ignore_dest_list": [],
        "ignore_src_list": [],
        "ignore_uid_list": [],
        "redir_port": 5591,
        "run_group": "65000",
        "run_user": "root",
        "startup_timeout": 120,
        "timezone": "Asia/Shanghai"
    },
    "schema_version": 1
}
```

### CLI Editing

```shell
aghctl config list                       # list editable keys
aghctl config get --json                 # full JSON config
aghctl config get aghcore.cache          # read one key
aghctl config set aghcore.cache 2048     # set an integer
aghctl config set aghcore.rules '[]'     # array uses JSON syntax
aghctl config set aghcore.filters \
  '[{"name":"awavenue","url":"https://example.com/rules.txt","enabled":true,"interval":3600}]'
aghctl config path                       # print the config path
aghctl history --search example.com --status blocked --json
aghctl rule add allow example.com        # add a user rule and reload the core
aghctl rule add block example.com --important
```

List fields accept JSON arrays; a space-separated string is also accepted as a CLI shorthand (used by the Web UI) and is stored as a JSON array. `aghctl config set` validates and atomically rewrites the whole `agh.json` with canonical indentation and key order. Paths are fixed internal constants and not exposed in config; `AGH_CONFIG` only overrides the `agh.json` path for debugging.

## `module`

| Key | Default | Description |
| --- | --- | --- |
| `enable_iptables` | `true` | Enable built-in iptables redirection; when `false`, only the core runs and you must point system/proxy DNS to `127.0.0.1:5591` |
| `redir_port` | `5591` | DNS redirect port (`1..65535`); the core listens on `127.0.0.1:<redir_port>` and `[::1]:<redir_port>` |
| `startup_timeout` | `120` | Seconds to wait for the DNS listener before applying iptables (`1..3600`); on timeout iptables is skipped to keep the device online |
| `run_user` / `run_group` | `root` / `65000` | User/group running the core; the default dedicated numeric GID `65000` marks the core's own sockets for iptables owner matching instead of borrowing the system `net_raw` group. Custom GIDs must avoid Android system/app ranges |
| `ignore_dest_list` | `[]` | Destination addresses bypassing iptables |
| `ignore_src_list` | `[]` | Source addresses bypassing iptables |
| `ignore_uid_list` | `[]` | UIDs or usernames bypassing DNS redirection (e.g. `"1052"`, `"dns_tether"`) |
| `timezone` | `Asia/Shanghai` | Timezone used by the core and logs |

IPv6 DNS is handled automatically: when `ip6tables` NAT `REDIRECT` is available, IPv6 DNS is forwarded to the core at `[::1]:<redir_port>` like IPv4; otherwise IPv6 DNS is blocked so resolvers fall back to IPv4. When IPv6 forwarding works, the tethering dnsmasq (UID `1052`) is also filtered by the core; in block mode UID `1052` is automatically allowed direct IPv6 DNS so hotspot clients keep resolving.

## `aghcore`

| Key | Default | Description |
| --- | --- | --- |
| `upstreams` | `["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"]` | DNS upstream array, must not be empty. Supports UDP `IP[:port]` / `udp://`, TCP `tcp://`, DoT `tls://host[:port]` / `dot://` (default 853), DoH `https://host[:port]/path` (default 443) |
| `upstream_mode` | `load_balance` | `load_balance` (default) adaptively picks healthy low-latency upstreams based on latency, active requests and failure cooldowns; `round_robin` tries upstreams in order with failover; `parallel` races all upstreams and takes the fastest valid response |
| `bootstrap` | `["223.5.5.5", "119.29.29.29"]` | Plain IPv4 DNS bootstrap servers for DoT/DoH hostnames, must not be empty; port defaults to `53` when omitted |
| `block_mode` | `zero_ip` | `zero_ip`: A returns `0.0.0.0`, AAAA returns `::` (TTL 10), other types NODATA; `nxdomain`: returns NXDOMAIN |
| `rules` | `[]` | Extra rule file paths; user rules at `/data/adb/aghcore/data/user-rules.txt` are always loaded. The default `awavenue` filter source seeds `/data/adb/aghcore/data/filters/awavenue.txt` on first install and is then managed and updated via `aghcore.filters` |
| `cache` | `1024` | Cache entries (`0..1000000`); `0` disables; caches positive answers and NXDOMAIN/NODATA with SOA |
| `timeout` | `5000` | Per-upstream attempt timeout in milliseconds (`100..60000`) |
| `cache_optimistic` | `true` | Serve stale entries with TTL 0 for up to 1 hour while refreshing in the background |
| `query_log` | `true` | Whether to write the query history log at `/data/adb/aghcore/logs/query.log`; disable to reduce disk writes (WebUI request history will have no new entries) |
| `filter_interval` | `86400` | Default update interval in seconds (`0..2592000`); `0` disables all automatic updates |

Supported rules: `||domain^` (including `||domain*^` / `||domain?^` domain globs), `*substring*` / `*glob*`, `@@` exceptions, hosts lines `0.0.0.0 domain`, `$important`, `$badfilter`. DoH uses TLS 1.2/1.3 + HTTP/2 (ALPN `h2`) and never falls back to HTTP/1.1; TLS verification uses `SSL_CERT_DIR` or Android system CA.

## `aghcore.filters` Rule Update Sources

| Key | Required | Description |
| --- | --- | --- |
| `name` | yes | Unique name containing only letters, digits, `_`, `-`; downloaded to `/data/adb/aghcore/data/filters/<name>.txt` |
| `url` | yes | HTTPS rule URL, max 4 MiB download, HTTP redirects followed |
| `enabled` | no | Default `true`; when `false` the source is not updated and its old rule file is no longer loaded |
| `interval` | no | Optional per-source interval in seconds (`0..2592000`); omitted or `0` uses global `filter_interval` |

At most one rule download runs at a time; failures retry after `min(interval, 900)` seconds (minimum 30 seconds) without affecting other sources or DNS queries. Successful downloads are written to `<name>.txt.tmp`, renamed atomically and reloaded.

## Directory Layout

```text
/data/adb/aghcore/
├── bin/                    # executables
│   ├── aghctl
│   └── aghcore
├── agh.json                # unified config
├── data/
│   ├── filters/            # rule lists (default awavenue.txt seed and `aghcore.filters` downloads)
│   └── user-rules.txt      # user rules (initially placeholder comments; Web UI / `aghctl rule add`)
├── logs/
│   ├── core.log / core.log.1
│   ├── control.log
│   ├── query.log / query.log.1
│   └── debug-report.txt
├── run/
│   ├── aghd.lock
│   └── aghcore-stats.json
└── backups/                # config and upgrade backups
```

Log ownership:

| File | Responsibility |
| --- | --- |
| `logs/core.log` | Core stdout/stderr: startup failures, upstream/DoH/DoT errors, rule load errors; rotated to `core.log.1` on start |
| `logs/control.log` | `aghctl` control events: start/stop, iptables, daemon, config messages; truncated above 256 KiB |
| `logs/query.log` | DNS request history as JSONL, one record per line (time, client, qname, type, status, action, matched rule and source, upstream, duration); rotated to `query.log.1` at 2 MiB; `aghctl history` searches both the current and rotated files |
| `logs/debug-report.txt` | On-demand full diagnostic snapshot, overwritten each time |
| `run/aghcore-stats.json` | Query statistics snapshot read by `aghctl status --json` / Web UI |

The module ID is `aghcore` and its module directory is `/data/adb/modules/aghcore`, while runtime data lives under `/data/adb/aghcore`; legacy files in `/data/adb/agh` are left untouched. Uninstalling removes `/data/adb/aghcore`.
