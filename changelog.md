## v1.0.0

- Structured JSONL query history with matched rule, rule source, upstream and duration fields (rotated at 2 MiB)
- `aghctl history` search by text/status/type with offset/limit pagination
- Web UI "Request History" tab with an AdGuard Home-style clickable table, record details and one-click block/allow actions
- `aghctl rule add` writes deduplicated user rules to `data/user-rules.txt` and reloads the running core via `SIGHUP`
- Web UI DNS upstream and bootstrap server editors use multi-line textareas with one server per line
- Release versioning uses semantic versions (`vMAJOR.MINOR.PATCH`) with `versionCode` starting at `100`
