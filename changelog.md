## v1.0.1

- Remove the duplicate always-loaded built-in rule list; default AWAvenue rules now use the single `awavenue` filter source seeded at `/data/adb/aghcore/data/filters/awavenue.txt`
- Preserve downloaded filter files on module upgrades and remove the legacy `builtin.txt`
- Seed a placeholder `user-rules.txt` on first install without overwriting existing user rules
- Sync the bundled AWAvenue seed file with upstream
- Update GitHub Actions release workflow to Node.js 24 actions, use the standard NDK output environment variable, and guard releases with a concurrency group
