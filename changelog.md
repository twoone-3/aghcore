## 更新内容

- 域名规则 `||...^` 支持 `*` 和 `?` 通配符，例如 `||benchi22.*^`、`||ben*^`、`||*ben*^`，并同时支持子域名匹配、`@@` 放行、`$important` 和 `$badfilter`
- 更新中英文文档，补充域名通配符规则说明

## What's Changed

- Support `*` and `?` wildcards in `||...^` domain rules, such as `||benchi22.*^`, `||ben*^` and `||*ben*^`, including subdomain matching, `@@` exceptions, `$important` and `$badfilter`
- Update Chinese and English documentation with domain wildcard rule syntax
