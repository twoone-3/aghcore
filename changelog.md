## 更新内容

- 修复 Mbed TLS 3.6.2 在 TLS 1.3 + PSA crypto 多线程并发下缺少线程保护导致的随机 `ERROR - This is a bug in the library`（`-0x006E`）和 TLS 握手失败；启用 `MBEDTLS_THREADING_C` / `MBEDTLS_THREADING_PTHREAD` 并补齐 `threading.c`

## What's Changed

- Fix random `ERROR - This is a bug in the library` (`-0x006E`) and TLS handshake failures caused by Mbed TLS 3.6.2 running TLS 1.3 + PSA crypto without threading protection; enable `MBEDTLS_THREADING_C` / `MBEDTLS_THREADING_PTHREAD` and add the missing `threading.c`
