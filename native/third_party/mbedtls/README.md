# Mbed TLS (vendored subset)

Mbed TLS 3.6.2, Apache-2.0.  Only the headers and source files needed for the
TLS 1.2/1.3 client path used by `aghcore` (DoT/DoH upstreams) are vendored.
See `LICENSE` for the upstream license.

Local configuration: `config/agh_mbedtls_config.h` (TLS 1.2 + TLS 1.3 client,
X.509 verification, RSA/ECDSA ciphersuites, minimal PSA crypto for TLS 1.3;
no DTLS/server).
