# M4 HTTPS compatibility matrix

Implementation date: 2026-07-29

| Client / case | Automated protocol gate | Release VM result | Evidence |
| --- | --- | --- | --- |
| Chrome HTTP/1.1 + HTTPS | transparent proxy gate passed | pending | capture client version, URL, CA thumbprint and audit event |
| Edge HTTP/2 + HTTPS | HTTP/2 reuse build gate passed | pending | capture ALPN, reused session and response hash |
| Firefox HTTPS | enterprise-root lifecycle implemented | pending | capture policy value, trust result and uninstall restoration |
| Office HTTPS | Windows trust lifecycle implemented | pending | capture application, endpoint and audit event |
| WebView2 HTTPS | Windows trust lifecycle implemented | pending | capture runtime version and endpoint result |
| Certificate pinning | explicit/transparent audited bypass implemented | pending | capture strict failure and configured bypass success |
| Mutual TLS | audited bypass implemented | pending | capture client-certificate handshake through bypass |
| WebSocket text/binary | WebSocket gate passed | pending | capture text, UTF-8 binary, fragmented and oversize verdicts |
| CA rotate/repair/remove | lifecycle API and UI build gate passed | pending | capture old/new thumbprints and trust-store cleanup |

The `Release VM result` column must only be changed after testing the packaged installer. A protocol-unit pass is not accepted as an application compatibility pass.
