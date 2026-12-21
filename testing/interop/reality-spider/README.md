# REALITY spider + dest interop probe

`reality_spider.py` proves increment 216 parity against official
Go, for both binaries:

- Spider crawl: a REALITY client dialing a plain TLS dest whose
  real certificate is x509-valid for the serverName (test CA via
  `SSL_CERT_FILE`) crawls it over HTTP/2 on the same connection
  (`spiderX` first, then concurrency × times href-following GETs
  with padding cookie and Referer), then refuses the connection.
  An untrusted dest certificate produces no crawl and an x509
  handshake failure.
- Fallback dest: unauthenticated TLS clients are mirrored to
  `dest`/`target` over a unix filesystem socket, an `@abstract`
  socket, an `@@abstract` NUL-padded socket, and a numeric port;
  `xver=1` prepends a PROXY protocol header to a TCP dest.

```sh
source ~/workspace/tools/dev-env.sh   # h2 python package
XRAY_GO_BIN=/path/to/go-xray XRAY_RS_BIN=/path/to/xray-rs \
  python3 testing/interop/reality-spider/reality_spider.py
```
