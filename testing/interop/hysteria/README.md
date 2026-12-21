# Hysteria congestion interop

`congestion_config.py <rust-xray> <go-xray>` — increment 198.
Real JSON configs (socks → hysteria → freedom → TCP echo),
rust-client/go-server and go-client/rust-server, for
bbr-standard, bbr-aggressive, reno, brutal (1 mbps caps both
legs) and force-brutal. Brutal cases assert the transfer
actually takes seconds at the capped rate; bbr/reno assert
loopback-fast bulk echo. Needs UDP (run on the VPS) and
`openssl` for the self-signed server certificate
(pinned via `pinnedPeerCertSha256` on the client).
