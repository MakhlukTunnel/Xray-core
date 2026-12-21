# common/geodata rule parser interop (increment 194)

`rule_parser.go` is an independent Go peer built from the read-only
Xray-core baseline. It writes `geoip.dat`/`geosite.dat` assets with
codes RU/CN/IR and CN/GEOLOCATION-!CN (the same fixture the Rust
`rule_parser_test` writes through `geodat.pb.rs`) into a temp asset
directory, parses a fixed IP/domain rule matrix with the baseline
`geodata.ParseIPRules`/`ParseDomainRules`, and prints one canonical
line per rule — parsed shape or the full `illegal ... rule: ... >
...` error chain.

The ignored Rust test
`common::geodata::rule_parser_test::rule_parser_interop_go` renders
the same matrix through the Rust parser and compares every line.

Build and run from the baseline checkout (do not modify it):

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-rule-parser-go \
  ~/workspace/projects/xray-rs/testing/interop/rule_parser/rule_parser.go
/tmp/xray-rule-parser-go
XRAY_RULE_PARSER_GO=/tmp/xray-rule-parser-go \
  cargo test -j 1 --lib -- --ignored rule_parser_interop_go
```
