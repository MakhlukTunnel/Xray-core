# Baseline file and schema inventory

References and exact feature exclusions are in
[REFERENCE_BASELINES.md](../../md/REFERENCE_BASELINES.md).

```sh
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
python3 testing/parity/structure.py --check --require-all-paths
```

The first command writes `md/PARITY_STRUCTURE.json` and its Markdown summary.
`--check` only establishes that the inventory reflects the current tracked Go
baseline and local tracked/untracked target files. `--require-all-paths` also
fails when any required counterpart path is missing. Neither option claims
that a present Rust file is compiled, contains a real implementation, or matches
upstream tests. Keep that distinction when reporting results.

The comparison uses the same relative paths and replaces the final `.go`
suffix with `.rs`, including `.pb.go` and `_test.go`. Only `go.mod` and `go.sum`
have explicit Rust manifest mappings. There are no inferred aliases such as
`doc.go` to `mod.rs`; those remain visible differences for review. Sources for
all platforms and build tags are counted. Six whole feature directories are
excluded, matching the user's protocol/transport/mask exclusions; files that
mix included and excluded behavior remain required. Vendor dependencies are
not counted as baseline counterparts. Missing paths are not filled with stubs.

The 77 in-scope `.proto` files preserve the canonical Xray-core schemas, including
package names, options, reserved tags, fields and services. `--verify-schemas`
compares every file's SHA-256, compiles both complete schema sets with `protoc`,
and compares their descriptor sets byte for byte. This verifies contracts and
import closure; existing handwritten Rust `.pb.rs` files and runtime builders
still need field-by-field reconciliation. In particular the old DNS `Config`
Rust struct only retains a nameserver vector and does not implement the full
canonical DNS protobuf config. Canonical schemas do not enable features whose
runtime is absent or explicitly excluded.

Schema source: `/root/Xray-core`, commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`. These schemas are covered by the
upstream MPL-2.0 license, preserved at [LICENSE-XRAY-CORE](../../LICENSE-XRAY-CORE).
The repository's existing license file is retained separately.

TLS, HTTP, DNS, dokodemo, routing, stats command and shared network messages can be reproduced
from the reference schemas without modifying the baseline:

```sh
cargo run --locked --manifest-path testing/parity/protobuf/Cargo.toml -- --check
# Omit --check to write the generated files.
```

This small generator pins prost-build 0.13.5. It updates
`transport/internet/tls/config.pb.rs`, `proxy/http/config.pb.rs`,
`proxy/dns/config.pb.rs`, `proxy/dokodemo/config.pb.rs`,
`app/router/config.pb.rs`, `app/router/command/command.pb.rs`,
`app/stats/command/command.pb.rs` and `core/wire/xray.common.net.rs`. Generated
RPC types do not imply that the corresponding server method is implemented. It does not claim
the remaining handwritten generated counterparts have been converted.

## Cargo dependency feature flags

```sh
python3 testing/parity/dependency_features.py
```

This check scans local and vendored `Cargo.toml` files, excluding build output
directories. Every dependency declaration with explicit non-empty `features`
must also set `default-features = false`; its listed features remain the
deliberate feature selection.
