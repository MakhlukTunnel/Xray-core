# Base64 reference probes

`generate.py` executes a test-only overlay against read-only primary
`/root/Xray-core/common/base64`. It records seven byte inputs in plain and gzip
formats and 94 decoding observations: prefixes, CR/LF, unused padding bits,
missing/invalid padding, original byte error offsets, invalid UTF-8 bytes,
gzip header options, header CRC, name-length limit, concatenated members,
truncation at each byte, checksum/size failures and malformed deflate.
The Rust decode/encode tests also reproduce upstream format scenarios.

`cli.py` executes 75 scenarios on actual Go and Rust executables in isolated temporary
directories. It compares raw stdout/stderr bytes, status and written files,
including all-byte input, file/stdin aliases, whitespace, help, Go boolean flag
parsing, positional flag termination, forced gzip and file errors. Go decoding
of Rust gzip output provides independent interoperability in that direction;
Go-encoded gzip fixtures are decoded by Rust in the opposite direction.

```sh
(cd /root/Xray-core && go build -o /tmp/xray-rs-base64-go-peer ./main)
python3 testing/interop/base64/generate.py --check
python3 testing/interop/base64/cli.py --go /tmp/xray-rs-base64-go-peer --rust /path/to/xray --check
```

The gzip envelope uses best compression, zero mtime and OS 255. The Rust
deflate backend can produce different compressed bytes than Go's compressor;
this probe verifies header and decoding interoperability, not identical
compressed bitstreams. Full gzip compressor algorithm parity, arbitrary
deflate error offsets, Go wrapped-error identities, all OS error strings, interrupted I/O, non-Unicode file
names on every platform and the rest of the CLI framework remain unproven.
No completion claim for those gaps is implied by these cases. `LICENSE-GO`
covers the Go standard-library decoder behavior port. Temporary overlay and
CLI directories are removed after their processes finish.
