# strmatcher regex interop (increment 188)

`regex.go` is an independent Go peer built from the read-only
Xray-core baseline. It prints Match results for a pattern/input
matrix through `strmatcher.Regex.New` (the required-literals +
tail-guard prefilter), compared against the Rust `RegexMatcher`.

Build and run from the baseline checkout:

```sh
cd ~/workspace/projects/baselines/Xray-core
go build -o /tmp/xray-strmatcher188-go \
  ~/workspace/projects/xray-rs/testing/interop/strmatcher/regex.go
/tmp/xray-strmatcher188-go
```

The ignored Rust test `regex_matcher_interop_go` runs the driver
itself under `XRAY_STRMATCHER188_GO` and compares every line.
