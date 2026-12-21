# Handler API wire fixtures

`xray_wire.json` contains protobuf text inputs and binary hex output from
`protoc` using Xray-core commit
`4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Regenerate with:

```sh
python3 app/proxyman/command/testdata/regenerate.py /root/Xray-core
```

The Rust tests compare all 22 Handler command messages against these independent
fixtures in both directions, including nested config/account messages, repeated
fields, a negative int64 expiration and a user count above uint32 range. Tests
also cover absent versus present-empty nested messages, truncated input, and
unknown fields. These tests establish message encoding compatibility; they do
not establish a running gRPC service or runtime handler mutation.
