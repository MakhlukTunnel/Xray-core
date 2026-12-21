# xray-rs socket2 patch

Pinned crates.io socket2 0.5.10 archive SHA256:
`e22376abed350d73dd1cd119b57ffccad95b4e585a7cda43e286245ce23c0678`.
The root selects this copy through `[patch.crates-io]`, disables default features
and enables only `all`, required for existing platform socket options. License,
manifest and published lockfile remain unchanged. No libc dependency is added
to xray-rs itself and its unsafe-code prohibition remains in force.

Five safe APIs are added:

- `recv_from_with_control` (Unix except Redox): takes initialized payload and
  ancillary byte buffers, returns copied bytes, control length, raw flags and
  sender address. Uses the existing recvmsg and zero-initialized address path.
  It passes no syscall input flags; in particular MSG_TRUNC is an output flag
  and cannot cause the returned length to exceed the supplied payload buffer.
- `set_recv_orig_dst_v4` and `set_recv_orig_dst_v6` (Linux, feature `all`): enable
  IP_RECVORIGDSTADDR/IPV6_RECVORIGDSTADDR with integer setsockopt arguments.
- `original_destination` (Linux, feature `all`): reads the TCP original
  destination through the IPv4/IPv6 option-80 getsockopt used by transparent
  Dokodemo redirect handling.
- `set_exclusive_address_use` (Windows): sets `SO_EXCLUSIVEADDRUSE`
  (`~SO_REUSEADDR` in Winsock) so a second listener cannot hijack a bound
  port the way Windows `SO_REUSEADDR` would allow; matches Go's listener.

The only new unsafe operations remain inside this dependency. Their comments
cover exclusive buffer lifetimes, initialized bytes and kernel address storage.
No syscall retries, payload retries or option-error suppression are added here.
The caller retains Go's nonfatal listener-option policy and IPv6/IPv4 fallback.

Reproduce the complete source with `python3 testing/parity/vendor_socket2.py`.
It checks the archive digest, applies XRAY-PATCH.diff with zero fuzz and compares
all files (except these two patch metadata files). Root differential UDP tests
exercise real IPv4/IPv6 sockets and the unmodified Go baseline independently.
This patch alone does not establish full UDP Hub lifecycle or TProxy parity.
