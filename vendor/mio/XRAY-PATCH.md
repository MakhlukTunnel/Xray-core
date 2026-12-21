# xray-rs Mio epoll receive-error patch

Pinned crates.io mio 1.2.5 archive SHA256:
`20521a903f02b0a573cd6840e9d0a5a0cc043d361fe924092cd70f8556cc9c4a`.
Selected transitively through `[patch.crates-io]`. No new root dependency or
feature is enabled. Tokio already selects its required Mio features with
default-features=false. Source manifests, lockfile and licenses are preserved.

Linux epoll `event::is_readable` now includes EPOLLERR, matching Go's
`runtime/netpoll_epoll.go`: an error wakes readers so recvmsg/read can report the
socket error. Mio still reports `is_error`; writable and closure logic are
unchanged. Other selectors/platforms are unchanged. No unsafe code is added.

Tokio 1.54.1's polling read direction and Interest::READABLE mask exclude the
separate Ready::ERROR flag. A connected UDP socket can therefore retain
SO_ERROR=ECONNREFUSED indefinitely with the Hub reader asleep. The root
`udp_hub_queue_buffer_close_and_read_error` reproduced this before the patch:
its receive timed out although the kernel held ECONNREFUSED. The same case
uses real loopback ICMP, with no injected production error or retry.
The independent Go observer confirms the Hub exits the read loop, closes the
receive cache and retains the socket until Close. Other transports retain
ordinary successful I/O; full regression tests are recorded in the roadmap.

Reconstruct with `python3 testing/parity/vendor_mio.py`: archive SHA256, patch
zero-fuzz and exact comparison of every file except these two metadata files.
