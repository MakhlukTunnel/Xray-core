/* Counterpart of the baseline common/net/find_process_darwin.s
 * (//go:build darwin && !ios).
 *
 * The Go file defines three assembly trampolines that jump to the
 * libproc symbols imported with //go:cgo_import_dynamic, because Go
 * cannot call them directly without cgo:
 *
 *   TEXT libc_proc_pidinfo_trampoline<>(SB),NOSPLIT,$0-0
 *       JMP libc_proc_pidinfo(SB)
 *   TEXT libc_proc_pidfdinfo_trampoline<>(SB),NOSPLIT,$0-0
 *       JMP libc_proc_pidfdinfo(SB)
 *   TEXT libc_proc_pidpath_trampoline<>(SB),NOSPLIT,$0-0
 *       JMP libc_proc_pidpath(SB)
 *
 * Rust links the C ABI of /usr/lib/libproc.dylib directly, so no
 * trampoline is assembled into the binary. The equivalent tail-call
 * stubs would be:
 *
 *   .globl _xray_libc_proc_pidinfo_trampoline
 *   _xray_libc_proc_pidinfo_trampoline:
 *       b _proc_pidinfo            // arm64; jmp _proc_pidinfo on x86_64
 *   .globl _xray_libc_proc_pidfdinfo_trampoline
 *   _xray_libc_proc_pidfdinfo_trampoline:
 *       b _proc_pidfdinfo
 *   .globl _xray_libc_proc_pidpath_trampoline
 *   _xray_libc_proc_pidpath_trampoline:
 *       b _proc_pidpath
 *
 * The actual declarations live in the xray-rs-darwin-libproc helper
 * crate (common/net/darwin_libproc), which isolates the FFI the main
 * crate forbids. This file is kept as the structural counterpart and
 * is not compiled.
 */
