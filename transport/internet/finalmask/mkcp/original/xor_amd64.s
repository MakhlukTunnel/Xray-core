# xor_amd64.s — x86-64 assembly counterpart of upstream xor_amd64.s
# (Go Plan 9 asm), kept for structure parity and as a reference port.
#
# This file is NOT assembled or linked into xray-rs:
#   * the crate forbids unsafe code ([lints.rust] unsafe_code = "forbid"
#     in Cargo.toml), so calling hand-written asm via extern "C" is not
#     an option without lifting that lint;
#   * build.rs does not invoke an assembler, and xor_amd64.rs simply
#     re-exports the safe implementations from xor.rs;
#   * the safe byte loops in xor.rs are what actually run, on every
#     architecture, and the compiler is free to vectorize them.
#
# Semantics (identical to xor.rs, which matches upstream behaviour):
#   xorfwd(x): for i in 4..len { x[i] ^= x[i-4] }          (forward)
#   xorbkd(x): for i in (4..len).rev() { x[i] ^= x[i-4] }  (backward)
# The Go original processes 4 bytes per iteration and assumes
# len % 4 == 0 (its loop only stops when the counter hits exactly 0).
# The Rust version, and the port below, handle any length, including
# len < 4 (no-op). Direction matters: each step reads a byte that a
# previous step in the same direction has already transformed, which
# is what makes xorbkd the inverse of xorfwd.
#
# ABI of the port below: System V AMD64 (Linux/macOS/BSD),
#   rdi = pointer, rsi = length. It is not the Go ABI (slice header on
#   the stack) and not the Windows x64 ABI (rcx/rdx); that mismatch is
#   another reason it cannot just be dropped into the build.
# Syntax: GNU assembler, Intel syntax. Assembling it standalone, e.g.
#   gcc -c xor_amd64.s -o /tmp/xor_amd64.o
# succeeds, but nothing in this project does so.

	.intel_syntax noprefix
	.text

	.globl	xorfwd
	.type	xorfwd, @function
xorfwd:
	cmp	rsi, 4
	jbe	.Lxorfwd_done		# len <= 4: nothing to do
	mov	rcx, 4			# i = 4
.Lxorfwd_loop:
	mov	al, byte ptr [rdi + rcx - 4]
	xor	byte ptr [rdi + rcx], al
	inc	rcx
	cmp	rcx, rsi
	jb	.Lxorfwd_loop
.Lxorfwd_done:
	ret
	.size	xorfwd, .-xorfwd

	.globl	xorbkd
	.type	xorbkd, @function
xorbkd:
	cmp	rsi, 4
	jbe	.Lxorbkd_done		# len <= 4: nothing to do
	lea	rcx, [rsi - 1]		# i = len - 1
.Lxorbkd_loop:
	mov	al, byte ptr [rdi + rcx - 4]
	xor	byte ptr [rdi + rcx], al
	dec	rcx
	cmp	rcx, 4
	jae	.Lxorbkd_loop
.Lxorbkd_done:
	ret
	.size	xorbkd, .-xorbkd

	.section .note.GNU-stack,"",@progbits
