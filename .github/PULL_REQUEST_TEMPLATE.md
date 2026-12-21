<!--
Read CONTRIBUTING.md before opening a pull request.
Human-led pull requests can use a normal description.
For agent-led pull requests, disclose each AI tool and model, then paste the complete conversation directly in a collapsed <details> block in this PR body. External transcript links are not accepted.
-->

## Summary

<!-- What problem does this solve, and what changed? Link the issue it addresses. -->

## Parity notes

<!-- xray-rs targets 1:1 behaviour with upstream Xray-core. Name the upstream
     files/behaviour this mirrors, and call out any deliberate deviation.
     A file existing is not the same claim as its behaviour matching upstream. -->

## Verification

<!-- Paste the exact commands run and their results (pass/fail counts), e.g.:
     cargo fmt --check
     cargo clippy --locked --all-targets -j 2
     cargo test --locked -j 2
     State plainly what was not verified (platform, transport, interop direction). -->

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets -j 2`
- [ ] `cargo test --locked -j 2`
- [ ] Interop with upstream Xray-core checked in both directions, if wire behaviour changed (or explained why not)

## AI involvement

<!-- Delete if not applicable. If an AI agent selected the task or made key
     implementation decisions without ongoing human direction, this PR is
     agent-led: disclose each tool/model and paste the complete
     prompt-and-response record in a collapsed <details> block below. -->
