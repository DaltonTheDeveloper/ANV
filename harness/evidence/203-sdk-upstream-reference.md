# Official pinned SDK keyboard profile rationale

Official release tag `rust-v0.174.0` resolves via annotated tag `1aa9d8b4d3737552402b954ea6cd8a83e8307605` to commit `2d42293d1d32079068f1e4ed8aa70fdbf146ec01`. This is source rationale for the same SDK version; it does not prove the precise old native output or reproducible binary provenance.

- [Codex keyboard_modes.rs](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/tui/src/terminal_capabilities/keyboard_modes.rs#L22): lines22,32-58 recognize fixed `CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT=1`. Lines211-214 return before keyboard-mode output; lines224-244 otherwise emit DisableModifyOtherKeys and a flags PUSH. Lines249-263 select flag combinations5/7, with tests404-435; source predictions are not retrospective proof of old actual flag bytes.
- Same file lines295-305 unconditionally clean up keyboard reporting. Lines361-363 encode the exact zero ModifyOtherKeys reset `CSI>4;0m`. It may safely remain a guest-local no-op because this image profile never enables the protocol.
- [Codex tui.rs](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/tui/src/tui.rs#L256): lines256-276 enable bracketed paste/raw mode, call keyboard setup, then focus mode. Lines529-534 skip the keyboard startup probe when the explicit disable setting is active.
- [Cargo.lock](https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/Cargo.lock#L6598): lines6598-6601 pin crossterm to `openai-oss-forks/crossterm` commit `37ca4a27a9424ec5dbe6451f48c339d7b45f8d63`.
- [Pinned crossterm event.rs](https://github.com/openai-oss-forks/crossterm/blob/37ca4a27a9424ec5dbe6451f48c339d7b45f8d63/src/event.rs#L523): lines523-525 encode PUSH flags,552-554 encode cleanup POP `CSI<1u`.

Only public source was downloaded/read. It was never executed. The SDK binary/UI/model was not invoked locally. Clipboard/query/unknown-control refusal, host filtering, login/auth custody and outer guard authority are unchanged. Exact CSI>0u support was not added. The next actual guarded UI producer must qualify the entire stream.
