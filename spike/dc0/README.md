# DC0 spike: the media stack on Windows (not for merge)

CALLS-PLAN §14.4 DC0. A throwaway rig to try LiveKit's Rust bindings
(`libwebrtc` 0.5.0 over `webrtc-sys` 0.4.0) as DD1's media stack. Nothing
here is part of the desktop's build, and nothing here is shipped.

- `fetch.sh` downloads the two crates and LiveKit's prebuilt libwebrtc
  (tag `webrtc-a6e4448`) into `vendor/`, checks each SHA-256, and applies
  `patches/0001-key-provider-options.patch`. The patch passes two
  key-provider options through the bindings: `discard_frame_when_cryptor_not_ready`
  and `key_size`.
- `rig/` is one audio call between two processes on one machine. Signalling
  goes through files in a folder, and there are host candidates only: no
  server, no TURN, no credential of any kind. Frames are encrypted both ways
  with the key-provider options of VAULT-MESSAGING §10.10.
- `run.sh NAME "CALLER FLAGS" "CALLEE FLAGS"` runs one case; `matrix.sh` runs
  the wrong-key, missing-key and clear-frame cases with the discard flag on
  and off.

- `patches/0002-log-sink-opt-in.patch`: libwebrtc's log only when the program
  calls `enable_log_sink()`; otherwise nothing, anywhere.
- `rig --vettid` makes the call as a VettID device does (INTERFACE.md), against
  a second rig (`vcases.sh`) or the phone (`phone-case.sh`, PHONE-RESULTS.md).
- `build/` builds libwebrtc from source (`CRT=md` for the dynamic runtime).
- `videoview/` is item 7: decrypted video drawn by a native view in a Tauri
  window. Build it with `LK_CUSTOM_WEBRTC` pointing at our `/MD` build.
- DC0-RESULT.md is the write-up.

**The keys in `rig/src/main.rs` are made-up test keys** (`TEST_KEY_*`, bytes
of 0x11, 0x22 and 0x33). The rig never handles a real key.

Build (Windows, MSVC): `bash fetch.sh`, then `cargo build --release` in `rig/`.
The prebuilt is built with the static C runtime, so `rig/.cargo/config.toml`
sets `crt-static`.
