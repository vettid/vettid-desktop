# DC0 result: the desktop's media stack (DD1), Windows

CALLS-PLAN §14.4 DC0. A spike on branch `spike/dc0`, not for merge. Windows 11 Pro on one machine. macOS is
al-vmini's part and isn't done here (see "macOS" at the end).

**The stack tried:** LiveKit's Rust bindings, only the low-level `libwebrtc` crate (0.5.0) over `webrtc-sys`
(0.4.x), Apache-2.0. libwebrtc is webrtc-sdk `m150_release` at a6e44487. No LiveKit room or SFU is used.

**The answer in short:** it works. Our own build without H.264 and ffmpeg is reproducible on this machine,
links the dynamic C runtime so calls can live in the app's process, and made an encrypted call with the
phones' own engine in every case tried. It needs three small patches to carry.

## Shown, not shown

**Shown here:**
- A two-process encrypted call on this machine (step 2, 16 cases; step 3, 7 cases).
- The call with a Pixel 10 running vettid-android's `WebRtcMediaEngine`: all twelve cases, the phone as
  caller and as callee, and loss up to 30 % with jitter up to 140 ms (`PHONE-RESULTS.md`).
- Our own libwebrtc build, byte-identical across fresh checkouts on this machine: four `/MT` builds, the last
  by the final script, and two `/MD` builds.
- Items 1–7 below.

**Not shown:**
- How the call sounds, echo with laptop speakers, and both people talking at once. These need a person and
  wait for the owner.
- The direct route (host or server-reflexive candidates) between the desktop and a phone: this network
  doesn't allow it. Every phone call went through a test TURN server on this machine.
- A build on a second machine.
- macOS.
- Suite 2 against the phone: the phone test speaks suite 1 only. Suite 2 is shown rig against rig (item 6).

## The items

### 1. The webrtc-sdk commit, and PRs 297, 302 and 311

- LiveKit's prebuilt tag `webrtc-a6e4448` is webrtc-sdk `m150_release` at **a6e44487** (2026-12-01).
- It carries **PRs 297, 302 and 311**: all three are ancestors of a6e44487.
- It is 17 commits past the phones' a545de4. Three of those touch the frame cryptor: #324 (frames too short
  to decrypt are dropped), #327 (H.264 PPS id in encrypted keyframes, "no wire change") and #328 (the copy
  constructor copies `discard_frame_when_cryptor_not_ready`). The phone call shows that audio interoperates
  across them.
- LiveKit's `.gclient` names the branch, not the commit; the commit is known only from the tag name. Our
  build script pins the commit.

### 2. Every key-provider option of §10.10, set through the bindings

All eight are set explicitly, HKDF included, with **patch 0001**: the bindings didn't pass
`discardFrameWhenCryptorNotReady` or `keySize` through, so the patch adds both. `uncryptedMagicBytes` isn't
exposed; it stays at the C++ default, empty, which is our value. The discard flag made no difference in any
case: with or without it, nothing was played or sent in clear before a key was there (§10.10's "belt only"
holds).

### 3. `DECRYPTIONFAILED` and the missing-key state reach the desktop's code

Both reach Rust through `FrameCryptor::on_state_change`, as `EncryptionState::DecryptionFailed` and
`MissingKey`.
- **Wrong key, no receive key, or a clear sender:** nothing is played, never noise.
- **A sender cryptor without a key:** sends no RTP at all.
- **The same states from the phone side:** shown against the phone (`PHONE-RESULTS.md`).

### 4. Editing the remote SDP, and statistics per section

- **The remote SDP edit:** each side edits the other's SDP string before `set_remote_description`. Adding
  `maxaveragebitrate=12000` to Opus's fmtp cut the sent bytes from 54,977 to 29,968 over the same 10 s.
- **Statistics:** with two audio sections, `get_stats` lists one `inbound-rtp` per section (`mid` 0 and 1),
  each with its SSRC, packets and bytes.
- **The call with the phone** used the same edits as the app: the VettID suite attributes added and
  stripped, and the remote `a=ssrc` lines removed (INTERFACE.md §3).

### 5. The stack's log over a whole call, with the default sink and with it off

- **The default sink:** the bindings install a sink at `LS_VERBOSE` for every `PeerConnectionFactory`. It hands
  every message to Rust's `log` facade (target `libwebrtc`) and switches libwebrtc's own stderr output off.
  - With no logger installed, nothing is printed, but every message is still built and handed over.
  - With a logger for that target: about 840 lines, 190–210 KB per side over a 10 s call.
- **Searched for:**
  - the test keys (hex and base64): none;
  - any hex run of 32 or more characters: none (PR 311 holds);
  - the DTLS fingerprints: none;
  - full host addresses: none (they are masked to `a.b.c.x`).
- **But the ICE ufrag and ICE password are logged in clear**, 3–5 times per call at DEBUG, with adapter names
  and ports.
- **With the sink off (patch 0002):** no sink is installed unless the program calls `enable_log_sink()`, and
  libwebrtc's stderr and debug output stay off. Measured over a 10 s call with a logger installed: with
  `enable_log_sink()`, about 830 lines per side, the ICE password among them; without it, **0 lines**, and
  nothing on stdout or stderr. The call was the same either way (998 of 1000 tone frames).

A filter on our side alone isn't enough, because one wrong log setting would write the ICE password to a
file. So the desktop never calls `enable_log_sink()` in a build a member runs.

### 6. What a `keySize` 256 patch costs

The patch is already part of 0001: `key_size` passed through, a few lines. libwebrtc itself needs no
change; PR 302 is in a6e44487. Shown rig against rig:
- **256 against 256:** heard both ways, 798 of 799 frames.
- **256 against 128, and 128 against 256:** `DecryptionFailed` both ways, nothing played. If 256 were quietly
  taken as 128, the mixed pair would still have worked: 128 bits is the first half of the same HKDF output.
- **Vectors:** `rig --vectors` checks the spec's suite 2 direction key and its 32-byte frame key (§16), and
  both match.
- **The trap:** the library takes any value other than 128 or 256 as 128, without a word
  (`KeyProviderOptions::frame_key_bits`). So the desktop checks the value as the phones'
  `WebRtcMediaEngine.frameKeyBits` does.

**Cost:** nothing beyond carrying 0001.

### 7. A video frame drawn in the Tauri window by a native view

`videoview/` is a Tauri 2.11.1 app (the desktop's version) with our `/MD` libwebrtc linked into its own
process. It has no runtime conflict, and every crate comes from the desktop's or the rig's lockfile.

**The call:** two peer connections in the app's process, one sending a VP8 test pattern (640×360, 30 frames
a second). Frames are encrypted at both ends under the video key of CALL-MEDIA "Video frames" (the video label
as salt), from the made-up test `k_call`.

**The view:**
- the decrypted remote frames come from the stack's video sink;
- they are converted to 32-bit pixels;
- a native Win32 child window of the Tauri window draws them with GDI.

**Measured (8 s runs):**
- **Right key:** 242 frames received and 244 painted. The window's composited image shows all four quadrant
  colours within 1–3 levels of the pattern after VP8, encryption and decoding, and the moving bar.
- **Wrong key:** the receiver goes `DecryptionFailed`, **0 frames** reach the sink, and nothing is drawn (the
  view stays black).

**The limit (airspace): the native view can't sit over the webview.**
- WebView2 draws through DirectComposition, and the compositor puts that above everything GDI draws in the
  same top-level window, whatever the HWND z-order says.
- Measured: with our child above `WRY_WEBVIEW` in z-order but over its area, the composited image shows only
  the page.
- With the webview kept to the window's lower part, the video shows.
- So the layout is the video **beside** the webview, as Tauri 2's webview bounds give it. Overlays on the
  video (buttons, names) are then drawn natively too, or in a webview of their own.
- The other ways round this were not tried: a DirectComposition or swap-chain view of our own, or an owned
  top-level window over the area.

**How it was checked:** the window's image was read through the compositor (`PrintWindow`,
`PW_RENDERFULLCONTENT`), not from the screen. During the runs a Windows Firewall prompt for `dc0-rig` (from
the earlier rig runs) was open, and its dim layer covered the whole screen. That prompt is the owner's to
answer and was left alone.

**Two traps on the way:**
- The bindings' pixel formats are named as libyuv names them, by the 32-bit word: B, G, R, A in memory is
  `VideoFormatType::ARGB`.
- A receiver's `on_track` fires inside `set_remote_description`, so a handler set after it never runs;
  `RtpReceiver::track()` gives the track.

## The three patches

| | what | files | size | upstream? |
|---|---|---|---|---|
| 0001 | `discard_frame_when_cryptor_not_ready` and `key_size` through the bindings | `libwebrtc/src/native/frame_cryptor.rs`, `webrtc-sys/src/frame_cryptor.rs`, `webrtc-sys/src/frame_cryptor.cpp` | 21 added lines, tests included | likely: it exposes two existing C++ fields, as the bindings do for the others |
| 0002 | libwebrtc's log only when asked (`enable_log_sink`) | `libwebrtc/src/native/peer_connection_factory.rs`, `libwebrtc/src/peer_connection_factory.rs`, `webrtc-sys/include/livekit/webrtc.h`, `webrtc-sys/src/webrtc.cpp`, `webrtc-sys/src/webrtc.rs` | 25 added lines | possibly, as an option; changing the default would change every LiveKit user's logs |
| `build/dynamic-crt.patch` | libwebrtc with the dynamic C runtime (`/MD`) | `src/build/config/win/BUILD.gn` (Chromium's build) | 1 line of code (plus its comment) | no: a choice of our build, kept in our build script |

**What they share:**
- 0001 and 0002 patch the bindings only, both crates of them, and leave libwebrtc's source alone. A new
  bindings release means re-applying them, and both are small enough to read in one sitting.
- The CRT patch touches only our own libwebrtc build.
- None of the three changes the wire format or the frame format.

## The build

`build/build-webrtc.sh WORKDIR PATCHES` (`CRT=md` for `/MD`):
- webrtc-sdk at a6e44487 with LiveKit's four patches;
- the prebuilt's gn args except `rtc_use_h264=false` and no `ffmpeg_branding`.

| | LiveKit's prebuilt | ours (`/MT`) | ours (`/MD`) |
|---|---|---|---|
| `webrtc.lib` | 89 MB | 80.8 MB | 80.7 MB |
| the rig's exe | 20.9 MB | 18.0 MB | 17.6 MB |
| H.264, ffmpeg | in (openh264; ffmpeg LGPL, static) | out | out |
| signature, attestation | none | (ours to sign) | (ours to sign) |
| reproducible | not stated | yes on this machine (four builds, one of them by the final script) | yes on this machine (two builds: the hand edit and the patch file) |

- **Time on this machine:** the source sync takes 5 min (14 GB on disk), the compile 3–4 min, the bindings'
  C++ glue 35 s.
- **Codecs:** Opus, VP8 and VP9 (libvpx) and AV1 (libaom, dav1d) build without H.264 and ffmpeg.

**What the build pins:**
- the commit;
- depot_tools (f16280dc, with `DEPOT_TOOLS_UPDATE=0`, which stops gclient updating it on every run);
- ninja and clang, by DEPS: `llvmorg-23-init-10931-g20b6ec66-11`.

**What it doesn't pin** is this machine's toolchain, which the script prints: Visual Studio Build Tools
17.14.44, MSVC 14.44.35207, Windows SDK 10.0.26100.0.

**Three local fixes in the script:**
- `dbghelp.dll` is made optional (only copied beside the build's tools);
- the DEPS-pinned ninja, not "latest";
- LASTCHANGE with `--filter '.*'`: the fork's commits carry no Gerrit Change-Id, so the link timestamp came
  out as 0 and lld-link refused it.

**Conditions for a CI build:**
- depot_tools pinned as above;
- the Build Tools and Windows SDK versions written down and installed at those versions;
- `dynamic-crt.patch` kept as a patch file with its reason;
- the byte comparison of `webrtc.lib` repeated on a second machine before it counts as reproducible.

## For the plan

1. **Key changes:** with key ring 1 and failure tolerance 10, a receiver that takes a new key more than about
   10 frames before its sender loses that direction for the rest of the call (`DecryptionFailure` in
   `frame_crypto_transformer.h`). Measured rig against rig and against the phone.
   - So any later key change: **the sender changes first**, or a second key slot is needed (key ring 2 and an
     index in the frame).
   - A late receiver loses only the gap. No VettID message changes keys during a call today.
2. **Loss is measured by concealed samples**, not by a test tone: Opus concealment carries a steady sine over
   gaps, so the tone count stays near 100 % at 30 % loss. Decryption never failed under loss or reordering.
3. **Logging:** the desktop never asks for libwebrtc's log in a member's build (patch 0002), since it holds
   the ICE password at DEBUG.
4. **The runtime:** calls can live in the app's process with our `/MD` build. With LiveKit's `/MT` prebuilt,
   they couldn't, short of moving the whole app to `crt-static`.
5. **Two Windows limits:** a TURN server on 127.0.0.1 gives the desktop no relay candidate (its sockets are
   bound to the LAN address); and a phone on another subnet can't be reached directly.

## The three answers

**Does it work?** Yes, on Windows:
- an encrypted audio call with the phones' own engine in every case tried, the wrong-key and no-key cases
  failing safe;
- every option of §10.10 set;
- the failure states in our code;
- our own build without H.264 and ffmpeg;
- a native video view in the Tauri window, beside the webview, not over it (item 7).

How it sounds, echo, and macOS are still open.

**What does it cost to maintain?**
- **Two patches to the bindings** (21 and 25 lines) to re-apply on each bindings release, plus a one-line
  patch to our libwebrtc build.
- **Our own libwebrtc build:** about 10 minutes on this machine, 14 GB of checkout, and the pinned toolchain
  above. Moving webrtc-sdk to a new milestone means re-checking the frame-cryptor commits between it and the
  phones' version, as #324, #327 and #328 were here.
- **One version for all platforms, or a proven pair:** the phones and the desktop are 17 commits apart today,
  and it worked; that is a pair proven for audio, suite 1.

Recommendation: confirm DD1 as LiveKit's `libwebrtc` crate over our own libwebrtc build (webrtc-sdk at a
pinned commit, H.264 and ffmpeg off, `/MD`), with patches 0001 and 0002. Not LiveKit's prebuilt, which has
no signature, `/MT`, and H.264 and ffmpeg in it. Whether to offer the two binding patches to LiveKit
(a public pull request in the project's name) is the owner's decision, with DD1. Before shipping: the session with a person (sound, echo, double talk), the build on a second
machine, and macOS.

## macOS (al-vmini)

The same steps on macOS:
- the from-source build (`build-webrtc.sh` is Windows-only; gn args `target_os = "mac"`, and the CRT question
  doesn't arise);
- the rig and `vcases.sh`, then `phone-case.sh` against the phone;
- echo cancellation on a laptop's speakers;
- item 7 with an `NSView` in the Tauri window.

Patches 0001 and 0002 apply unchanged.
