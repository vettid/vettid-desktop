# DC0: the phone call's test interface

One encrypted audio call between the desktop rig (`rig/`, `--vettid`) and a test on a phone that drives
vettid-android's `WebRtcMediaEngine`. No vault and no relay: the two sides talk over one TCP connection, and
every key is a made-up test key named as such. Spike only (CALLS-PLAN §14.4); nothing here ships.

`rig --vettid --follow` plays the phone's part from this file alone, and `vcases.sh` runs every case below rig
against rig. Run it first, so that a fault of the interface shows up before the phone's.

## 1. Signalling

**Connection.** The rig listens on `127.0.0.1:47600` and the phone connects to `127.0.0.1:47600`, through
`adb reverse tcp:47600 tcp:47600`. One JSON object per line (UTF-8, `\n`), in both directions. The rig leads:
its hello sets the case, and the phone's test takes no arguments of its own.

**Order:**
1. rig → phone: `hello` (the leader's, below).
2. phone → rig: `hello` (`{"t":"hello","v":1,"role":<the role it was given>,"engine":"<free text>"}`).
3. Both sides build their peer connection, with `ice` and `relay_only` from the rig's hello, the frame
   cryptors and the keys (§2), all before any SDP is applied.
4. The caller → the callee: `offer`. The callee → the caller: `answer`.
5. Either way, at any time after its own SDP: `cand`. A candidate that comes before the other side's SDP is
   applied is kept and added after it.
6. From the rig only, if the case asks: `rekey` (§2).
7. The end: either side sends `bye` (or the time runs out, or the connection drops). Then each side sends
   `result` (§6), waits up to 5 s for the other's, and closes.

**The leader's hello:**
```json
{"t":"hello","v":1,"role":"caller","case":"normal","secs":20,"call_id":"dc0-test-call-0001",
 "ice":[{"urls":["turn:127.0.0.1:3478?transport=tcp"],"username":"dc0-test","credential":"<test password>"}],
 "relay_only":false,
 "you":{"role":"callee","tx_key":"right","rx_key":"right","bye_at":null,"rekey_late":0}}
```
- `role`: the rig's. `you.role`: the phone's, always the other one. Whoever is `caller` makes the offer.
- `secs`: the call's length, counted from the hello. `you.bye_at`: seconds after which the phone sends
  `bye`, or `null`.
- `ice`: `CallWire.IceServer` fields; an empty list for host candidates only. `relay_only`: `true` means
  relay candidates only (`IceTransportsType.RELAY`).
- `you.tx_key` / `you.rx_key`: `right`, `wrong` or `none`, or `late:N` (the right key, set N s after the
  hello).
- `you.rekey_late`: on a `rekey`, the phone waits this many seconds before it changes its keys.
- A hello with another `v`, or a `role` equal to the other side's, ends the run.

**The other messages:**
- `{"t":"offer","sdp":"…"}` and `{"t":"answer","sdp":"…"}`: the SDP as sent (§3).
- `{"t":"cand","candidate":"…","sdp_mid":"0","sdp_mline_index":0}`: `CallCandidate`'s fields.
- `{"t":"rekey","gen":2}`, `{"t":"bye"}`, and `{"t":"result",…}` (§6).

## 2. Keys

**Test values.**
- `k_call` = 32 bytes of `0x71` (`TEST_K_CALL`).
- `k_call` after a key change = 32 bytes of `0x72` (`TEST_K_CALL_2`).
- A wrong key = 32 bytes of `0x73` (`TEST_K_CALL_WRONG`).
- `call_id` = `dc0-test-call-0001`. Suite 1 (AES-128-GCM) only; the offered list is `[1]`.

**Direction keys (CALL-MEDIA §3, `CallMedia.directionKey`).**
`HKDF-SHA-256(ikm = k_call, salt = "vettid/vms/2/call-media", info = "1" ‖ 0x00 ‖ "1" ‖ 0x00 ‖ direction ‖ 0x00 ‖ call_id, L = 32)`,
where `direction` is `caller` or `callee`, for the frames that side sends. Each side's `setKeys(suite 1,
send = its own direction's key, receive = the other's)`.

The key provider is `WebRtcMediaEngine.keyProvider(suite 1)` on both sides:
- per-participant keys, ratchet salt `vettid/vms/2/call-frame`, no ratchet, no magic trailer;
- failure tolerance 10, key ring 1, HKDF, `keySize` 128.

The stack derives the frame key from the direction key (CALL-MEDIA §4).

**Vectors.** `rig --vectors` checks the spec's §16 values first. All five pass: `k_dir` caller and callee
1/1, caller 1 of "2 1", and both frame keys. Then it prints these:

| `k_call` | direction | direction key | frame key (suite 1) |
|---|---|---|---|
| `0x71…` | caller | `834ca17ad5ebb9881edcc7943fc08036c2637da03839a51c6980a9287ccdf422` | `ad2e25f29e0c374a5df0252ef317314d` |
| `0x71…` | callee | `862094123691c206b4dc95b43f636984be3e109ce64559e2ea92328fdf82277d` | `36eb8458cd77a339e9ebef231ff8ced1` |
| `0x72…` | caller | `a4c32fac5eaab806340f00f63b09784afbe704e06ce2d0954df01b79f0a960f1` | `2fd6d58ab18c842e63985847094a1f51` |
| `0x72…` | callee | `c2d1d69987186c5a343eb4e48a213973ef7e480e41447af2a91a3ea6fbe114d1` | `5949dc14516e6390d298f531baaabc9c` |
| `0x73…` | caller | `5715db33015dea607d15506130d7038f0e7e75a4c38c07e69a0f60bd751ffa03` | `21e14c9a05da42f6ec0d85453ed6f71a` |
| `0x73…` | callee | `de1adb2cf46597372bb7620ec46cbf1bb715d42631ccceb686cf54256cfb9102` | `6c06bcc734b7d6e6f58e5d58d3222413` |

**A wrong key** (`wrong`) is the right direction derived from `0x73…`. **No key** (`none`) means that key
is never set.

**A key change** (no VettID message changes keys during a call today; this tests the stack only). The rig
sends `{"t":"rekey","gen":2}` and at once sets both its keys from `0x72…` at index 0. The phone does the same
on receipt, after `you.rekey_late` seconds; with WebRtcMediaEngine that is a second `setKeys`. If the engine
refuses a second `setKeys`, report that in `result` (`"rekey":"refused"`); it is a finding, not a fault of
the test.

Measured rig against rig, and to expect on the phone (same library, same options): with key ring 1, a
receiver that changes to the new key **before** its sender does fails each frame. After 10 failures it
marks the key invalid and decrypts nothing more until a key is set again
(`frame_crypto_transformer.h` `DecryptionFailure`, `.cc` "please try to decrypt with the next new key").
- A change that both sides make within about 200 ms loses nothing.
- A late **receiver** loses the gap and recovers.
- A late **sender** silences that direction for the rest of the call.

## 3. SDP

**What each side sends.** The engine's SDP, with one session-level attribute added before the first `m=`
line (CALL-MEDIA §2.1; `CallMedia.sdpWithOffer` / `sdpWithChoice`):
- the offer gets `a=vettid-media-suites:1`;
- the answer gets `a=vettid-media-suite:1`.

Exactly one audio section, Opus alone (`opusOnly`, `requireOneOpusAudioSection`).

**What each side does with the other's SDP before its stack sees it:**
1. Check the attribute. In an offer, its list must hold 1. In an answer, it must be exactly 1, and at session
   level, once.
2. Check there is one audio section with only Opus payload types. If either check fails, the run ends
   (`offer_refused` / `answer_refused`).
3. Remove both VettID attributes (`CallMedia.sdpWithout`).
4. Remove every `a=ssrc:` and `a=ssrc-group:` line (`CallMedia.sdpWithoutSsrc`; the engine does this itself).

## 4. Test tones

- The caller sends 440 Hz, the callee 660 Hz. Each is a sine at amplitude 8000 of 32767 (−12.3 dBFS), 48 kHz
  mono, for the whole call.
- What a side plays is checked in 10 ms frames (480 samples). A frame **carries the tone** when its RMS is
  above 300 and at least half its energy is at the other side's frequency (Goertzel).
- **Heard:** in every whole second from the first tone frame to the end, at least 90 of 100 frames carry it.
  **Not heard:** no frame carries it.

The rig feeds its tone into its source and reads what it plays from the remote track. On the phone, the
tone needs to enter the engine where the microphone does, and be read where the speaker is fed (an audio
sink on the remote track, or the audio device module's playout). How that is done is the phone side's
choice. Write down which, since an acoustic path (speaker to microphone) also measures the room.

## 5. Cases

The rig's arguments set every case; the phone only follows its hello.

| case | rig's arguments | expected |
|---|---|---|
| `normal-rig-calls` | `--role caller` | both heard; all four cryptors `Ok` |
| `normal-phone-calls` | `--role callee` | the same, with the phone offering |
| `wrong-key-to-phone` | `--tx-key wrong` | the phone hears nothing; its receiver `DecryptionFailed`; the rig hears |
| `wrong-key-from-phone` | `--peer-tx-key wrong` | the rig hears nothing (`DecryptionFailed`); the phone hears |
| `no-key-from-phone` | `--peer-tx-key none` | the phone's sender `MissingKey` and nothing reaches the rig; the phone hears |
| `no-key-to-phone` | `--tx-key none` | the reverse |
| `key-change` | `--rekey-at 5` | both heard throughout |
| `key-change-phone-late` | `--rekey-at 5 --peer-rekey-late 2` | the phone loses 5–7 s, then hears; the rig hears nothing after 5 s (§2) |
| `bye-rig` / `bye-phone` | `--bye-at 5` / `--peer-bye-at 5` | the other side ends with "the peer's bye" |
| `relay-only` | `--turn turn:<lan>:3478?transport=tcp --peer-turn turn:127.0.0.1:3478?transport=tcp --turn-user dc0-test --turn-pass <test> --relay-only` | both heard; both nominated pairs relay |

Every case runs with the rig both as caller and as callee (`--role`).

**The network here.** The phone (Wi-Fi, another subnet) can't reach this machine at all: ping and TCP both
time out. So there is no direct route between them, and every case with the phone needs the relay.

**The relay.** A test TURN server on this machine, kept outside the repository:
- pion/turn v4.1.4, TURN over TCP only, one user `dc0-test` with a random test password;
- it listens on the LAN address and on 127.0.0.1, and relays on the LAN address;
- `adb reverse tcp:3478 tcp:3478` brings the phone to it at `127.0.0.1`.

The rig must use the LAN address. Given `turn:127.0.0.1`, it gets no relay candidate at all (measured): its
sockets are bound to the LAN address, and Windows doesn't route those to loopback. On the phone, the same
library on Linux may get one; the first run will tell.
- Rig against rig, `relay-only` passes both ways. Both nominated pairs are relay, 791 of 792 frames carry the
  tone.
- If the phone gets no relay candidate through `adb reverse`, the call needs a network on which the phone
  reaches this machine.

So the cases with the phone run with `--turn … --relay-only` added; `relay-only` is then the normal case.

No staging or other real server is used, and the test password never goes into this repository. For loss and
jitter, the rig side adds them on the TURN or host path (to be written down with the result).

## 6. What each side writes at the end

`result`, over the same connection:
```json
{"t":"result","role":"callee","case":"normal","ended_by":"the peer's bye",
 "heard":{"hz":440.0,"frames":997,"loud":997,"tone":994,"first_tone_s":0.19,"tone_per_s":[82,100,…]},
 "states":["send:Ok","receive:Ok"],
 "stats":[{"in":"audio","mid":"0","ssrc":…,"packets":…,"lost":…,"jitter":…,"bytes":…,"concealed":…},
          {"out":"audio","ssrc":…,"packets":…,"bytes":…},
          {"pair":"Succeeded","rtt":…,"local":"…","remote":"…"},{"local_candidate":"Relay","id":"…"}],
 "rekey":"done"}
```
- `ended_by`: `time`, `this side's bye`, `the peer's bye` or `connection closed`.
- `heard`: §4's counts. `tone_per_s` is indexed by whole seconds since the hello.
- `states`: every frame-cryptor state change in order, as `send:<state>` / `receive:<state>`.
- `stats`: inbound and outbound RTP, the nominated candidate pair and the local candidates' types. No IP
  addresses, no ICE ufrag or password, no key.
- `rekey`: `done`, `refused` or absent.

The rig prints `SUMMARY {"mine":…,"peer":…}` with both results.
