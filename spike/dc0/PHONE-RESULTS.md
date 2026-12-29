# DC0: the call with a phone, unattended part (2026-12-29)

- **Sides:** the rig (`rig --vettid`, the from-source libwebrtc of `build/`) on Windows 11, against
  vettid-android's `WebRtcMediaEngine` in the test APK `com.vettid.core.calls.test` (spike branch
  `dc0-phone`, debug-signed, SHA-256 `c10696fc…eb03`) on a Pixel 10. The member app wasn't touched.
- **Path:** the phone can't reach this machine directly, so every call goes through a test TURN server on
  this machine (pion/turn v4.1.4, TURN over TCP, a test password, kept outside the repository). The phone
  reaches it through `adb reverse`.
- **Driver:** `phone-case.sh` runs one case of INTERFACE.md §5. The phone's own self-test (two engines on the
  phone, `againstItself`) passed first.

## Cases

| case | rig hears (tone frames of all) | phone hears | cryptor states | as expected |
|---|---|---|---|---|
| normal, rig calls | 1436 / 1437 | 1434 / 1436 | all `Ok` | yes |
| normal, phone calls | 1450 / 1451 | 1453 / 1454 | all `Ok` | yes |
| wrong key to the phone (rig caller) | 920 / 921 | 0 / 906 | phone receive `DecryptionFailed` | yes |
| wrong key to the phone (rig callee) | 908 / 909 | 0 / 912 | phone receive `DecryptionFailed` | yes |
| wrong key from the phone | 0 / 909 | 898 / 902 | rig receive `DecryptionFailed` | yes |
| no key from the phone | nothing played | 902 / 910 | phone send `MissingKey` | yes |
| no key to the phone | 930 / 931 | nothing played | rig send `MissingKey` | yes |
| key change at 6 s (rig caller) | 1301 / 1302 | 1298 / 1300 | all `Ok`; phone `rekey: done` | yes |
| key change at 6 s (phone caller) | 1301 / 1302 | 1306 / 1310 | all `Ok`; phone `rekey: done` | yes |
| key change, phone 2 s late | nothing after 6 s | loses 6–8 s, then hears | rig receive `DecryptionFailed` to the end | yes (the rule below) |
| hang-up from the rig at 6 s | 524 / 525 | 515 / 526 | `Ok`; phone ends on "the peer's bye" | yes |
| hang-up from the phone at 6 s | 529 / 530 | 528 / 530 | `Ok`; rig ends on "the peer's bye" | yes |

Every nominated pair was relay on both sides.
- **Key change:** the engine takes a second `setKeys`.
- **Frames that don't decrypt** are never played: zero tone frames, never noise.

**Rule for any later key change (from "phone 2 s late"):** with key ring 1 and failure tolerance 10, a
receiver that takes the new key more than about 10 frames before its sender loses that direction for the rest
of the call. The cause is `frame_crypto_transformer.h` `DecryptionFailure`. So the **sender changes first**,
or a second key slot is needed (key ring 2 and a key index in the frame). A late receiver only loses the gap.

## Loss and jitter

Set at the TURN server, once per direction: drop a share of relayed packets, and delay the others by a base
plus a uniform jitter.

| loss, delay + jitter | rig: received / lost, jitter, concealed | phone: received / lost, jitter, concealed | cryptors |
|---|---|---|---|
| 5 %, 20 + 0–60 ms | 972 / 41, 22 ms, 46 791 samples | 1064 / 41, 15 ms, 34 799 | all `Ok` |
| 15 %, 40 + 0–100 ms | 697 / 134, 29 ms, 109 404 | 763 / 126, 24 ms, 90 955 | all `Ok` |
| 30 %, 40 + 0–100 ms | 596 / 321, 30 ms, 289 643 | 683 / 273, 28 ms, 225 705 | all `Ok` |

These are 20 s calls at 48 kHz, so 960 000 samples each way.
- **Decryption:** loss and reordering never cause a decryption failure.
- **Set-up:** at 15 and 30 % the call took 2–5 s longer to set up (ICE and DTLS retransmits).
- **The tone count can't measure loss:** Opus concealment carries a steady sine across gaps, so the tone
  frames stay near 100 %. The concealed samples are the measure.

## Not done here

- **Echo:** the phone's tone replaces the microphone's samples, and its speaker plays at volume 0. With no
  acoustic path, no echo figure is possible with this APK. It belongs to the session with a person, as do how
  the call sounds and both people talking at once.
- **The direct route** (host or server-reflexive candidates): not possible on this network.
