# Vendored test vectors

Copied verbatim (LF line endings) from `github.com/vettid/vettid-vault`,
`testdata/vectors/`, at `origin/main` `5e1f888`. VAULT-MESSAGING §16 says
those files are authoritative: this crate must reproduce them byte for byte.
`.gitattributes` marks them `-text`, so Git never converts them.

| File | vettid-vault commit (last change to the file) | SHA-256 |
|---|---|---|
| `keys.json` | `7eb063767ad7dfd5dc4128ba1e90b3a71fc514b6` (2026-10-07) | `568c65595189051a6297653511acb27c88fed17257b985af070342d5bfc1660e` |
| `hpke.json` | `df79ca9fbc4b5cb8f3d08c17285c819e71b5fc07` (2026-10-02) | `08fa20d793577a27196f37e9fe5f5222bbcd90e5adabc015679be3d98b47b226` |
| `envelope_session.json` | `df79ca9fbc4b5cb8f3d08c17285c819e71b5fc07` (2026-10-02) | `8cbf6324c294e6c99011bd3bd5f875fcd329cbe7be1e354b7be06f3c03044827` |
| `handshake.json` | `19c03153e2ecda009f449cb26d13929f34085783` (2026-10-04) | `9b69503b507fd117ab3d6a66368cb60bb24e09286867921a6f473fb476fb0577` |
| `invite.json` | `df79ca9fbc4b5cb8f3d08c17285c819e71b5fc07` (2026-10-02) | `6d7be9ba65f8426070ee54f0ea6ed84fed1e49c54eb31e09a1e177d3d5286d2f` |
| `envelope_sealed.json` | `df79ca9fbc4b5cb8f3d08c17285c819e71b5fc07` (2026-10-02) | `3ab4f20eebb3ec621e97d3b03705c8b3851312e99e227d423e8f0e6066887360` |
| `rekey.json` | `dc2e90739dbcb135b47d8c5fe7e61d25977d7f8d` (2026-11-02) | `f7dfc99cde15921d1d6ddb9b0b4e54a836f9f84a247890fbecbe9cd4604df99b` |
| `pair-code.json` | `15ffe9d8df31c9a97bc9799c8b5086b0b2690b94` (2026-11-25) | `e08ffccab89cf71f5064c9aa113565da1a057cb51ac7a464b8be167adcb51d78` |
| `calls.json` | `f3c9aa4d6f890295bdfde7bab43cbdb7d7499b54` (2026-11-30) | `21c86de90cbf2d9ef1e8c271b824c7ea06d597eff2cceed1ad314a284557ab60` |
| `identity_rotate.json` | `d2a7c02f45f0c652d3564aceb8a0a5fed7321fb9` (2026-12-30) | `ba91cf51827fec81dfa900192b1da068d3db4786d3be999e899d12cf47537aff` |
| `relay_rotate.json` | `3ae9dcffd6307380a53095e90f0da8d4b515d799` (2026-11-12) | `61cf543067e0a9b7d1e67ca40d35bd81f14c02d7e8fc1e7941098ff2fc833e7a` |

Copied on 2026-11-02 with `git show origin/main:testdata/vectors/<file>`
(not from a working tree, whose line endings may differ). `rekey.json` was
added on 2026-11-03 the same way, at `origin/main` `f6bfca1`, `pair-code.json` on 2026-11-29, at `origin/main` `3e6f92f`, and `calls.json`
on 2026-12-30, at `origin/main` `561b8ac`.
`identity_rotate.json` was copied on 2026-12-29 from vettid/vettid-vault#449
at its head `9589cac`; on 2026-12-30 it was checked again, unchanged, at that
PR's merge commit on the vault's `main`, which the row names.
`relay_rotate.json` was copied on 2027-01-02 the same way, at `origin/main`
`90ebe59`. To update: copy
them the same way, update this table, and run `cargo test -p vettid-vms`;
the `vendored_vectors_match_source_md` test checks the hashes above and
that the files have no CR.
