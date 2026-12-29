# DC2: how the desktop collects during a live session (DD5), measured

CALLS-PLAN §14.4 DC2, card #27167. These are the numbers and the choice, before any change to the
link's code.

## What was run

- **Relay:** two local relays, vettid-relay `main` at d364a3e (protocol 0.14.1), SQLite store, run in
  WSL2 Ubuntu on the Windows 11 machine.
  - The first has default limits.
  - The second allows one WebSocket session per process and per network, for the `429` case.
  - Not the shared relay, and no rate-limit tests against it.
- **Delay:** each collector and each sender reaches the relay through a proxy that delays every chunk
  by a fixed amount in each direction: 0, 40 or 150 ms one way, so an 80 or 300 ms round trip.
- **Harness:** `collect/` (Go, using the relay's own `relayclient` at d364a3e). It uses throwaway keys
  made for each run, and every `429` is counted (there were none on deposits).
  - **Timing:** latency runs from just before a deposit starts until the collector has the message,
    so it includes the deposit's round trip.
- **The three ways:**
  - **`poll5`:** today's collect, `wait=0` every 5 s.
  - **`lp`:** a 25 s long-poll, re-issued at once after each answer, with acks sent separately.
  - **`ws`:** the WebSocket collect, acked by frame. If the upgrade is refused it long-polls, and
    tries again after `retry_after`.

Raw lines are in `results/` and the commands in `runall.sh`.

## Numbers

**Ring:** 20 deposits per way, at random moments 0.5 to 27 s apart, so they fall in every phase of a
25 s long-poll. Median / max, ms:

| One-way delay | poll5 (today) | lp | ws |
|---|---|---|---|
| 0 | 2,656 / 4,957 (12 of 20 over 2 s) | 22 / 44 | 25 / 43 |
| 40 ms | 3,109 / 5,076 (14 over 2 s, 2 over 5 s) | 104 / 125 | 106 / 129 |
| 150 ms | 1,750 / 5,403 (10 over 2 s, 1 over 5 s) | 323 / 343 | 324 / 340 |

Today's collect fails the exit test (median under 2 s, none over 5 s). Both new ways pass it by far,
with the same numbers: about one deposit round trip plus one trip to the collector.

**ICE trickle:** 12 deposits 30 ms apart, 20 times (240 messages per way). Median / p90 / max, ms:

| One-way delay | lp | ws |
|---|---|---|
| 40 ms | 139 / 179 / 203 | 98 / 108 / 163 |
| 150 ms | 454 / 602 / 681 | 315 / 322 / 378 |

The WebSocket is faster here. A message deposited while a long-poll's answer is on its way waits for
the next collect, up to one more round trip, about 300 ms at a 300 ms round trip. A trickle keeps
hitting that gap.

**A cut connection:** every connection of the collector closed, and a deposit 100 ms later, 10 times
at 40 ms:
- `ws` 99 ms median, 106 max;
- `lp` 1,078 median, 1,093 max.

This is the harness's retry policy, not the way itself. The long-poll waits 1 s after a failed collect,
while the WebSocket redials at once.

**Refused upgrade (DT17(f), collect level):** 3 rounds at 40 ms, against the one-session relay with
another key holding the session for 8 s.
- **The fallback:** each round's first upgrade was answered `429` with `retry_after` 5. The long-poll
  started 0–0.7 ms later.
- **During the backoff:** four deposits arrived over HTTPS (91–127 ms).
- **No early upgrade:** in every round, the upgrade was tried again only after `retry_after`.
  - The second try was refused too, and the third opened the WebSocket.
  - The last deposit came over the WebSocket in two rounds. In the third it came over the draining
    long-poll.

**Switching back:** a parked fallback long-poll when the WebSocket opens, with a deposit at the switch
(±50 ms), 20 times at 40 ms, for each way of ending the long-poll:
- **"cancel"** (end the long-poll's request): 96 ms median, 111 max;
- **"drain"** (let the parked collect end by itself, no new one): 97 / 110, one message delivered by
  the draining long-poll.

No message was left stranded until its lease ended. Not shown: that cancelling is safe. The spec
says a relay that doesn't notice the broken connection can lease to it until its `wait` ends, and
the window on a local relay is small.

## The choice

Recommendation: **the long-poll** (DD5 (b)), run for the whole live session without the link's lock,
and kept for a call after the session expires. Not the WebSocket, for now:

- **The exit test:** the long-poll passes it with a large margin: 104 ms median against 2 s, at an
  80 ms round trip.
- **The WebSocket's only measured gain** is on bursts: 40–140 ms on ICE trickle messages. ICE
  doesn't wait for all its candidates, so that changes nothing a person notices.
- **Already built:** the long-poll is the relay's mandatory baseline, and the device engine already
  does it (`Session::poll`, `wait=25`).
- **No new dependency:** the WebSocket would bring a WebSocket crate into the desktop's TLS path. That
  is a new dependency to review and pin.
- **Nothing to switch:** the WebSocket brings a fallback, a `429` backoff and the switch back. The
  switch-back rule (drain, never cancel) would have to be right forever. The long-poll has none of
  them.
- **Kept as an option:** the WebSocket can come later if staging shows a gap. The harness measures it
  again in one command.

If the WebSocket is chosen after all, the measurements say: fall back at once on a `429`, try again
only after `retry_after`, and end the fallback long-poll by **draining** it, never by cancelling it.

**What this means for DT17(f):** with the long-poll alone, no upgrade is ever tried, so (f)'s
"no upgrade before `retry_after`" holds trivially. (f) would become: a collect refused `429` during a
call after the session expired waits its `retry_after`, collects again, and the call goes on. The
plan's text and the test case are for the plan change.

## What the link change is (after this note is agreed)

- **The split:** today the engine's `poll_batch` collects and then stores and acks the batch, all
  under the link's lock (`&mut store`). The change splits it in two.
  - A fetch that needs only the relay client and the mailbox key: the 25 s wait, outside the lock.
  - Store, then ack, under the lock, only once the batch is stored (as now).
  - The outbox flush and the token refresh stay with the locked part.
- **The loop:** the collect loop stops skipping rounds when a command holds the link. Instead, a
  fetched batch waits for the lock.
  - Leases are 60 s, so a lock held longer means the relay may deliver the batch again.
  - Delivery is at-least-once and deduplicated by `msg_id`, as now.
- **After the session expires:** while the desktop is a call's device, collecting goes on (§14.2
  "Sessions"). That part needs DC3's call state, so it is built and tested with DC3.

## Not shown here

- **The whole path:** the caller's tap to the desktop ringing also crosses phone → vault, the vault's
  handling, and vault → desktop. Only the last hop, the relay to the desktop, is measured. The
  20-times test from a real tap needs DC1/DC3 and a phone.
- **The staging relay:** DynamoDB, several processes, and a wake across processes. Only a single local
  relay on SQLite was measured.
- **Real networks:** packet loss, NATs, or proxies that cut idle connections. The delay is simulated.
- **The link:** these numbers come from a harness at the collect level, not from the desktop's link
  code.
- **A call going on after the session expires:** that is link and call state (DC3). At the relay
  level a collect doesn't depend on the vault's session at all.

## Found on the way

- **The relay doesn't run natively on Windows.** Opening the store renames the blob staging folder
  while the lock file inside it is open, which Windows refuses ("Access is denied"). The relay
  targets Linux, so this is no bug report, just why it ran in WSL.
- **`relayclient.OpenStream` drops `retry_after`.** On a refused upgrade it returns only the status.
  The harness reads the `Retry-After` header itself.
