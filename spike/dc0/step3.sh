#!/bin/bash
# Step 3 cases: key changes, the remote SDP edit, two sections, the log.
cd "$(dirname "$0")"
./run.sh R1-rekey-both  "--secs 16 --rekey-tx-at 10" "--secs 16 --rekey-rx-at 10"
./run.sh R2-rekey-late3 "--secs 18 --rekey-tx-at 10" "--secs 18 --rekey-rx-at 13"
./run.sh S0-plain       "--secs 10" "--secs 10"
./run.sh S1-opus-max    "--secs 10" "--secs 10 --opus-max 12000"
./run.sh S2-two-tracks  "--secs 10 --tracks 2" "--secs 10"
./run.sh L1-log-on      "--secs 10 --log-webrtc run/L1-log-on/caller-webrtc.log" "--secs 10 --log-webrtc run/L1-log-on/callee-webrtc.log"
./run.sh L0-log-off     "--secs 10" "--secs 10"
