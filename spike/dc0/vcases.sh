#!/bin/sh
# DC0: the --vettid cases of INTERFACE.md, rig against rig on one machine. The leader (listening)
# rig sets the case; the follower is given only --follow, as the phone is. One line per side and case.
E=${RIG_EXE:-rig/target/release/dc0-rig.exe}
OUT=${OUT:-vcases-out}; mkdir -p "$OUT"
port=47620
run() { # name, leader args
  port=$((port+1))
  $E --vettid --listen 127.0.0.1:$port --case "$1" $2 > "$OUT/$1-leader.txt" 2>&1 &
  p=$!; sleep 1
  $E --vettid --follow --connect 127.0.0.1:$port > "$OUT/$1-follower.txt" 2>&1
  wait $p
  for s in leader follower; do
    grep ^SUMMARY "$OUT/$1-$s.txt" | python -I -c "import json,sys; m=json.loads(sys.stdin.read()[8:])['mine']; h=m['heard']; print('$1', '$s', m['role'], 'tone', h.get('tone'), 'of', h.get('frames'), 'per_s', h.get('tone_per_s'), 'ended', m['ended_by'], 'states', m['states'])"
  done
}
run normal-rig-calls "--role caller --secs 8"
run normal-phone-calls "--role callee --secs 8"
run wrong-key-to-phone "--role caller --secs 8 --tx-key wrong"
run wrong-key-from-phone "--role caller --secs 8 --peer-tx-key wrong"
run no-key-from-phone "--role caller --secs 8 --peer-tx-key none"
run key-change "--role caller --secs 12 --rekey-at 5"
run key-change-phone-late "--role caller --secs 12 --rekey-at 5 --peer-rekey-late 2"
run bye-rig "--role caller --secs 20 --bye-at 5"
run bye-phone "--role caller --secs 20 --peer-bye-at 5"
