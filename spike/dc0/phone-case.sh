#!/bin/sh
# DC0: one INTERFACE.md case against the phone's DesktopCallDeviceTest, through the test TURN server.
# Usage: phone-case.sh <name> <rig args...>. Needs TURN_LAN (the TURN server's LAN address), TURN_PASS_FILE, ADB, SERIAL.
name=$1; shift
E=${RIG_EXE:-rig/target/release/dc0-rig.exe}; OUT=${OUT:-phone-out}; mkdir -p "$OUT"
"$ADB" -s "$SERIAL" reverse tcp:47600 tcp:47600 >/dev/null
"$ADB" -s "$SERIAL" reverse tcp:3478 tcp:3478 >/dev/null
$E --vettid --listen 127.0.0.1:47600 --case "$name" \
  --turn "turn:$TURN_LAN:3478?transport=tcp" --peer-turn "turn:127.0.0.1:3478?transport=tcp" \
  --turn-user dc0-test --turn-pass "$(cat "$TURN_PASS_FILE")" --relay-only "$@" > "$OUT/$name-rig.txt" 2>&1 &
p=$!
"$ADB" -s "$SERIAL" shell am instrument -w -r -e class com.vettid.core.calls.DesktopCallDeviceTest#callWithTheDesktop \
  com.vettid.core.calls.test/androidx.test.runner.AndroidJUnitRunner > "$OUT/$name-phone.txt" 2>&1
wait $p
grep -E "^OK|FAILURES|Tests run" "$OUT/$name-phone.txt" | head -2
grep ^SUMMARY "$OUT/$name-rig.txt" | python -I -c "
import json,sys
d=json.loads(sys.stdin.read()[8:])
for who in ('mine','peer'):
    m=d[who]
    if not m: print('$name', who, 'no result'); continue
    h=m.get('heard',{})
    pairs=[x for x in m.get('stats',[]) if 'pair' in x]
    print('$name', who, m.get('role'), 'tone', h.get('tone'), 'of', h.get('frames'), 'per_s', h.get('tone_per_s'), 'ended', m.get('ended_by'), 'states', m.get('states'), 'pair', pairs, 'rekey', m.get('rekey'))
"
