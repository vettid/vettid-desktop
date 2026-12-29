#!/bin/sh
# Two local relays for DC2, run inside WSL (the relay is Linux-only: on
# Windows it can't rename its blob staging folder while its lock file is
# open). Usage, from Windows: wsl.exe -e sh relays-wsl.sh /mnt/c/.../relay-linux
# Keep the wsl.exe session open (the relays end with it).
#   18090: default limits.   18091: one WebSocket session (for r429).
#   18092: named https://relay.vettid.test, behind `collect -scenario devfront`.
set -e
BIN=${1:?path to a linux build of vettid-relay cmd/relay}
D=$HOME/dc2relay; mkdir -p $D; cp "$BIN" $D/relay; cd $D; rm -rf r1 r2 r3; mkdir r1 r2 r3
RELAY_LISTEN_ADDR=127.0.0.1:18090 RELAY_METRICS_ADDR=127.0.0.1:19090 RELAY_BASE_URL=http://127.0.0.1:18090 RELAY_DB_PATH=$D/r1/relay.db ./relay > r1.log 2>&1 &
RELAY_LISTEN_ADDR=127.0.0.1:18091 RELAY_METRICS_ADDR=127.0.0.1:19091 RELAY_BASE_URL=http://127.0.0.1:18091 RELAY_DB_PATH=$D/r2/relay.db \
 RELAY_MAX_WS_SESSIONS=1 RELAY_MAX_WS_SESSIONS_PER_NETWORK=1 RELAY_MAX_WS_SESSIONS_PER_NETWORK_HARD=1 ./relay > r2.log 2>&1 &
RELAY_LISTEN_ADDR=127.0.0.1:18092 RELAY_METRICS_ADDR=127.0.0.1:19092 RELAY_BASE_URL=https://relay.vettid.test RELAY_DB_PATH=$D/r3/relay.db ./relay > r3.log 2>&1 &
wait
