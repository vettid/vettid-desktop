#!/bin/sh
cd "$(dirname "$0")"; C=${COLLECT:-./collect.exe}; mkdir -p results
set -x
$C -scenario ring -n 20 -delay 0      > results/ring-0.jsonl
$C -scenario ring -n 20 -delay 40ms   > results/ring-40.jsonl
$C -scenario ring -n 20 -delay 150ms  > results/ring-150.jsonl
$C -scenario ice -n 20 -delay 40ms    > results/ice-40.jsonl
$C -scenario ice -n 20 -delay 150ms   > results/ice-150.jsonl
$C -scenario drop -n 10 -delay 40ms   > results/drop-40.jsonl
$C -scenario switch -n 20 -delay 40ms > results/switch-40.jsonl
$C -relay http://127.0.0.1:18091 -scenario r429 -n 3 -delay 40ms > results/r429-40.jsonl
echo ALLDONE
