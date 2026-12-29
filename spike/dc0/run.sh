#!/bin/bash
# Runs one case of the two-process call: ./run.sh NAME "CALLER FLAGS" "CALLEE FLAGS"
set -uo pipefail
cd "$(dirname "$0")"
name=$1; d=run/$name
rm -rf "$d" && mkdir -p "$d"
exe=${RIG_EXE:-rig/target/release/dc0-rig.exe}
$exe --role caller --dir "$d" $2 > "$d/caller.out" 2>&1 & p1=$!
$exe --role callee --dir "$d" $3 > "$d/callee.out" 2>&1 & p2=$!
wait $p1; e1=$?; wait $p2; e2=$?
echo "== $name (exit $e1 $e2)"
grep -h '^SUMMARY' "$d/caller.out" "$d/callee.out" | cut -c9-
