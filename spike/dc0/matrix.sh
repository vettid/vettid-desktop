#!/bin/bash
# The step-2 cases, each with the discard flag on and off.
cd "$(dirname "$0")"
for disc in true false; do
  D="--secs 8 --discard $disc"
  ./run.sh "A-normal-$disc"            "$D"                         "$D"
  ./run.sh "B-rx-wrong-$disc"          "$D"                         "$D --rx-key wrong"
  ./run.sh "C-rx-none-$disc"           "$D"                         "$D --rx-key none"
  ./run.sh "D-tx-nokey-rx-plain-$disc" "$D --tx-key none"           "$D --no-rx-cryptor"
  ./run.sh "D2-tx-late-$disc"          "$D --tx-key late:4"         "$D"
  ./run.sh "E-tx-plain-rx-key-$disc"   "$D --no-tx-cryptor"         "$D"
  ./run.sh "E2-tx-plain-rx-nokey-$disc" "$D --no-tx-cryptor"        "$D --rx-key none"
  ./run.sh "F-tx-key-rx-plain-$disc"   "$D"                         "$D --no-rx-cryptor"
done
