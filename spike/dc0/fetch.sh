#!/bin/bash
# DC0 spike: fetch the pinned bindings and the pinned libwebrtc prebuilt into
# vendor/ (not committed), check every checksum, and apply our patch.
# Nothing here is built or shipped; see README.md.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p vendor
cd vendor

fetch_crate() { # name version sha256
  [ -d "$1" ] && return
  curl -sSfL -o "$1.crate" "https://static.crates.io/crates/$1/$1-$2.crate"
  echo "$3 *$1.crate" | sha256sum -c -
  tar -xzf "$1.crate" && mv "$1-$2" "$1" && rm "$1.crate"
}
fetch_crate webrtc-sys 0.4.0 18083241b90ba273fb00d16629897f0dffb5614b5cc7e0a2f9efe4e628d4799b
fetch_crate libwebrtc  0.5.0 43f12fcb6710cb7c0bbe86c016d1bd81a05197a8174dad3a2f8b37c2cbdb1aa0

# LiveKit's prebuilt for tag webrtc-a6e4448 (webrtc-sdk m150_release a6e44487).
# Pinned by its SHA-256 here; the crate's own download checks none.
if [ ! -d win-x64-release ]; then
  [ -f webrtc.zip ] || curl -sSfL -o webrtc.zip "https://github.com/livekit/rust-sdks/releases/download/webrtc-a6e4448/webrtc-win-x64-release.zip"
  echo "464c2aff2ff84f78e08c205a21cff82ef093a2532cf0bd800bb34347a0f0360c *webrtc.zip" | sha256sum -c -
  python -I -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall('.')" webrtc.zip
  rm webrtc.zip
fi

# Our patches: 0001, the two key-provider options the bindings don't pass through;
# 0002, libwebrtc's log only when the program asks for it (enable_log_sink).
for p in 0001-key-provider-options 0002-log-sink-opt-in; do
  if ! patch -p1 -R --dry-run -s -f < ../patches/$p.patch >/dev/null 2>&1; then
    patch -p1 -N < ../patches/$p.patch
  fi
done
echo fetched
