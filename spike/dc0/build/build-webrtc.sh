#!/bin/bash
# DC0 spike: libwebrtc from source on Windows, pinned to the commit of
# LiveKit's prebuilt (webrtc-sdk m150_release a6e44487), with LiveKit's
# patches, and H.264 and Chrome's ffmpeg branding off. Times each phase.
#   build-webrtc.sh WORKDIR LIVEKIT_PATCH_DIR
set -euo pipefail
W=$1; P=$2
REV=a6e44487fb2a1bf9d6e741fe25cb21d21d478215
mkdir -p "$W" && cd "$W"
t() { local s=$(date +%s); "$@"; echo "PHASE $1 ${*:2:1} took $(( $(date +%s) - s )) s"; }
export DEPOT_TOOLS_WIN_TOOLCHAIN=0
export vs2022_install='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
export GYP_MSVS_VERSION=2022
export PATH="$W/depot_tools:$PATH"
[ -d depot_tools ] || t git clone -q --depth 1 https://chromium.googlesource.com/chromium/tools/depot_tools.git
echo "depot_tools at $(git -C depot_tools rev-parse HEAD)"
cat > .gclient <<GC
solutions = [{
  "name": "src",
  "url": "https://github.com/webrtc-sdk/webrtc.git@$REV",
  "deps_file": "DEPS",
  "managed": False,
  "custom_deps": {},
}]
target_os = ["win"]
GC
[ -d src/.git ] || t cmd.exe //c "gclient.bat sync -D --no-history --shallow"
echo "src at $(git -C src rev-parse HEAD)"
cd src
for p in add_licenses add_deps ssl_verify_callback_with_native_handle external_audio_source; do
  git apply --reverse --check --ignore-space-change --ignore-whitespace "$P/$p.patch" 2>/dev/null \
    || git apply --ignore-space-change --ignore-whitespace --whitespace=nowarn "$P/$p.patch"
done
# This machine's SDK lacks "Debugging Tools for Windows"; dbghelp.dll is
# only copied beside the build's own tools, never into webrtc.lib.
sed -i "s/('dbghelp.dll', False)/('dbghelp.dll', True)/" build/vs_toolchain.py
# LASTCHANGE looks only at Gerrit commits (Change-Id:); the fork's have
# none, so the link timestamp came out as 0 and lld-link refused it.
"$W"/depot_tools/bootstrap-3@*/python3/bin/python3.exe build/util/lastchange.py -o build/util/LASTCHANGE --filter '.*'
cd ..
mkdir -p src/out-x64-release
cat > src/out-x64-release/args.gn <<GN
is_debug = false
is_clang = true
target_cpu = "x64"
use_custom_libcxx = false
rtc_libvpx_build_vp9 = true
enable_libaom = true
rtc_include_tests = false
rtc_build_examples = false
rtc_build_tools = false
is_component_build = false
rtc_enable_protobuf = false
rtc_use_h264 = false
symbol_level = 0
enable_iterator_debugging = false
GN
t cmd.exe //c "gn.bat gen src\\out-x64-release --root=src"
# ninja pinned by the source's DEPS, not fetched as "latest".
t src/third_party/ninja/ninja.exe -C src/out-x64-release :default
ls -la src/out-x64-release/obj/webrtc.lib
du -sh src/out-x64-release 2>/dev/null | tail -1
# The dynamic C runtime (/MD) has no gn argument for a static build: DC0 tried
# it by changing `configs = [ ":static_crt" ]` to ":dynamic_crt" under
# "Desktop Windows" in src/build/config/win/BUILD.gn, in a second out dir
# (out-x64-md, same args.gn), then restored the file. A program linking that
# build needs RUSTFLAGS="-C target-feature=-crt-static" (RUSTFLAGS, since the
# rig's .cargo/config.toml sets +crt-static for its target).
