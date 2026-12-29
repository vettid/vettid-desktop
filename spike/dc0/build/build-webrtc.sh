#!/bin/bash
# DC0 spike: libwebrtc from source on Windows, pinned to the commit of
# LiveKit's prebuilt (webrtc-sdk m150_release a6e44487), with LiveKit's
# patches, and H.264 and Chrome's ffmpeg branding off. Times each phase.
#   build-webrtc.sh WORKDIR LIVEKIT_PATCH_DIR
# CRT=md builds with the dynamic C runtime (dynamic-crt.patch), into out-x64-md.
set -euo pipefail
W=$1; P=$2
HERE=$(cd "$(dirname "$0")" && pwd)
REV=a6e44487fb2a1bf9d6e741fe25cb21d21d478215
# depot_tools pinned, and kept from updating itself (gclient does on every run otherwise).
DEPOT_TOOLS_REV=f16280dcfa3b87960a46ddd57f019f0f6a66c683
export DEPOT_TOOLS_UPDATE=0
OUT=out-x64-release; [ "${CRT:-mt}" = md ] && OUT=out-x64-md
mkdir -p "$W" && cd "$W"
t() { local s=$(date +%s); "$@"; echo "PHASE $1 ${*:2:1} took $(( $(date +%s) - s )) s"; }
export DEPOT_TOOLS_WIN_TOOLCHAIN=0
export vs2022_install='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
export GYP_MSVS_VERSION=2022
export PATH="$W/depot_tools:$PATH"
if [ ! -d depot_tools ]; then
  git init -q depot_tools
  t git -C depot_tools fetch -q --depth 1 https://chromium.googlesource.com/chromium/tools/depot_tools.git $DEPOT_TOOLS_REV
  git -C depot_tools checkout -q FETCH_HEAD
fi
[ "$(git -C depot_tools rev-parse HEAD)" = $DEPOT_TOOLS_REV ] || { echo "depot_tools is not at $DEPOT_TOOLS_REV"; exit 1; }
# With DEPOT_TOOLS_UPDATE=0 its own bootstrap is skipped too: run it once (the Python it installs is
# pinned by depot_tools' manifest).
ls -d depot_tools/bootstrap-3@* >/dev/null 2>&1 || t cmd.exe //c "depot_tools\\bootstrap\\win_tools.bat"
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
# The dynamic C runtime: gn has no argument for it in a static build.
if [ "${CRT:-mt}" = md ]; then
  git -C build apply --reverse --check "$HERE/dynamic-crt.patch" 2>/dev/null || git -C build apply "$HERE/dynamic-crt.patch"
else
  git -C build apply --reverse --check "$HERE/dynamic-crt.patch" 2>/dev/null && git -C build apply --reverse "$HERE/dynamic-crt.patch"
fi
cd ..
# What the build used, for the record (the compiler itself is pinned by DEPS).
echo "Build Tools $("/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" -products '*' -property catalog_productDisplayVersion | head -1)," \
  "MSVC $(cat "/c/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt")," \
  "Windows SDK $(ls "/c/Program Files (x86)/Windows Kits/10/Include/" | sort -V | tail -1)," \
  "$(src/third_party/llvm-build/Release+Asserts/bin/clang-cl.exe --version | head -1)"
mkdir -p src/$OUT
cat > src/$OUT/args.gn <<GN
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
t cmd.exe //c "gn.bat gen src\\$OUT --root=src"
# ninja pinned by the source's DEPS, not fetched as "latest".
t src/third_party/ninja/ninja.exe -C src/$OUT :default
ls -la src/$OUT/obj/webrtc.lib
sha256sum src/$OUT/obj/webrtc.lib
# A program linking the CRT=md build needs RUSTFLAGS="-C target-feature=-crt-static"
# (RUSTFLAGS, since the rig's .cargo/config.toml sets +crt-static for its target).
