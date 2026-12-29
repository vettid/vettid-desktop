# Lays out a from-source build like LiveKit's artifact: lib/, include/, *.ninja.
import os, shutil, sys
src, out, dst = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(dst + '/lib', exist_ok=True)
shutil.copy2(out + '/obj/webrtc.lib', dst + '/lib/webrtc.lib')
for f in ['obj/webrtc.ninja', 'obj/modules/desktop_capture/desktop_capture.ninja', 'args.gn']:
    shutil.copy2(out + '/' + f, dst + '/' + os.path.basename(f))
n = 0
for root, dirs, files in os.walk(src):
    dirs[:] = [d for d in dirs if not d.startswith('out') and d != '.git']
    for f in files:
        if f.endswith(('.h', '.inc')):
            rel = os.path.relpath(os.path.join(root, f), src)
            os.makedirs(os.path.dirname(dst + '/include/' + rel), exist_ok=True)
            shutil.copy2(os.path.join(root, f), dst + '/include/' + rel); n += 1
print('headers', n)
