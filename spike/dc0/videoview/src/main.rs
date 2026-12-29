//! DC0 item 7 (DD6 (a)): a video frame drawn in the Tauri window by a native view.
//!
//! Two peer connections in the app's own process: one sends a VP8 test pattern, the other receives it, with
//! frame encryption both ends (the video key of CALL-MEDIA "Video frames", from a made-up TEST k_call). The
//! decrypted remote frames are drawn by a native Win32 child window placed over the webview.
//!
//! After `--secs` seconds it reads back what is on the screen inside the child window, checks the test
//! pattern's four colours there, writes `result.json` (and `screen.bgra`, the child's pixels) into `--out`,
//! and exits. `--wrong-key` gives the receiver a wrong key: nothing may be drawn.
//!
//! TEST KEYS ONLY. Host candidates on this machine only; no server of any kind.

#![cfg(windows)]

use std::{
    sync::{
        atomic::{AtomicIsize, AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

use libwebrtc::{
    native::frame_cryptor::{
        EncryptionAlgorithm, FrameCryptor, KeyDerivationAlgorithm, KeyProvider, KeyProviderOptions,
    },
    peer_connection_factory::native::PeerConnectionFactoryExt,
    prelude::*,
    video_frame::{native::VideoFrameBufferExt, I420Buffer, VideoBuffer, VideoFormatType, VideoFrame, VideoRotation},
    video_source::{native::NativeVideoSource, VideoResolution},
    video_stream::native::NativeVideoStream,
    MediaType,
};
use serde_json::json;
use tauri::Manager;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

const W: u32 = 640;
const H: u32 = 360;
/// Made-up TEST k_call, as in the rig (`TEST_K_CALL`), and a wrong one.
const TEST_K_CALL: [u8; 32] = [0x71; 32];
const TEST_K_CALL_WRONG: [u8; 32] = [0x73; 32];
const TEST_CALL_ID: &str = "dc0-test-call-0001";
const VIDEO_LABEL: &[u8] = b"vettid/vms/2/call-media-video";
const RATCHET_SALT: &[u8] = b"vettid/vms/2/call-frame";

/// The latest decoded frame, BGRA top-down, for the child window to paint.
static FRAME: Mutex<Option<Vec<u8>>> = Mutex::new(None);
static CHILD: AtomicIsize = AtomicIsize::new(0);
static RECEIVED: AtomicU64 = AtomicU64::new(0);
static PAINTED: AtomicU64 = AtomicU64::new(0);

/// The test pattern's four quadrants, as (Y, U, V) and the RGB they should show as.
const QUADS: [((u8, u8, u8), (u8, u8, u8), &str); 4] = [
    ((81, 90, 240), (255, 0, 0), "red"),     // top left
    ((145, 54, 34), (0, 255, 0), "green"),   // top right
    ((41, 240, 110), (0, 0, 255), "blue"),   // bottom left
    ((210, 16, 146), (255, 255, 0), "yellow"), // bottom right
];

struct Len(usize);
impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// `k_dir_video` (CALL-MEDIA "Video frames"): the direction key with the video label as salt, suite 1.
fn video_key(k_call: &[u8], direction: &str) -> Vec<u8> {
    let info = format!("1\x001\x00{direction}\x00{TEST_CALL_ID}");
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, VIDEO_LABEL).extract(k_call);
    let info = [info.as_bytes()];
    let okm = prk.expand(&info, Len(32)).unwrap();
    let mut out = vec![0u8; 32];
    okm.fill(&mut out).unwrap();
    out
}

fn key_provider() -> KeyProvider {
    KeyProvider::new(KeyProviderOptions {
        shared_key: false,
        ratchet_window_size: 0,
        ratchet_salt: RATCHET_SALT.to_vec(),
        failure_tolerance: 10,
        key_ring_size: 1,
        key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
        discard_frame_when_cryptor_not_ready: true,
        key_size: 128,
    })
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_PAINT {
        let mut ps: PAINTSTRUCT = std::mem::zeroed();
        let dc = BeginPaint(hwnd, &mut ps);
        if let Some(px) = FRAME.lock().unwrap().as_ref() {
            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = W as i32;
            bi.bmiHeader.biHeight = -(H as i32); // top-down
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            StretchDIBits(dc, 0, 0, W as i32, H as i32, 0, 0, W as i32, H as i32, px.as_ptr() as _, &bi, DIB_RGB_COLORS, SRCCOPY);
            PAINTED.fetch_add(1, Ordering::Relaxed);
        } else {
            let r = RECT { left: 0, top: 0, right: W as i32, bottom: H as i32 };
            FillRect(dc, &r, GetStockObject(BLACK_BRUSH) as HBRUSH);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    DefWindowProcW(hwnd, msg, wp, lp)
}

/// The native view: a child window of the Tauri window, over the webview, at (20, 20).
unsafe fn make_child(parent: HWND) -> HWND {
    let class: Vec<u16> = "DC0VideoView\0".encode_utf16().collect();
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wndproc),
        hInstance: GetModuleHandleW(std::ptr::null()),
        lpszClassName: class.as_ptr(),
        hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
        ..std::mem::zeroed()
    };
    RegisterClassW(&wc);
    let child = CreateWindowExW(
        0,
        class.as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
        20,
        20,
        W as i32,
        H as i32,
        parent,
        std::ptr::null_mut(),
        wc.hInstance,
        std::ptr::null(),
    );
    // Above the webview's own child windows.
    SetWindowPos(child, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    child
}

fn pattern(n: u64) -> I420Buffer {
    let mut b = I420Buffer::new(W, H);
    let (sy, su, sv) = b.strides();
    let bar = ((n * 8) % W as u64) as u32;
    let (y, u, v) = b.data_mut();
    for row in 0..H {
        for col in 0..W {
            let q = (row >= H / 2) as usize * 2 + (col >= W / 2) as usize;
            let mut yy = QUADS[q].0 .0;
            // A moving white bar, so that motion shows; kept off the sampled points.
            if col >= bar && col < bar + 8 && (row < 40 || row > H - 40) {
                yy = 235;
            }
            y[(row * sy + col) as usize] = yy;
        }
    }
    for row in 0..H / 2 {
        for col in 0..W / 2 {
            let q = (row >= H / 4) as usize * 2 + (col >= W / 4) as usize;
            u[(row * su + col) as usize] = QUADS[q].0 .1;
            v[(row * sv + col) as usize] = QUADS[q].0 .2;
        }
    }
    b
}

async fn call(wrong_key: bool) {
    let factory = PeerConnectionFactory::default();
    let a = factory.create_peer_connection(RtcConfiguration::default()).unwrap();
    let b = factory.create_peer_connection(RtcConfiguration::default()).unwrap();

    let source = NativeVideoSource::new(VideoResolution { width: W, height: H }, false);
    let track = factory.create_video_track("video0", source.clone());
    let sender = a.add_track(MediaStreamTrack::Video(track), &["vettid"]).unwrap();
    let vp8: Vec<_> = factory
        .get_rtp_sender_capabilities(MediaType::Video)
        .codecs
        .into_iter()
        .filter(|c| c.mime_type.eq_ignore_ascii_case("video/VP8"))
        .collect();
    a.transceivers()[0].set_codec_preferences(vp8).expect("VP8");

    let kpa = key_provider();
    kpa.set_key("send-video".into(), 0, video_key(&TEST_K_CALL, "caller"));
    let fa = FrameCryptor::new_for_rtp_sender(&factory, "send-video".into(), EncryptionAlgorithm::AesGcm, kpa.clone(), sender);
    fa.set_key_index(0);
    fa.set_enabled(true);

    // Candidates straight across, once each side's remote description is set.
    let (ca_tx, mut ca_rx) = mpsc::unbounded_channel::<IceCandidate>();
    let (cb_tx, mut cb_rx) = mpsc::unbounded_channel::<IceCandidate>();
    a.on_ice_candidate(Some(Box::new(move |c| {
        let _ = ca_tx.send(c);
    })));
    b.on_ice_candidate(Some(Box::new(move |c| {
        let _ = cb_tx.send(c);
    })));

    let offer = a.create_offer(OfferOptions::default()).await.unwrap();
    a.set_local_description(offer.clone()).await.unwrap();
    b.set_remote_description(offer).await.unwrap();
    // The receiver's cryptor before any media can arrive.
    let kpb = key_provider();
    let k = if wrong_key { TEST_K_CALL_WRONG } else { TEST_K_CALL };
    kpb.set_key("receive-video".into(), 0, video_key(&k, "caller"));
    let rtr = b.transceivers().into_iter().next().expect("video transceiver");
    let fb = FrameCryptor::new_for_rtp_receiver(&factory, "receive-video".into(), EncryptionAlgorithm::AesGcm, kpb.clone(), rtr.receiver());
    fb.on_state_change(Some(Box::new(|_, st| println!("{}", json!({"ev": "receiver_cryptor", "state": format!("{st:?}")})))));
    fb.set_key_index(0);
    fb.set_enabled(true);
    // The remote track exists once the offer is applied (its `on_track` has already fired by then).
    let remote = rtr.receiver().track();
    let answer = b.create_answer(AnswerOptions::default()).await.unwrap();
    b.set_local_description(answer.clone()).await.unwrap();
    a.set_remote_description(answer).await.unwrap();
    {
        let (a, b) = (a.clone(), b.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(c) = ca_rx.recv() => { let _ = b.add_ice_candidate(c).await; }
                    Some(c) = cb_rx.recv() => { let _ = a.add_ice_candidate(c).await; }
                    else => break,
                }
            }
        });
    }

    // The test pattern at 30 frames a second.
    tokio::spawn(async move {
        let mut n = 0u64;
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        loop {
            tick.tick().await;
            let mut f = VideoFrame::new(VideoRotation::VideoRotation0, pattern(n));
            f.timestamp_us = (n * 33_333) as i64;
            source.capture_frame(&f);
            n += 1;
        }
    });

    // The remote track's frames into the native view.
    if let Some(MediaStreamTrack::Video(vt)) = remote {
        let mut s = NativeVideoStream::new(vt);
        while let Some(f) = s.next().await {
            let i420 = f.buffer.to_i420();
            if i420.width() != W || i420.height() != H {
                continue;
            }
            let mut px = vec![0u8; (W * H * 4) as usize];
            // libyuv's names give the 32-bit word's order: its "ARGB" is B, G, R, A in memory, which is what
            // GDI's 32-bit DIB wants ("BGRA" would be A, R, G, B in memory).
            i420.to_argb(VideoFormatType::ARGB, &mut px, W * 4, W as i32, H as i32);
            *FRAME.lock().unwrap() = Some(px);
            RECEIVED.fetch_add(1, Ordering::Relaxed);
            let child = CHILD.load(Ordering::Relaxed);
            if child != 0 {
                unsafe { InvalidateRect(child as HWND, std::ptr::null(), 0) };
            }
        }
    }
    drop((fa, fb, a, b));
}

/// The window as the compositor has it (`PrintWindow`, `PW_RENDERFULLCONTENT`), whatever covers it on the
/// screen: the child's area cut out of it, and the four quadrant centres compared.
unsafe fn window_capture(child: HWND) -> (Vec<u8>, serde_json::Value) {
    let parent = GetParent(child);
    // The parent's children, topmost first, before and after raising ours.
    let order = || {
        let mut v = vec![];
        let mut h = GetWindow(parent, GW_CHILD);
        while !h.is_null() {
            let mut name = [0u16; 128];
            let n = GetClassNameW(h, name.as_mut_ptr(), 128);
            v.push(format!("{}{}", String::from_utf16_lossy(&name[..n.max(0) as usize]), if h == child { " (ours)" } else { "" }));
            h = GetWindow(h, GW_HWNDNEXT);
        }
        v
    };
    let before = order();
    if std::env::var("DC0_NO_RAISE").as_deref() != Ok("1") {
        SetWindowPos(child, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        RedrawWindow(child, std::ptr::null(), std::ptr::null_mut(), RDW_INVALIDATE | RDW_UPDATENOW);
    }
    let after = order();
    let (mut pr, mut cr): (RECT, RECT) = (std::mem::zeroed(), std::mem::zeroed());
    GetWindowRect(parent, &mut pr);
    GetWindowRect(child, &mut cr);
    let (pw, ph) = (pr.right - pr.left, pr.bottom - pr.top);
    let sdc = GetDC(std::ptr::null_mut());
    let mdc = CreateCompatibleDC(sdc);
    let bmp = CreateCompatibleBitmap(sdc, pw, ph);
    SelectObject(mdc, bmp as _);
    let ok = windows_sys::Win32::Storage::Xps::PrintWindow(parent, mdc, 2 /* PW_RENDERFULLCONTENT */) != 0;
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = pw;
    bi.bmiHeader.biHeight = -ph;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    let mut all = vec![0u8; (pw * ph * 4) as usize];
    GetDIBits(mdc, bmp, 0, ph as u32, all.as_mut_ptr() as _, &mut bi, DIB_RGB_COLORS);
    DeleteObject(bmp as _);
    DeleteDC(mdc);
    ReleaseDC(std::ptr::null_mut(), sdc);
    let (ox, oy) = (cr.left - pr.left, cr.top - pr.top);
    let mut px = vec![0u8; (W * H * 4) as usize];
    for y in 0..H as i32 {
        for x in 0..W as i32 {
            let (sx, sy) = (ox + x, oy + y);
            if sx < pw && sy < ph {
                let s = ((sy * pw + sx) * 4) as usize;
                let d = ((y * W as i32 + x) * 4) as usize;
                px[d..d + 4].copy_from_slice(&all[s..s + 4]);
            }
        }
    }
    let mut quads = vec![];
    for (q, (_, want, name)) in QUADS.iter().enumerate() {
        let (x, y) = ((q % 2) as u32 * W / 2 + W / 4, (q / 2) as u32 * H / 2 + H / 4);
        let i = ((y * W + x) * 4) as usize;
        let got = (px[i + 2], px[i + 1], px[i]);
        let close = [(got.0, want.0), (got.1, want.1), (got.2, want.2)].iter().all(|(g, w)| (*g as i32 - *w as i32).abs() <= 40);
        quads.push(json!({"quadrant": name, "rgb": [got.0, got.1, got.2], "matches": close}));
    }
    (px, json!({"printwindow_ok": ok, "quadrants": quads, "children_before": before, "children_after": after}))
}

/// What the screen shows inside the child window: its pixels read back from the screen, and each quadrant's
/// centre compared with the pattern's colour.
unsafe fn read_back(child: HWND) -> (Vec<u8>, serde_json::Value) {
    let mut r: RECT = std::mem::zeroed();
    GetWindowRect(child, &mut r);
    let sdc = GetDC(std::ptr::null_mut());
    let mdc = CreateCompatibleDC(sdc);
    let bmp = CreateCompatibleBitmap(sdc, W as i32, H as i32);
    SelectObject(mdc, bmp as _);
    BitBlt(mdc, 0, 0, W as i32, H as i32, sdc, r.left, r.top, SRCCOPY);
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = W as i32;
    bi.bmiHeader.biHeight = -(H as i32);
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    let mut px = vec![0u8; (W * H * 4) as usize];
    GetDIBits(mdc, bmp, 0, H, px.as_mut_ptr() as _, &mut bi, DIB_RGB_COLORS);
    DeleteObject(bmp as _);
    DeleteDC(mdc);
    ReleaseDC(std::ptr::null_mut(), sdc);
    let mut quads = vec![];
    for (q, (_, want, name)) in QUADS.iter().enumerate() {
        let (x, y) = ((q % 2) as u32 * W / 2 + W / 4, (q / 2) as u32 * H / 2 + H / 4);
        let i = ((y * W + x) * 4) as usize;
        let got = (px[i + 2], px[i + 1], px[i]);
        let close = [(got.0, want.0), (got.1, want.1), (got.2, want.2)].iter().all(|(g, w)| (*g as i32 - *w as i32).abs() <= 40);
        quads.push(json!({"quadrant": name, "rgb": [got.0, got.1, got.2], "matches": close}));
    }
    // What is on top at the child's centre, and the window's own state.
    let center = windows_sys::Win32::Foundation::POINT { x: (r.left + r.right) / 2, y: (r.top + r.bottom) / 2 };
    let top = WindowFromPoint(center);
    let mut name = [0u16; 128];
    let n = GetClassNameW(top, name.as_mut_ptr(), 128);
    let parent = GetParent(child);
    let mut pr: RECT = std::mem::zeroed();
    GetWindowRect(parent, &mut pr);
    let diag = json!({
        "child_rect": [r.left, r.top, r.right, r.bottom], "parent_rect": [pr.left, pr.top, pr.right, pr.bottom],
        "parent_visible": IsWindowVisible(parent) != 0, "parent_minimized": IsIconic(parent) != 0,
        "child_visible": IsWindowVisible(child) != 0,
        "on_top_at_center_is_child": top == child, "on_top_class": String::from_utf16_lossy(&name[..n.max(0) as usize]),
    });
    (px, json!({"quadrants": quads, "diag": diag}))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let secs: u64 = args.iter().position(|a| a == "--secs").and_then(|i| args.get(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(10);
    let out = args.iter().position(|a| a == "--out").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| ".".into());
    let wrong_key = args.iter().any(|a| a == "--wrong-key");
    let args2 = args.clone();
    let t0 = Instant::now();

    tauri::Builder::default()
        .setup(move |app| {
            let args = args2.clone();
            let win = app.get_webview_window("main").unwrap();
            let parent = win.hwnd()?.0 as HWND;
            // For the read-back only: on top and at a known spot, since a window started from a background
            // process doesn't come to the front and the screen there would show whatever covers it.
            unsafe { SetWindowPos(parent, HWND_TOPMOST, 40, 40, 0, 0, SWP_NOSIZE | SWP_SHOWWINDOW) };
            let child = unsafe { make_child(parent) };
            CHILD.store(child as isize, Ordering::Relaxed);
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new().unwrap().block_on(call(wrong_key));
            });
            let handle = app.handle().clone();
            let beside = !args.iter().any(|a| a == "--over");
            std::thread::spawn(move || {
                // Without --over: the webview keeps only the window's lower part, below the video (as Tauri 2's
                // webview bounds would place it), since nothing GDI draws can show above WebView2's composition.
                std::thread::sleep(Duration::from_secs(2));
                if beside {
                    let _ = handle.run_on_main_thread(|| unsafe {
                        let child = CHILD.load(Ordering::Relaxed) as HWND;
                        let parent = GetParent(child);
                        let mut cr: RECT = std::mem::zeroed();
                        GetClientRect(parent, &mut cr);
                        let mut h = GetWindow(parent, GW_CHILD);
                        while !h.is_null() {
                            if h != child {
                                SetWindowPos(h, std::ptr::null_mut(), 0, 400, cr.right, cr.bottom - 400, SWP_NOZORDER | SWP_NOACTIVATE);
                            }
                            h = GetWindow(h, GW_HWNDNEXT);
                        }
                    });
                }
                std::thread::sleep(Duration::from_secs(secs.saturating_sub(2)));
                let (tx, rx) = std::sync::mpsc::channel();
                // Read the screen on the window's own thread.
                let _ = handle.run_on_main_thread(move || {
                    let child = CHILD.load(Ordering::Relaxed) as HWND;
                    let _ = tx.send(unsafe { (read_back(child), window_capture(child)) });
                });
                let ((px, quads), (wpx, wquads)) = rx.recv().unwrap();
                let result = json!({
                    "wrong_key": wrong_key,
                    "layout": if beside { "beside the webview" } else { "over the webview" },
                    "secs": t0.elapsed().as_secs_f64(),
                    "frames_received": RECEIVED.load(Ordering::Relaxed),
                    "frames_painted": PAINTED.load(Ordering::Relaxed),
                    "screen": quads,
                    "window": wquads,
                });
                let _ = std::fs::write(format!("{out}/window.bgra"), wpx);
                println!("RESULT {result}");
                let _ = std::fs::write(format!("{out}/result.json"), result.to_string());
                let _ = std::fs::write(format!("{out}/screen.bgra"), px);
                handle.exit(0);
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("tauri");
}
