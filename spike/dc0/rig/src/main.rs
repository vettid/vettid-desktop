//! DC0 spike rig (CALLS-PLAN §14.4): one audio call between two processes on
//! one machine, frames encrypted both ways with the key-provider options of
//! VAULT-MESSAGING §10.10. Signalling is hard-coded: each side writes its SDP
//! and ICE candidates to a file in a folder both can read.
//!
//! TEST KEYS ONLY: the keys below are made up and named as such. No server,
//! TURN entry or credential of any kind is used: host candidates only.
//!
//! Each side sends a tone (caller 440 Hz, callee 660 Hz) and checks what it
//! plays: a frame "carries the tone" when it is loud and its energy sits at the
//! peer's frequency. A frame played in clear or under a wrong key would show
//! as tone frames where none may be.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use libwebrtc::{
    audio_source::native::NativeAudioSource,
    audio_stream::native::NativeAudioStream,
    native::frame_cryptor::{
        EncryptionAlgorithm, EncryptionState, FrameCryptor, KeyDerivationAlgorithm, KeyProvider,
        KeyProviderOptions,
    },
    peer_connection::TrackEvent,
    peer_connection_factory::native::PeerConnectionFactoryExt,
    prelude::*,
    stats::RtcStats,
};
use serde_json::{json, Value};
use tokio_stream::StreamExt;

/// Made-up test key: the caller's sending direction.
const TEST_KEY_CALLER_TO_CALLEE: [u8; 32] = [0x11; 32];
/// Made-up test key: the callee's sending direction.
const TEST_KEY_CALLEE_TO_CALLER: [u8; 32] = [0x22; 32];
/// Made-up test key that matches neither direction.
const TEST_KEY_WRONG: [u8; 32] = [0x33; 32];

/// §10.10: `ratchetSalt`, the frame-key derivation's salt.
const RATCHET_SALT: &[u8] = b"vettid/vms/2/call-frame";

const RATE: u32 = 48_000;
const FRAME: u32 = RATE / 100; // 10 ms

#[derive(Clone, Copy, Debug, PartialEq)]
enum Key {
    Right,
    Wrong,
    None,
    /// The right key, set this many seconds after the call starts.
    Late(u64),
}

fn parse_key(s: &str) -> Key {
    match s {
        "right" => Key::Right,
        "wrong" => Key::Wrong,
        "none" => Key::None,
        _ => Key::Late(s.strip_prefix("late:").and_then(|n| n.parse().ok()).expect("key: right|wrong|none|late:N")),
    }
}

struct Args {
    caller: bool,
    dir: PathBuf,
    secs: u64,
    tx_key: Key,
    rx_key: Key,
    tx_cryptor: bool,
    rx_cryptor: bool,
    discard: bool,
    log_webrtc: Option<PathBuf>,
}

fn args() -> Args {
    let mut a = Args {
        caller: true,
        dir: PathBuf::from("run"),
        secs: 10,
        tx_key: Key::Right,
        rx_key: Key::Right,
        tx_cryptor: true,
        rx_cryptor: true,
        discard: true,
        log_webrtc: None,
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < v.len() {
        let val = || v.get(i + 1).cloned().expect("missing value");
        match v[i].as_str() {
            "--role" => a.caller = val() == "caller",
            "--dir" => a.dir = PathBuf::from(val()),
            "--secs" => a.secs = val().parse().unwrap(),
            "--tx-key" => a.tx_key = parse_key(&val()),
            "--rx-key" => a.rx_key = parse_key(&val()),
            "--discard" => a.discard = val() == "true",
            "--log-webrtc" => a.log_webrtc = Some(PathBuf::from(val())),
            "--no-tx-cryptor" => {
                a.tx_cryptor = false;
                i -= 1
            }
            "--no-rx-cryptor" => {
                a.rx_cryptor = false;
                i -= 1
            }
            o => panic!("unknown argument {o}"),
        }
        i += 2;
    }
    a
}

/// Writes the stack's log lines (target `libwebrtc`) to a file: item 5.
struct FileLog(Mutex<fs::File>);
impl log::Log for FileLog {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        let mut f = self.0.lock().unwrap();
        let _ = writeln!(f, "{} {} {}", r.level(), r.target(), r.args());
    }
    fn flush(&self) {}
}

type Events = Arc<Mutex<Vec<Value>>>;

fn event(events: &Events, t0: Instant, what: Value) {
    let mut e = what;
    e["t"] = json!((t0.elapsed().as_millis() as f64) / 1000.0);
    println!("{e}");
    events.lock().unwrap().push(e);
}

/// The share of a frame's energy at `hz` (1.0 for a pure tone at it).
fn tone_share(x: &[i16], hz: f64) -> (f64, f64) {
    let n = x.len() as f64;
    let w = 2.0 * std::f64::consts::PI * hz / RATE as f64;
    let c = 2.0 * w.cos();
    let (mut s1, mut s2, mut sq) = (0.0f64, 0.0f64, 0.0f64);
    for &v in x {
        let v = v as f64;
        let s0 = v + c * s1 - s2;
        s2 = s1;
        s1 = s0;
        sq += v * v;
    }
    let p = s1 * s1 + s2 * s2 - c * s1 * s2;
    let rms = (sq / n).sqrt();
    let share = if sq > 0.0 { 2.0 * p / (n * sq) } else { 0.0 };
    (rms, share)
}

async fn wait_file(p: &Path) -> Value {
    loop {
        if let Ok(s) = fs::read_to_string(p) {
            if let Ok(v) = serde_json::from_str::<Value>(&s) {
                return v;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn write_file(p: &Path, v: &Value) {
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, v.to_string()).unwrap();
    fs::rename(&tmp, p).unwrap();
}

#[tokio::main]
async fn main() {
    let a = args();
    let t0 = Instant::now();
    let events: Events = Arc::default();
    if let Some(p) = &a.log_webrtc {
        let f = fs::File::create(p).unwrap();
        log::set_logger(Box::leak(Box::new(FileLog(Mutex::new(f))))).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
    }
    fs::create_dir_all(&a.dir).unwrap();
    let (role, mine, theirs, my_hz, their_hz) = if a.caller {
        ("caller", TEST_KEY_CALLER_TO_CALLEE, TEST_KEY_CALLEE_TO_CALLER, 440.0, 660.0)
    } else {
        ("callee", TEST_KEY_CALLEE_TO_CALLER, TEST_KEY_CALLER_TO_CALLEE, 660.0, 440.0)
    };

    let factory = PeerConnectionFactory::default();
    let mut rtc = RtcConfiguration::default();
    rtc.ice_servers = vec![]; // host candidates only: no server of any kind
    let pc = factory.create_peer_connection(rtc).unwrap();

    // §10.10's table, every option set explicitly (keySize and the discard
    // flag through the spike's binding patch).
    let kp = KeyProvider::new(KeyProviderOptions {
        shared_key: false,
        ratchet_window_size: 0,
        ratchet_salt: RATCHET_SALT.to_vec(),
        failure_tolerance: 10,
        key_ring_size: 1,
        key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
        discard_frame_when_cryptor_not_ready: a.discard,
        key_size: 128,
    });
    let set_key = |kp: &KeyProvider, who: &str, k: Key, right: [u8; 32]| match k {
        Key::Right => Some(kp.set_key(who.into(), 0, right.to_vec())),
        Key::Wrong => Some(kp.set_key(who.into(), 0, TEST_KEY_WRONG.to_vec())),
        _ => None,
    };
    set_key(&kp, "send", a.tx_key, mine);
    set_key(&kp, "receive", a.rx_key, theirs);
    for (who, k, key) in [("send", a.tx_key, mine), ("receive", a.rx_key, theirs)] {
        if let Key::Late(n) = k {
            let (kp, ev) = (kp.clone(), events.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(n)).await;
                let ok = kp.set_key(who.into(), 0, key.to_vec());
                event(&ev, t0, json!({"ev": "key_set_late", "who": who, "ok": ok}));
            });
        }
    }

    let source = NativeAudioSource::new(AudioSourceOptions::default(), RATE, 1, 100);
    let track = factory.create_audio_track("audio", source.clone());
    let sender = pc.add_track(MediaStreamTrack::Audio(track), &["s"]).unwrap();

    let mut cryptors: Vec<FrameCryptor> = vec![];
    let on_state = |events: Events| -> Box<dyn FnMut(String, EncryptionState) + Send + Sync> {
        Box::new(move |who, st| event(&events, t0, json!({"ev": "cryptor", "who": who, "state": format!("{st:?}")})))
    };
    if a.tx_cryptor {
        let fc = FrameCryptor::new_for_rtp_sender(&factory, "send".into(), EncryptionAlgorithm::AesGcm, kp.clone(), sender.clone());
        fc.on_state_change(Some(on_state(events.clone())));
        fc.set_key_index(0);
        fc.set_enabled(true);
        cryptors.push(fc);
    }

    let (track_tx, mut track_rx) = tokio::sync::mpsc::unbounded_channel::<TrackEvent>();
    pc.on_track(Some(Box::new(move |t| {
        let _ = track_tx.send(t);
    })));
    let cands: Arc<Mutex<Vec<Value>>> = Arc::default();
    {
        let cands = cands.clone();
        pc.on_ice_candidate(Some(Box::new(move |c| {
            cands.lock().unwrap().push(json!({"mid": c.sdp_mid(), "idx": c.sdp_mline_index(), "c": c.candidate()}));
        })));
    }
    let (gather_tx, mut gather_rx) = tokio::sync::watch::channel(false);
    pc.on_ice_gathering_state_change(Some(Box::new(move |s| {
        if s == IceGatheringState::Complete {
            let _ = gather_tx.send(true);
        }
    })));
    {
        let ev = events.clone();
        pc.on_connection_state_change(Some(Box::new(move |s| event(&ev, t0, json!({"ev": "pc", "state": format!("{s:?}")})))));
    }

    // The tone, 10 ms at a time.
    {
        let source = source.clone();
        tokio::spawn(async move {
            let mut n: u64 = 0;
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            loop {
                tick.tick().await;
                let data: Vec<i16> = (0..FRAME)
                    .map(|i| {
                        let t = (n + i as u64) as f64 / RATE as f64;
                        (8000.0 * (2.0 * std::f64::consts::PI * my_hz * t).sin()) as i16
                    })
                    .collect();
                n += FRAME as u64;
                let f = AudioFrame { data: Cow::Owned(data), sample_rate: RATE, num_channels: 1, samples_per_channel: FRAME };
                if source.capture_frame(&f).await.is_err() {
                    break;
                }
            }
        });
    }

    let wait_gather = |rx: &mut tokio::sync::watch::Receiver<bool>| {
        let mut rx = rx.clone();
        async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|v| *v)).await;
        }
    };
    let add_cands = |pc: PeerConnection, v: Value| async move {
        for c in v["cands"].as_array().unwrap() {
            let ic = IceCandidate::parse(c["mid"].as_str().unwrap(), c["idx"].as_i64().unwrap() as i32, c["c"].as_str().unwrap()).unwrap();
            pc.add_ice_candidate(ic).await.unwrap();
        }
    };
    let opts = OfferOptions { ice_restart: false, offer_to_receive_audio: None, offer_to_receive_video: None };
    if a.caller {
        let offer = pc.create_offer(opts).await.unwrap();
        let sdp = offer.to_string();
        pc.set_local_description(offer).await.unwrap();
        wait_gather(&mut gather_rx).await;
        write_file(&a.dir.join("offer.json"), &json!({"sdp": sdp, "cands": *cands.lock().unwrap()}));
        let ans = wait_file(&a.dir.join("answer.json")).await;
        pc.set_remote_description(SessionDescription::parse(ans["sdp"].as_str().unwrap(), SdpType::Answer).unwrap()).await.unwrap();
        add_cands(pc.clone(), ans).await;
    } else {
        let off = wait_file(&a.dir.join("offer.json")).await;
        pc.set_remote_description(SessionDescription::parse(off["sdp"].as_str().unwrap(), SdpType::Offer).unwrap()).await.unwrap();
        add_cands(pc.clone(), off).await;
        let ans = pc.create_answer(AnswerOptions::default()).await.unwrap();
        let sdp = ans.to_string();
        pc.set_local_description(ans).await.unwrap();
        wait_gather(&mut gather_rx).await;
        write_file(&a.dir.join("answer.json"), &json!({"sdp": sdp, "cands": *cands.lock().unwrap()}));
    }
    event(&events, t0, json!({"ev": "signalled", "role": role}));

    // The received track: its cryptor, then what is played.
    let heard: Arc<Mutex<BTreeMap<&'static str, f64>>> = Arc::default();
    let t = tokio::time::timeout(Duration::from_secs(10), track_rx.recv()).await.ok().flatten().expect("no remote track");
    if a.rx_cryptor {
        let fc = FrameCryptor::new_for_rtp_receiver(&factory, "receive".into(), EncryptionAlgorithm::AesGcm, kp.clone(), t.receiver.clone());
        fc.on_state_change(Some(on_state(events.clone())));
        fc.set_key_index(0);
        fc.set_enabled(true);
        cryptors.push(fc);
    }
    if let MediaStreamTrack::Audio(at) = t.track.clone() {
        let heard = heard.clone();
        let ev = events.clone();
        tokio::spawn(async move {
            let mut s = NativeAudioStream::new(at, RATE as i32, 1);
            while let Some(f) = s.next().await {
                let (rms, share) = tone_share(&f.data, their_hz);
                let mut h = heard.lock().unwrap();
                *h.entry("frames").or_default() += 1.0;
                if rms > 300.0 {
                    *h.entry("loud").or_default() += 1.0;
                }
                if rms > 300.0 && share > 0.5 {
                    if !h.contains_key("first_tone_s") {
                        h.insert("first_tone_s", t0.elapsed().as_secs_f64());
                        event(&ev, t0, json!({"ev": "tone_first"}));
                    }
                    *h.entry("tone").or_default() += 1.0;
                }
            }
        });
    }

    tokio::time::sleep(Duration::from_secs(a.secs)).await;

    let mut stats = vec![];
    for s in pc.get_stats().await.unwrap_or_default() {
        match s {
            RtcStats::InboundRtp(s) => stats.push(json!({"in": s.stream.kind, "mid": s.inbound.mid, "ssrc": s.stream.ssrc,
                "packets": s.received.packets_received, "bytes": s.inbound.bytes_received,
                "samples": s.inbound.total_samples_received, "concealed": s.inbound.concealed_samples})),
            RtcStats::OutboundRtp(s) => stats.push(json!({"out": s.stream.kind, "ssrc": s.stream.ssrc,
                "packets": s.sent.packets_sent, "bytes": s.sent.bytes_sent})),
            _ => {}
        }
    }
    let summary = json!({
        "role": role, "tx_key": format!("{:?}", a.tx_key), "rx_key": format!("{:?}", a.rx_key),
        "tx_cryptor": a.tx_cryptor, "rx_cryptor": a.rx_cryptor, "discard": a.discard,
        "heard": *heard.lock().unwrap(), "stats": stats,
        "states": events.lock().unwrap().iter().filter(|e| e["ev"] == "cryptor").map(|e| format!("{}:{}", e["who"].as_str().unwrap(), e["state"].as_str().unwrap())).collect::<Vec<_>>(),
    });
    println!("SUMMARY {summary}");
    write_file(&a.dir.join(format!("{role}-summary.json")), &summary);
    drop(cryptors);
    pc.close();
}
