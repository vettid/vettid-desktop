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

mod vettid;

/// Made-up test key: the caller's sending direction.
const TEST_KEY_CALLER_TO_CALLEE: [u8; 32] = [0x11; 32];
/// Made-up test key: the callee's sending direction.
const TEST_KEY_CALLEE_TO_CALLER: [u8; 32] = [0x22; 32];
/// Made-up test key that matches neither direction.
const TEST_KEY_WRONG: [u8; 32] = [0x33; 32];
/// Made-up test keys a key change during the call moves to.
const TEST_KEY_CALLER_TO_CALLEE_2: [u8; 32] = [0x44; 32];
const TEST_KEY_CALLEE_TO_CALLER_2: [u8; 32] = [0x55; 32];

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
    /// The send key moves to the second test key at this second.
    rekey_tx_at: Option<u64>,
    /// The receive key moves to the peer's second test key at this second.
    rekey_rx_at: Option<u64>,
    /// Edit the remote SDP before applying it: Opus maxaveragebitrate.
    opus_max: Option<u32>,
    /// Audio sections sent (1 or 2).
    tracks: u32,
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
        rekey_tx_at: None,
        rekey_rx_at: None,
        opus_max: None,
        tracks: 1,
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
            "--rekey-tx-at" => a.rekey_tx_at = Some(val().parse().unwrap()),
            "--rekey-rx-at" => a.rekey_rx_at = Some(val().parse().unwrap()),
            "--opus-max" => a.opus_max = Some(val().parse().unwrap()),
            "--tracks" => a.tracks = val().parse().unwrap(),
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

/// Item 4: the remote SDP edited before it is applied. Opus's fmtp gets a
/// maxaveragebitrate, which caps what this side sends.
fn edit_remote(sdp: &str, opus_max: Option<u32>) -> (String, Vec<String>) {
    let Some(max) = opus_max else { return (sdp.to_string(), vec![]) };
    let pts: Vec<String> = sdp
        .lines()
        .filter_map(|l| l.strip_prefix("a=rtpmap:"))
        .filter(|l| l.to_ascii_lowercase().contains(" opus/48000"))
        .filter_map(|l| l.split(' ').next().map(str::to_string))
        .collect();
    let mut edited = vec![];
    let out: Vec<String> = sdp
        .split("\r\n")
        .map(|l| match l.strip_prefix("a=fmtp:").and_then(|r| r.split_once(' ')) {
            Some((pt, params)) if pts.iter().any(|p| p == pt) => {
                let n = format!("a=fmtp:{pt} {params};maxaveragebitrate={max}");
                edited.push(n.clone());
                n
            }
            _ => l.to_string(),
        })
        .collect();
    (out.join("\r\n"), edited)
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
    if std::env::args().any(|a| a == "--vectors") {
        return vettid::vectors();
    }
    if std::env::args().any(|a| a == "--vettid") {
        return vettid::run().await;
    }
    let a = args();
    let t0 = Instant::now();
    let events: Events = Arc::default();
    if let Some(p) = &a.log_webrtc {
        let f = fs::File::create(p).unwrap();
        log::set_logger(Box::leak(Box::new(FileLog(Mutex::new(f))))).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
        // Patch 0002: without this, no sink is installed and libwebrtc logs nothing.
        // DC0_NO_SINK=1 keeps the logger but doesn't ask for the sink (item 5, "off").
        if std::env::var("DC0_NO_SINK").as_deref() != Ok("1") {
            libwebrtc::peer_connection_factory::native::enable_log_sink();
        }
    }
    fs::create_dir_all(&a.dir).unwrap();
    let (role, mine, theirs, mine2, theirs2, my_hz, their_hz) = if a.caller {
        ("caller", TEST_KEY_CALLER_TO_CALLEE, TEST_KEY_CALLEE_TO_CALLER, TEST_KEY_CALLER_TO_CALLEE_2, TEST_KEY_CALLEE_TO_CALLER_2, 440.0, 660.0)
    } else {
        ("callee", TEST_KEY_CALLEE_TO_CALLER, TEST_KEY_CALLER_TO_CALLEE, TEST_KEY_CALLEE_TO_CALLER_2, TEST_KEY_CALLER_TO_CALLEE_2, 660.0, 440.0)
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

    // keyRingSize 1: key index 0 only, so a key change replaces index 0.
    let index1 = kp.set_key("probe".into(), 1, TEST_KEY_WRONG.to_vec());
    event(&events, t0, json!({"ev": "set_key_index_1", "ok": index1}));
    for (who, at, key) in [("send", a.rekey_tx_at, mine2), ("receive", a.rekey_rx_at, theirs2)] {
        if let Some(n) = at {
            let (kp, ev) = (kp.clone(), events.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(n)).await;
                let ok = kp.set_key(who.into(), 0, key.to_vec());
                event(&ev, t0, json!({"ev": "rekey", "who": who, "ok": ok}));
            });
        }
    }

    let mut senders = vec![];
    let mut sources = vec![];
    for n in 0..a.tracks {
        let source = NativeAudioSource::new(AudioSourceOptions::default(), RATE, 1, 100);
        let track = factory.create_audio_track(&format!("audio{n}"), source.clone());
        senders.push(pc.add_track(MediaStreamTrack::Audio(track), &["s"]).unwrap());
        sources.push((source, my_hz * (n + 1) as f64));
    }

    let mut cryptors: Vec<FrameCryptor> = vec![];
    let on_state = move |events: Events| -> Box<dyn FnMut(String, EncryptionState) + Send + Sync> {
        Box::new(move |who, st| event(&events, t0, json!({"ev": "cryptor", "who": who, "state": format!("{st:?}")})))
    };
    for sender in senders.iter().filter(|_| a.tx_cryptor) {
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

    // The tones, 10 ms at a time: the second section's an octave up.
    for (source, my_hz) in sources {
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
        let (sdp, edited) = edit_remote(ans["sdp"].as_str().unwrap(), a.opus_max);
        if !edited.is_empty() {
            event(&events, t0, json!({"ev": "remote_sdp_edited", "lines": edited}));
        }
        pc.set_remote_description(SessionDescription::parse(&sdp, SdpType::Answer).unwrap()).await.unwrap();
        add_cands(pc.clone(), ans).await;
    } else {
        let off = wait_file(&a.dir.join("offer.json")).await;
        let (sdp, edited) = edit_remote(off["sdp"].as_str().unwrap(), a.opus_max);
        if !edited.is_empty() {
            event(&events, t0, json!({"ev": "remote_sdp_edited", "lines": edited}));
        }
        pc.set_remote_description(SessionDescription::parse(&sdp, SdpType::Offer).unwrap()).await.unwrap();
        add_cands(pc.clone(), off).await;
        let ans = pc.create_answer(AnswerOptions::default()).await.unwrap();
        let sdp = ans.to_string();
        pc.set_local_description(ans).await.unwrap();
        wait_gather(&mut gather_rx).await;
        write_file(&a.dir.join("answer.json"), &json!({"sdp": sdp, "cands": *cands.lock().unwrap()}));
    }
    event(&events, t0, json!({"ev": "signalled", "role": role}));

    // Each received track: its cryptor, then what is played, per second.
    // Section n carries the peer's tone times n + 1.
    let heard: Arc<Mutex<BTreeMap<String, Value>>> = Arc::default();
    let cryptors = Arc::new(Mutex::new(cryptors));
    {
        let (factory, kp, ev, heard, cryptors, rx_cryptor) = (factory.clone(), kp.clone(), events.clone(), heard.clone(), cryptors.clone(), a.rx_cryptor);
        tokio::spawn(async move {
            while let Some(t) = track_rx.recv().await {
                let mid = t.transceiver.mid().unwrap_or_default();
                if rx_cryptor {
                    let fc = FrameCryptor::new_for_rtp_receiver(&factory, "receive".into(), EncryptionAlgorithm::AesGcm, kp.clone(), t.receiver.clone());
                    fc.on_state_change(Some(on_state(ev.clone())));
                    fc.set_key_index(0);
                    fc.set_enabled(true);
                    cryptors.lock().unwrap().push(fc);
                }
                let MediaStreamTrack::Audio(at) = t.track.clone() else { continue };
                let hz = their_hz * (mid.parse::<u32>().unwrap_or(0) + 1) as f64;
                let (heard, ev) = (heard.clone(), ev.clone());
                tokio::spawn(async move {
                    let mut s = NativeAudioStream::new(at, RATE as i32, 1);
                    let (mut frames, mut loud, mut tone, mut first) = (0u64, 0u64, 0u64, None::<f64>);
                    let mut by_s: Vec<u64> = vec![];
                    while let Some(f) = s.next().await {
                        let (rms, share) = tone_share(&f.data, hz);
                        frames += 1;
                        loud += (rms > 300.0) as u64;
                        if rms > 300.0 && share > 0.5 {
                            tone += 1;
                            let sec = t0.elapsed().as_secs() as usize;
                            if by_s.len() <= sec {
                                by_s.resize(sec + 1, 0);
                            }
                            by_s[sec] += 1;
                            if first.is_none() {
                                first = Some(t0.elapsed().as_secs_f64());
                                event(&ev, t0, json!({"ev": "tone_first", "mid": mid}));
                            }
                        }
                        heard.lock().unwrap().insert(mid.clone(), json!({"frames": frames, "loud": loud, "tone": tone,
                            "first_tone_s": first, "tone_per_s": by_s, "hz": hz}));
                    }
                });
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
        "heard": heard.lock().unwrap().get("0").cloned().unwrap_or(json!({})),
        "heard_by_mid": *heard.lock().unwrap(), "stats": stats,
        "states": events.lock().unwrap().iter().filter(|e| e["ev"] == "cryptor").map(|e| format!("{}:{}", e["who"].as_str().unwrap(), e["state"].as_str().unwrap())).collect::<Vec<_>>(),
    });
    println!("SUMMARY {summary}");
    write_file(&a.dir.join(format!("{role}-summary.json")), &summary);
    drop(cryptors);
    pc.close();
}
