//! `--vettid`: the call as a VettID device makes it (docs/calls/CALL-MEDIA.md
//! §2–§5 in vettid-android; VAULT-MESSAGING §10.10), against a phone or a
//! second rig. Signalling is JSON lines over one TCP connection (INTERFACE.md).
//!
//! TEST KEYS ONLY: every `k_call` here is made up and named as such.

use std::{
    borrow::Cow,
    collections::BTreeMap,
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
    peer_connection_factory::{native::PeerConnectionFactoryExt, IceServer, IceTransportsType},
    prelude::*,
    stats::RtcStats,
    MediaType,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_stream::StreamExt;

use crate::{event, tone_share, Events, FRAME, RATCHET_SALT, RATE};

/// Made-up test `k_call` of the call.
pub const TEST_K_CALL: [u8; 32] = [0x71; 32];
/// Made-up test `k_call` a key change moves to.
pub const TEST_K_CALL_2: [u8; 32] = [0x72; 32];
/// Made-up test `k_call` for a wrong key: matches neither.
pub const TEST_K_CALL_WRONG: [u8; 32] = [0x73; 32];
/// Made-up test call id.
pub const TEST_CALL_ID: &str = "dc0-test-call-0001";

/// Suite 1's media label: the direction keys' HKDF salt (CALL-MEDIA §2, §3).
const MEDIA_LABEL: &[u8] = b"vettid/vms/2/call-media";
const ATTR_OFFERED: &str = "vettid-media-suites";
const ATTR_CHOSEN: &str = "vettid-media-suite";
const SUITE: u32 = 1;

/// The caller's tone and the callee's, Hz; amplitude 8000 of 32767 (-12.3 dBFS).
pub const CALLER_HZ: f64 = 440.0;
pub const CALLEE_HZ: f64 = 660.0;
const AMPLITUDE: f64 = 8000.0;

struct Len(usize);
impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt).extract(ikm);
    let info = [info];
    let okm = prk.expand(&info, Len(len)).expect("hkdf length");
    let mut out = vec![0u8; len];
    okm.fill(&mut out).expect("hkdf fill");
    out
}

/// CALL-MEDIA §3: `HKDF-SHA-256(ikm = k_call, salt = media label, info =
/// chosen ‖ 0x00 ‖ offered ‖ 0x00 ‖ direction ‖ 0x00 ‖ call_id, L = 32)`.
pub fn direction_key(k_call: &[u8], chosen: u32, offered: &[u32], direction: &str, call_id: &str) -> Vec<u8> {
    let offered = offered.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
    let info = format!("{chosen}\0{offered}\0{direction}\0{call_id}");
    hkdf(k_call, MEDIA_LABEL, info.as_bytes(), 32)
}

/// CALL-MEDIA §4, what the stack derives from a direction key: the frame key,
/// `HKDF-SHA-256(ikm = direction key, salt = "vettid/vms/2/call-frame", info =
/// 128 zero bytes)`, its first 16 bytes for suite 1. Only for the vectors.
pub fn frame_key(direction_key: &[u8], len: usize) -> Vec<u8> {
    hkdf(direction_key, RATCHET_SALT, &[0u8; 128], len)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `--vectors`: the specification's values first (vettid-android
/// CallForm2VectorsTest, §16), then this rig's test values. Exits non-zero on a mismatch.
pub fn vectors() {
    let k2 = unhex("fc69525bf7681cf0aa0bf2109578a36ba249fef9ea06a7f10bf6f44668d5612e");
    let id = "01JB2Z6V9K3M4N5P6Q7R8S9T50";
    let checks = [
        ("spec k_dir caller 1/1", hex(&direction_key(&k2, 1, &[1], "caller", id)), "f50365693517abe27d0128be02100c7fa28d4ef8b849a49a760edb0f9bf4c51f"),
        ("spec k_dir callee 1/1", hex(&direction_key(&k2, 1, &[1], "callee", id)), "91912e5c6fbdda2784745c28b07102a55c58cddc50cd2aef7d3a211568ced27e"),
        ("spec k_dir caller 1/2 1", hex(&direction_key(&k2, 1, &[2, 1], "caller", id)), "157c0c53b1c46a9f90b8497b119546119000c34847440c537ae28cc556d46659"),
        ("spec frame key caller 1/1", hex(&frame_key(&direction_key(&k2, 1, &[1], "caller", id), 16)), "83366919df86b7fc3a43c5c92f8367bd"),
        ("spec frame key callee 1/1", hex(&frame_key(&direction_key(&k2, 1, &[1], "callee", id), 16)), "f48a7399a6eebe7f53324dc50de746f7"),
        ("spec k_dir caller 2/2 1", hex(&direction_key(&k2, 2, &[2, 1], "caller", id)), "4ac64a47eeb6199469d98039e28131e86927ae28adf6c5a302cffc295d27b542"),
        ("spec frame key caller 2/2 1", hex(&frame_key(&direction_key(&k2, 2, &[2, 1], "caller", id), 32)), "576b179f1a55bbb44af932f3b613a258229eee91098b046dc35f8ea8fa6d9447"),
    ];
    let mut ok = true;
    for (name, got, want) in checks {
        let m = got == want;
        ok &= m;
        println!("{} {name}: {got}", if m { "ok  " } else { "FAIL" });
    }
    for (name, k) in [("TEST_K_CALL", TEST_K_CALL), ("TEST_K_CALL_2", TEST_K_CALL_2), ("TEST_K_CALL_WRONG", TEST_K_CALL_WRONG)] {
        for dir in ["caller", "callee"] {
            let d = direction_key(&k, SUITE, &[SUITE], dir, TEST_CALL_ID);
            println!("test {name} {dir}: direction key {} frame key {}", hex(&d), hex(&frame_key(&d, 16)));
        }
    }
    if !ok {
        std::process::exit(1);
    }
}

/// The SDP a VettID device sends: the suite attribute added at session level,
/// before the first `m=` line (CALL-MEDIA §2.1).
fn with_attribute(sdp: &str, attr: &str, value: &str) -> String {
    let eol = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = vec![];
    let mut added = false;
    for l in sdp.split(eol) {
        if !added && l.starts_with("m=") {
            out.push(format!("a={attr}:{value}"));
            added = true;
        }
        out.push(l.to_string());
    }
    out.join(eol)
}

/// What is done to the other side's SDP before the stack sees it: the suite
/// checked, then the VettID attributes and every `a=ssrc`/`a=ssrc-group` line
/// removed (CALL-MEDIA §2.1, and `CallMedia.sdpWithoutSsrc`); exactly one
/// audio section of Opus alone, or the SDP is refused.
fn take_remote(sdp: &str, is_offer: bool) -> Result<String, String> {
    let eol = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = sdp.split(eol).collect();
    let attr = if is_offer { ATTR_OFFERED } else { ATTR_CHOSEN };
    let first_m = lines.iter().position(|l| l.starts_with("m=")).ok_or("no media section")?;
    let vals: Vec<&str> = lines.iter().filter_map(|l| l.strip_prefix(&format!("a={attr}:"))).collect();
    if vals.len() != 1 || !lines[..first_m].iter().any(|l| l.starts_with(&format!("a={attr}:"))) {
        return Err(format!("{attr}: missing, repeated or not at session level"));
    }
    let nums: Vec<u32> = vals[0].split(' ').map(|n| n.parse().map_err(|_| format!("{attr}: malformed"))).collect::<Result<_, _>>()?;
    if is_offer && !nums.contains(&SUITE) || !is_offer && nums != [SUITE] {
        return Err(format!("{attr}: {:?}, not suite {SUITE}", nums));
    }
    let media: Vec<&&str> = lines.iter().filter(|l| l.starts_with("m=")).collect();
    if media.len() != 1 || !media[0].starts_with("m=audio ") {
        return Err(format!("{} media sections, or not audio", media.len()));
    }
    let pts: Vec<&str> = media[0].split(' ').skip(3).collect();
    for pt in &pts {
        let opus = lines.iter().any(|l| l.strip_prefix(&format!("a=rtpmap:{pt} ")).is_some_and(|c| c.to_ascii_lowercase().starts_with("opus/")));
        if !opus {
            return Err(format!("payload type {pt} is not Opus"));
        }
    }
    let kept: Vec<&str> = lines
        .into_iter()
        .filter(|l| !l.starts_with(&format!("a={ATTR_OFFERED}:")) && !l.starts_with(&format!("a={ATTR_CHOSEN}:")))
        .filter(|l| !l.starts_with("a=ssrc:") && !l.starts_with("a=ssrc-group:"))
        .collect();
    Ok(kept.join(eol))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum K {
    Right,
    Wrong,
    None,
    Late(u64),
}

fn parse_k(s: &str) -> K {
    match s {
        "right" => K::Right,
        "wrong" => K::Wrong,
        "none" => K::None,
        _ => K::Late(s.strip_prefix("late:").and_then(|n| n.parse().ok()).expect("key: right|wrong|none|late:N")),
    }
}

struct Args {
    caller: bool,
    listen: Option<String>,
    connect: Option<String>,
    secs: u64,
    case: String,
    tx: K,
    rx: K,
    rekey_at: Option<u64>,
    rekey_late: u64,
    bye_at: Option<u64>,
    turn: Option<IceServer>,
    relay_only: bool,
    /// Take the role and the case from the leader's hello, as the phone does.
    follow: bool,
    peer_tx: String,
    peer_rx: String,
    peer_bye_at: Option<u64>,
    peer_rekey_late: u64,
    /// The TURN URL the follower is given, when it differs from this side's (the phone reaches it through adb).
    peer_turn: Option<String>,
    /// The key provider's `keySize` (item 6): 128 (suite 1) or 256 (suite 2's frame key). Not taken from a hello.
    key_bits: i32,
}

fn k_str(k: K) -> String {
    match k {
        K::Right => "right".into(),
        K::Wrong => "wrong".into(),
        K::None => "none".into(),
        K::Late(n) => format!("late:{n}"),
    }
}

fn args() -> Args {
    let mut a = Args {
        caller: true,
        listen: None,
        connect: None,
        secs: 20,
        case: "normal".into(),
        tx: K::Right,
        rx: K::Right,
        rekey_at: None,
        rekey_late: 0,
        bye_at: None,
        turn: None,
        relay_only: false,
        follow: false,
        peer_tx: "right".into(),
        peer_rx: "right".into(),
        peer_bye_at: None,
        peer_rekey_late: 0,
        peer_turn: None,
        key_bits: 128,
    };
    let v: Vec<String> = std::env::args().skip(1).filter(|s| s != "--vettid").collect();
    let (mut turn_url, mut turn_user, mut turn_pass) = (None, String::new(), String::new());
    let mut i = 0;
    while i < v.len() {
        let val = || v.get(i + 1).cloned().expect("missing value");
        match v[i].as_str() {
            "--role" => a.caller = val() == "caller",
            "--listen" => a.listen = Some(val()),
            "--connect" => a.connect = Some(val()),
            "--secs" => a.secs = val().parse().unwrap(),
            "--case" => a.case = val(),
            "--tx-key" => a.tx = parse_k(&val()),
            "--rx-key" => a.rx = parse_k(&val()),
            "--rekey-at" => a.rekey_at = Some(val().parse().unwrap()),
            "--rekey-late" => a.rekey_late = val().parse().unwrap(),
            "--bye-at" => a.bye_at = Some(val().parse().unwrap()),
            "--turn" => turn_url = Some(val()),
            "--turn-user" => turn_user = val(),
            "--turn-pass" => turn_pass = val(),
            "--relay-only" => {
                a.relay_only = true;
                i -= 1
            }
            "--follow" => {
                a.follow = true;
                i -= 1
            }
            "--peer-tx-key" => a.peer_tx = k_str(parse_k(&val())),
            "--peer-rx-key" => a.peer_rx = k_str(parse_k(&val())),
            "--peer-bye-at" => a.peer_bye_at = Some(val().parse().unwrap()),
            "--peer-rekey-late" => a.peer_rekey_late = val().parse().unwrap(),
            "--peer-turn" => a.peer_turn = Some(val()),
            "--key-bits" => a.key_bits = val().parse().unwrap(),
            o => panic!("unknown argument {o}"),
        }
        i += 2;
    }
    a.turn = turn_url.map(|u| IceServer { urls: vec![u], username: turn_user, password: turn_pass });
    a
}

/// Sets this side's two keys for generation `gen` (1 or 2), as the case asks.
fn set_keys(kp: &KeyProvider, caller: bool, gen: u8, tx: K, rx: K) -> (bool, bool) {
    let k = if gen == 1 { TEST_K_CALL } else { TEST_K_CALL_2 };
    let (mine, theirs) = if caller { ("caller", "callee") } else { ("callee", "caller") };
    let send = direction_key(&k, SUITE, &[SUITE], mine, TEST_CALL_ID);
    let recv_from = |kc: &[u8]| direction_key(kc, SUITE, &[SUITE], theirs, TEST_CALL_ID);
    let s = match tx {
        K::Right => kp.set_key("send".into(), 0, send),
        K::Wrong => kp.set_key("send".into(), 0, direction_key(&TEST_K_CALL_WRONG, SUITE, &[SUITE], mine, TEST_CALL_ID)),
        _ => false,
    };
    let r = match rx {
        K::Right => kp.set_key("receive".into(), 0, recv_from(&k)),
        K::Wrong => kp.set_key("receive".into(), 0, recv_from(&TEST_K_CALL_WRONG)),
        _ => false,
    };
    (s, r)
}

pub async fn run() {
    let mut a = args();
    let t0 = Instant::now();
    let events: Events = Arc::default();

    // The connection: this side listens (for a phone, through `adb reverse`) or connects.
    let stream = if let Some(addr) = &a.listen {
        let l = TcpListener::bind(addr).await.expect("listen");
        event(&events, t0, json!({"ev": "listening", "addr": addr}));
        l.accept().await.expect("accept").0
    } else {
        TcpStream::connect(a.connect.as_deref().expect("--listen or --connect")).await.expect("connect")
    };
    stream.set_nodelay(true).ok();
    let (rd, mut wr) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if wr.write_all(format!("{m}\n").as_bytes()).await.is_err() {
                break;
            }
        }
    });
    let mut lines = BufReader::new(rd).lines();
    let send = |m: Value| {
        let _ = out_tx.send(m);
    };
    // The hellos (INTERFACE.md §1): the listening side leads, and its hello sets the follower's part of the case.
    let leader = a.listen.is_some();
    let ice_json = |t: &Option<IceServer>| -> Value {
        json!(t.iter().map(|s| json!({"urls": s.urls, "username": s.username, "credential": s.password})).collect::<Vec<_>>())
    };
    let peer_hello: Value = if leader {
        send(json!({"t": "hello", "v": 1, "role": if a.caller { "caller" } else { "callee" }, "case": a.case,
            "secs": a.secs, "ice": ice_json(&a.turn.clone().map(|mut t| { if let Some(u) = &a.peer_turn { t.urls = vec![u.clone()]; } t })), "relay_only": a.relay_only, "call_id": TEST_CALL_ID,
            "you": {"role": if a.caller { "callee" } else { "caller" }, "tx_key": a.peer_tx, "rx_key": a.peer_rx,
                    "bye_at": a.peer_bye_at, "rekey_late": a.peer_rekey_late}}));
        read_hello(&mut lines).await
    } else {
        let h = read_hello(&mut lines).await;
        if a.follow {
            let you = &h["you"];
            a.caller = you["role"] == "caller";
            a.case = h["case"].as_str().unwrap_or("").into();
            a.secs = h["secs"].as_u64().unwrap_or(a.secs);
            a.tx = parse_k(you["tx_key"].as_str().unwrap_or("right"));
            a.rx = parse_k(you["rx_key"].as_str().unwrap_or("right"));
            a.bye_at = you["bye_at"].as_u64();
            a.rekey_late = you["rekey_late"].as_u64().unwrap_or(0);
            a.relay_only = h["relay_only"].as_bool().unwrap_or(false);
            a.turn = h["ice"].as_array().and_then(|l| l.first()).map(|s| IceServer {
                urls: s["urls"].as_array().map(|u| u.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
                username: s["username"].as_str().unwrap_or("").into(),
                password: s["credential"].as_str().unwrap_or("").into(),
            });
        }
        send(json!({"t": "hello", "v": 1, "role": if a.caller { "caller" } else { "callee" }, "engine": "dc0-rig"}));
        h
    };
    let role = if a.caller { "caller" } else { "callee" };
    let (my_hz, their_hz) = if a.caller { (CALLER_HZ, CALLEE_HZ) } else { (CALLEE_HZ, CALLER_HZ) };
    event(&events, t0, json!({"ev": "peer_hello", "role": peer_hello["role"], "case": a.case}));
    if peer_hello["role"].as_str() == Some(role) || peer_hello["v"] != 1 {
        event(&events, t0, json!({"ev": "end", "by": "hello: same role or another version"}));
        return;
    }

    let factory = PeerConnectionFactory::default();
    let mut rtc = RtcConfiguration::default();
    rtc.ice_servers = a.turn.clone().into_iter().collect();
    if a.relay_only {
        rtc.ice_transport_type = IceTransportsType::Relay;
    }
    let pc = factory.create_peer_connection(rtc).unwrap();

    // §10.10's table, as vettid-android's WebRtcMediaEngine.keyProvider sets it.
    let kp = KeyProvider::new(KeyProviderOptions {
        shared_key: false,
        ratchet_window_size: 0,
        ratchet_salt: RATCHET_SALT.to_vec(),
        failure_tolerance: 10,
        key_ring_size: 1,
        key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
        discard_frame_when_cryptor_not_ready: true,
        key_size: a.key_bits,
    });
    event(&events, t0, json!({"ev": "key_size", "bits": a.key_bits}));
    let (s, r) = set_keys(&kp, a.caller, 1, a.tx, a.rx);
    event(&events, t0, json!({"ev": "keys", "gen": 1, "send": s, "receive": r}));
    for (k, which) in [(a.tx, "send"), (a.rx, "receive")] {
        if let K::Late(n) = k {
            let (kp, ev, caller) = (kp.clone(), events.clone(), a.caller);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(n)).await;
                let (tx, rx) = if which == "send" { (K::Right, K::None) } else { (K::None, K::Right) };
                let got = set_keys(&kp, caller, 1, tx, rx);
                event(&ev, t0, json!({"ev": "key_set_late", "who": which, "ok": got}));
            });
        }
    }

    let source = NativeAudioSource::new(AudioSourceOptions::default(), RATE, 1, 100);
    let track = factory.create_audio_track("audio0", source.clone());
    let sender = pc.add_track(MediaStreamTrack::Audio(track), &["vettid"]).unwrap();
    // Opus alone, as WebRtcMediaEngine.opusOnly does.
    let opus: Vec<_> = factory
        .get_rtp_sender_capabilities(MediaType::Audio)
        .codecs
        .into_iter()
        .filter(|c| c.mime_type.eq_ignore_ascii_case("audio/opus"))
        .collect();
    let tr = pc.transceivers().into_iter().next().expect("transceiver");
    tr.set_codec_preferences(opus).expect("Opus preference");

    let cryptors: Arc<Mutex<Vec<FrameCryptor>>> = Arc::default();
    let on_state = move |events: Events| -> Box<dyn FnMut(String, EncryptionState) + Send + Sync> {
        Box::new(move |who, st| event(&events, t0, json!({"ev": "cryptor", "who": who, "state": format!("{st:?}")})))
    };
    {
        let fc = FrameCryptor::new_for_rtp_sender(&factory, "send".into(), EncryptionAlgorithm::AesGcm, kp.clone(), sender.clone());
        fc.on_state_change(Some(on_state(events.clone())));
        fc.set_key_index(0);
        fc.set_enabled(true);
        cryptors.lock().unwrap().push(fc);
    }
    // The receiver's cryptor, before any SDP is applied, so no frame is ever played undecrypted.
    let receiver_tr = pc.transceivers().into_iter().next().unwrap();
    {
        let fc = FrameCryptor::new_for_rtp_receiver(&factory, "receive".into(), EncryptionAlgorithm::AesGcm, kp.clone(), receiver_tr.receiver());
        fc.on_state_change(Some(on_state(events.clone())));
        fc.set_key_index(0);
        fc.set_enabled(true);
        cryptors.lock().unwrap().push(fc);
    }

    {
        let out = out_tx.clone();
        pc.on_ice_candidate(Some(Box::new(move |c| {
            let _ = out.send(json!({"t": "cand", "candidate": c.candidate(), "sdp_mid": c.sdp_mid(), "sdp_mline_index": c.sdp_mline_index()}));
        })));
        let ev = events.clone();
        pc.on_connection_state_change(Some(Box::new(move |s| event(&ev, t0, json!({"ev": "pc", "state": format!("{s:?}")})))));
    }
    let (track_tx, mut track_rx) = mpsc::unbounded_channel::<TrackEvent>();
    pc.on_track(Some(Box::new(move |t| {
        let _ = track_tx.send(t);
    })));

    // The tone, 10 ms at a time.
    {
        let source = source.clone();
        tokio::spawn(async move {
            let mut n: u64 = 0;
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            loop {
                tick.tick().await;
                let data: Vec<i16> = (0..FRAME)
                    .map(|i| (AMPLITUDE * (2.0 * std::f64::consts::PI * my_hz * ((n + i as u64) as f64 / RATE as f64)).sin()) as i16)
                    .collect();
                n += FRAME as u64;
                let f = AudioFrame { data: Cow::Owned(data), sample_rate: RATE, num_channels: 1, samples_per_channel: FRAME };
                if source.capture_frame(&f).await.is_err() {
                    break;
                }
            }
        });
    }

    // What is played, per second.
    let heard: Arc<Mutex<BTreeMap<String, Value>>> = Arc::default();
    {
        let (heard, ev) = (heard.clone(), events.clone());
        tokio::spawn(async move {
            while let Some(t) = track_rx.recv().await {
                let MediaStreamTrack::Audio(at) = t.track.clone() else { continue };
                let (heard, ev) = (heard.clone(), ev.clone());
                tokio::spawn(async move {
                    let mut s = NativeAudioStream::new(at, RATE as i32, 1);
                    let (mut frames, mut loud, mut tone, mut first) = (0u64, 0u64, 0u64, None::<f64>);
                    let mut by_s: Vec<u64> = vec![];
                    while let Some(f) = s.next().await {
                        let (rms, share) = tone_share(&f.data, their_hz);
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
                                event(&ev, t0, json!({"ev": "tone_first"}));
                            }
                        }
                        let mut h = heard.lock().unwrap();
                        h.insert("frames".into(), json!(frames));
                        h.insert("loud".into(), json!(loud));
                        h.insert("tone".into(), json!(tone));
                        h.insert("first_tone_s".into(), json!(first));
                        h.insert("tone_per_s".into(), json!(by_s));
                        h.insert("hz".into(), json!(their_hz));
                    }
                });
            }
        });
    }

    // Signalling, then the call until its end.
    let opts = OfferOptions { ice_restart: false, offer_to_receive_audio: None, offer_to_receive_video: None };
    if a.caller {
        let offer = pc.create_offer(opts).await.unwrap();
        let wire = with_attribute(&offer.to_string(), ATTR_OFFERED, &SUITE.to_string());
        pc.set_local_description(offer).await.unwrap();
        send(json!({"t": "offer", "sdp": wire}));
    }
    let mut remote_set = false;
    let mut pending: Vec<Value> = vec![];
    let mut peer_result: Option<Value> = None;
    let ended_by: Option<String>;
    let deadline = tokio::time::sleep(Duration::from_secs(a.secs));
    tokio::pin!(deadline);
    let rekey_timer = tokio::time::sleep(Duration::from_secs(a.rekey_at.unwrap_or(u64::MAX / 4)));
    tokio::pin!(rekey_timer);
    let bye_timer = tokio::time::sleep(Duration::from_secs(a.bye_at.unwrap_or(u64::MAX / 4)));
    tokio::pin!(bye_timer);
    let rekey = |kp: KeyProvider, ev: Events, late: u64, caller: bool| {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(late)).await;
            let got = set_keys(&kp, caller, 2, K::Right, K::Right);
            event(&ev, t0, json!({"ev": "keys", "gen": 2, "send": got.0, "receive": got.1}));
        });
    };
    loop {
        tokio::select! {
            _ = &mut deadline => { ended_by = Some("time".into()); break; }
            _ = &mut rekey_timer, if a.rekey_at.is_some() => {
                send(json!({"t": "rekey", "gen": 2}));
                rekey(kp.clone(), events.clone(), a.rekey_late, a.caller);
                rekey_timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(1 << 30));
            }
            _ = &mut bye_timer, if a.bye_at.is_some() => {
                send(json!({"t": "bye"}));
                ended_by = Some("this side's bye".into());
                break;
            }
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { ended_by = Some("connection closed".into()); break; };
                let m: Value = match serde_json::from_str(&line) { Ok(m) => m, Err(e) => { event(&events, t0, json!({"ev": "bad_message", "err": e.to_string()})); continue; } };
                match m["t"].as_str().unwrap_or("") {
                    "offer" if !a.caller => {
                        let sdp = match take_remote(m["sdp"].as_str().unwrap_or(""), true) { Ok(s) => s, Err(e) => { event(&events, t0, json!({"ev": "offer_refused", "why": e})); ended_by = Some("offer refused".into()); break; } };
                        pc.set_remote_description(SessionDescription::parse(&sdp, SdpType::Offer).unwrap()).await.unwrap();
                        remote_set = true;
                        for c in pending.drain(..) { add_cand(&pc, &c).await; }
                        let ans = pc.create_answer(AnswerOptions::default()).await.unwrap();
                        let wire = with_attribute(&ans.to_string(), ATTR_CHOSEN, &SUITE.to_string());
                        pc.set_local_description(ans).await.unwrap();
                        send(json!({"t": "answer", "sdp": wire}));
                    }
                    "answer" if a.caller => {
                        let sdp = match take_remote(m["sdp"].as_str().unwrap_or(""), false) { Ok(s) => s, Err(e) => { event(&events, t0, json!({"ev": "answer_refused", "why": e})); ended_by = Some("answer refused".into()); break; } };
                        pc.set_remote_description(SessionDescription::parse(&sdp, SdpType::Answer).unwrap()).await.unwrap();
                        remote_set = true;
                        for c in pending.drain(..) { add_cand(&pc, &c).await; }
                    }
                    "cand" => if remote_set { add_cand(&pc, &m).await } else { pending.push(m) },
                    "rekey" => rekey(kp.clone(), events.clone(), a.rekey_late, a.caller),
                    "bye" => { ended_by = Some("the peer's bye".into()); break; }
                    "result" => { peer_result = Some(m); }
                    other => event(&events, t0, json!({"ev": "unknown_message", "t": other})),
                }
            }
        }
    }
    event(&events, t0, json!({"ev": "end", "by": ended_by}));

    let mut stats = vec![];
    for s in pc.get_stats().await.unwrap_or_default() {
        match s {
            RtcStats::InboundRtp(s) => stats.push(json!({"in": s.stream.kind, "mid": s.inbound.mid, "ssrc": s.stream.ssrc,
                "packets": s.received.packets_received, "lost": s.received.packets_lost, "jitter": s.received.jitter,
                "bytes": s.inbound.bytes_received, "concealed": s.inbound.concealed_samples})),
            RtcStats::OutboundRtp(s) => stats.push(json!({"out": s.stream.kind, "ssrc": s.stream.ssrc,
                "packets": s.sent.packets_sent, "bytes": s.sent.bytes_sent})),
            RtcStats::CandidatePair(p) if p.candidate_pair.nominated => stats.push(json!({"pair": format!("{:?}", p.candidate_pair.state),
                "rtt": p.candidate_pair.current_round_trip_time, "local": p.candidate_pair.local_candidate_id, "remote": p.candidate_pair.remote_candidate_id})),
            RtcStats::LocalCandidate(c) => stats.push(json!({"local_candidate": format!("{:?}", c.local_candidate.candidate_type), "id": c.rtc.id})),
            _ => {}
        }
    }
    pc.close();
    drop(cryptors);
    let mine = json!({
        "t": "result", "role": role, "case": a.case, "ended_by": ended_by,
        "heard": *heard.lock().unwrap(), "stats": stats,
        "states": events.lock().unwrap().iter().filter(|e| e["ev"] == "cryptor").map(|e| format!("{}:{}", e["who"].as_str().unwrap(), e["state"].as_str().unwrap())).collect::<Vec<_>>(),
    });
    send(mine.clone());
    // The peer's result, if it hasn't come yet: a few seconds at most.
    if peer_result.is_none() {
        let wait = tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(m) = serde_json::from_str::<Value>(&line) {
                    if m["t"] == "result" {
                        return Some(m);
                    }
                }
            }
            None
        });
        peer_result = wait.await.ok().flatten();
    }
    println!("SUMMARY {}", json!({"mine": mine, "peer": peer_result}));
    tokio::time::sleep(Duration::from_millis(200)).await;
}

async fn read_hello(lines: &mut tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>) -> Value {
    let l = tokio::time::timeout(Duration::from_secs(30), lines.next_line()).await;
    let m: Value = l.ok().and_then(|r| r.ok()).flatten().and_then(|l| serde_json::from_str(&l).ok()).unwrap_or(Value::Null);
    if m["t"] != "hello" {
        panic!("no hello from the peer");
    }
    m
}

async fn add_cand(pc: &PeerConnection, c: &Value) {
    match IceCandidate::parse(c["sdp_mid"].as_str().unwrap_or(""), c["sdp_mline_index"].as_i64().unwrap_or(0) as i32, c["candidate"].as_str().unwrap_or("")) {
        Ok(ic) => {
            let _ = pc.add_ice_candidate(ic).await;
        }
        Err(_) => {}
    }
}
